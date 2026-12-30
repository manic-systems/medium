//! A worker protocol client, for talking to a nix-daemon or a remote store.

#[cfg(unix)] use std::ffi::OsString;
#[cfg(target_os = "linux")] use std::fs::File;
#[cfg(target_os = "linux")] use std::os::fd::AsRawFd;
#[cfg(unix)] use std::os::unix::ffi::OsStringExt;
use std::{
  collections::{BTreeMap, VecDeque},
  env,
  io,
  path::{Path, PathBuf},
};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufStream};
#[cfg(unix)] use tokio::net::UnixStream;

use crate::{
  BasicDerivation,
  BuildMode,
  BuildResult,
  ClientSettings,
  DerivedPath,
  Error,
  GcAction,
  GcOptions,
  GcResult,
  KeyedBuildResult,
  Outputs,
  PathInfo,
  framed::{copy_framed, write_framed, write_frames},
  handshake::{self, ServerHello, Trust},
  nar,
  op,
  server::{Missing, Root},
  stderr::{
    ACT_BUILD,
    Field,
    Message,
    RES_BUILD_LOG_LINE,
    RES_POST_BUILD_LOG_LINE,
    read_message,
  },
  wire::{
    read_bool,
    read_count,
    read_string,
    read_string_map,
    read_strings,
    read_u64,
    write_bool,
    write_bytes,
    write_strings,
    write_u64,
  },
};

/// Default `nix-daemon` Unix socket path.
pub const DEFAULT_DAEMON_SOCKET: &str = "/nix/var/nix/daemon-socket/socket";

const DUMP_CHUNK: usize = 64 << 10;
const BUILD_LOG_TAIL: usize = 20;

fn default_daemon_socket() -> PathBuf {
  if let Some(socket) = env::var_os("NIX_DAEMON_SOCKET_PATH")
    && !socket.is_empty()
  {
    return PathBuf::from(socket);
  }
  if let Some(state_dir) = env::var_os("NIX_STATE_DIR")
    && !state_dir.is_empty()
  {
    return PathBuf::from(state_dir).join("daemon-socket/socket");
  }
  PathBuf::from(DEFAULT_DAEMON_SOCKET)
}

fn hex_nibble(byte: u8) -> Option<u8> {
  match byte {
    b'0'..=b'9' => Some(byte - b'0'),
    b'a'..=b'f' => Some(byte - b'a' + 10),
    b'A'..=b'F' => Some(byte - b'A' + 10),
    _ => None,
  }
}

fn percent_decode_path(raw: &str, remote: &str) -> Result<PathBuf, Error> {
  let bytes = raw.as_bytes();
  let mut out = Vec::with_capacity(bytes.len());
  let mut i = 0;
  while i < bytes.len() {
    let byte = if bytes[i] == b'%' {
      let hi = bytes.get(i + 1).copied().and_then(hex_nibble);
      let lo = bytes.get(i + 2).copied().and_then(hex_nibble);
      let (Some(hi), Some(lo)) = (hi, lo) else {
        return Err(Error::Io(io::Error::new(
          io::ErrorKind::InvalidInput,
          format!("invalid percent-encoding in NIX_REMOTE '{remote}'"),
        )));
      };
      i += 3;
      (hi << 4) | lo
    } else {
      let b = bytes[i];
      i += 1;
      b
    };
    if byte == 0 {
      return Err(Error::Io(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("NUL byte in NIX_REMOTE '{remote}'"),
      )));
    }
    out.push(byte);
  }
  #[cfg(unix)]
  {
    Ok(PathBuf::from(OsString::from_vec(out)))
  }
  #[cfg(not(unix))]
  {
    let text = String::from_utf8(out).map_err(|_| {
      Error::Io(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("non-UTF-8 socket path in NIX_REMOTE '{remote}'"),
      ))
    })?;
    Ok(PathBuf::from(text))
  }
}

fn parse_remote_socket_with_default(
  remote: &str,
  default: impl FnOnce() -> PathBuf,
) -> Result<PathBuf, Error> {
  let base = remote.split('?').next().unwrap_or(remote);
  if base.is_empty() || base == "daemon" {
    return Ok(default());
  }
  let stripped = base.strip_prefix("unix://").ok_or_else(|| {
    Error::Io(io::Error::new(
      io::ErrorKind::InvalidInput,
      format!("unsupported NIX_REMOTE '{remote}': expected unix:// or daemon"),
    ))
  })?;
  if stripped.is_empty() {
    return Ok(default());
  }
  percent_decode_path(stripped, remote)
}

/// Parse a `NIX_REMOTE` value into a Unix daemon socket path.
///
/// Accepts `""`, `"?..."`, `"daemon"`, `"daemon?..."`, `"unix://"`,
/// `"unix://?..."`, and `"unix://<percent-encoded-path>[?...]"`. Store URIs
/// that do not refer to a Unix daemon socket (such as `"auto"`, `"local"`, or
/// `"ssh-ng://..."`) are rejected because `medium` only opens Unix daemon
/// sockets. Query parameters are ignored.
///
/// # Errors
///
/// Fails if `remote` is not a supported Unix daemon store URI, contains
/// invalid percent-encoding, or contains a NUL byte.
pub fn parse_remote_socket(remote: &str) -> Result<PathBuf, Error> {
  parse_remote_socket_with_default(remote, || {
    PathBuf::from(DEFAULT_DAEMON_SOCKET)
  })
}

/// Resolve the `nix-daemon` Unix socket path from `$NIX_REMOTE`, falling back
/// to `$NIX_DAEMON_SOCKET_PATH`, `$NIX_STATE_DIR/daemon-socket/socket`, and
/// [`DEFAULT_DAEMON_SOCKET`].
///
/// # Errors
///
/// Fails if `$NIX_REMOTE` is not valid UTF-8 or names an unsupported store URI.
pub fn daemon_socket_path() -> Result<PathBuf, Error> {
  match env::var("NIX_REMOTE") {
    Ok(remote) => {
      parse_remote_socket_with_default(&remote, default_daemon_socket)
    },
    Err(env::VarError::NotPresent) => Ok(default_daemon_socket()),
    Err(env::VarError::NotUnicode(_)) => {
      Err(Error::Io(io::Error::new(
        io::ErrorKind::InvalidInput,
        "NIX_REMOTE is not valid UTF-8",
      )))
    },
  }
}

/// A [`Client`] connected over a Unix domain socket.
#[cfg(unix)]
pub type UnixClient = Client<UnixStream>;

/// One connection to a nix-daemon.
///
/// Mid-op I/O or protocol errors poison the connection, causing later ops to
/// return [`Error::Poisoned`] without touching the wire. [`Error::Daemon`]
/// after work starts leaves the session usable. Rejections before work starts
/// (bad arguments, untrusted privileged ops) make Nix send the error twice and
/// close the stream.
pub struct Client<S> {
  stream:   BufStream<S>,
  hello:    ServerHello,
  poisoned: bool,
}

#[cfg(unix)]
async fn connect_unix_stream(path: &Path) -> io::Result<UnixStream> {
  #[cfg(target_os = "linux")]
  if path.as_os_str().as_encoded_bytes().len() >= 108
    && let (Some(parent), Some(name)) = (path.parent(), path.file_name())
    && !parent.as_os_str().is_empty()
  {
    let dir = File::open(parent)?;
    let via_fd =
      PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd())).join(name);
    let stream = UnixStream::connect(&via_fd).await;
    drop(dir);
    return stream;
  }
  UnixStream::connect(path).await
}

#[cfg(unix)]
impl Client<UnixStream> {
  /// Connect to a `nix-daemon` listening at `path`.
  ///
  /// On Linux, socket paths near or beyond `SUN_PATH_MAX` are connected via
  /// `/proc/self/fd/<dirfd>/<name>`.
  ///
  /// # Errors
  ///
  /// Fails if the socket cannot be reached or the handshake fails.
  pub async fn connect_unix(path: impl AsRef<Path>) -> Result<Self, Error> {
    let stream = connect_unix_stream(path.as_ref()).await?;
    Self::connect(stream).await
  }

  /// Connect to `nix-daemon` via [`daemon_socket_path`].
  ///
  /// # Errors
  ///
  /// Fails if `$NIX_REMOTE` is not valid UTF-8 or names an unsupported URI,
  /// the socket cannot be reached, or the handshake fails.
  pub async fn connect_remote() -> Result<Self, Error> {
    let socket = daemon_socket_path()?;
    Self::connect_unix(&socket).await
  }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
  /// Perform the handshake on a fresh connection.
  ///
  /// # Errors
  ///
  /// See [`handshake::client`].
  pub async fn connect(stream: S) -> Result<Self, Error> {
    let mut stream = BufStream::new(stream);
    let hello = handshake::client(&mut stream).await?;
    Ok(Self {
      stream,
      hello,
      poisoned: false,
    })
  }

  /// The version string the daemon reported.
  #[must_use]
  pub fn daemon_version(&self) -> &str {
    &self.hello.daemon_version
  }

  /// The protocol version the daemon reported.
  #[must_use]
  pub fn protocol_version(&self) -> u64 {
    self.hello.version
  }

  /// Daemon trust classification, or `None` if unreported.
  #[must_use]
  pub fn trust(&self) -> Option<Trust> {
    self.hello.trust
  }

  async fn run<T>(
    &mut self,
    opcode: u64,
    body: impl AsyncFnOnce(&mut Self) -> Result<T, Error>,
  ) -> Result<T, Error> {
    if self.poisoned {
      return Err(Error::Poisoned);
    }
    self.poisoned = true;
    write_u64(&mut self.stream, opcode).await?;
    let result = body(self).await;
    self.poisoned = !matches!(result, Ok(_) | Err(Error::Daemon(_)));
    result
  }

  /// Flush the request, then read stderr messages up to `STDERR_LAST`.
  async fn finish<F: AsyncFnMut(Message)>(
    &mut self,
    on_message: &mut F,
  ) -> Result<(), Error> {
    self.stream.flush().await?;
    loop {
      match read_message(&mut self.stream).await? {
        Message::Last => return Ok(()),
        Message::Error(message) => return Err(Error::Daemon(message)),
        message => on_message(message).await,
      }
    }
  }

  async fn finish_quietly(&mut self) -> Result<(), Error> {
    self.finish(&mut async |_| {}).await
  }

  /// `IsValidPath`.
  ///
  /// # Errors
  ///
  /// Fails on I/O errors and daemon errors.
  pub async fn is_valid_path(&mut self, path: &str) -> Result<bool, Error> {
    self
      .run(op::IS_VALID_PATH, async |this| {
        write_bytes(&mut this.stream, path).await?;
        this.finish_quietly().await?;
        Ok(read_bool(&mut this.stream).await?)
      })
      .await
  }

  /// `SetOptions`.
  ///
  /// # Errors
  ///
  /// Fails on I/O errors and daemon errors.
  pub async fn set_options(
    &mut self,
    settings: &ClientSettings,
  ) -> Result<(), Error> {
    self
      .run(op::SET_OPTIONS, async |this| {
        settings.write(&mut this.stream).await?;
        this.finish_quietly().await
      })
      .await
  }

  /// `EnsurePath`.
  ///
  /// # Errors
  ///
  /// Fails on I/O errors and daemon errors.
  pub async fn ensure_path(&mut self, path: &str) -> Result<(), Error> {
    self
      .run(op::ENSURE_PATH, async |this| {
        write_bytes(&mut this.stream, path).await?;
        this.finish_quietly().await?;
        read_u64(&mut this.stream).await?;
        Ok(())
      })
      .await
  }

  /// `QueryValidPaths`.
  ///
  /// # Errors
  ///
  /// Fails on I/O errors and daemon errors.
  pub async fn query_valid_paths(
    &mut self,
    paths: &[String],
    substitute: bool,
  ) -> Result<Vec<String>, Error> {
    self
      .run(op::QUERY_VALID_PATHS, async |this| {
        write_strings(&mut this.stream, paths).await?;
        write_bool(&mut this.stream, substitute).await?;
        this.finish_quietly().await?;
        Ok(read_strings(&mut this.stream).await?)
      })
      .await
  }

  /// `QuerySubstitutablePaths`.
  ///
  /// # Errors
  ///
  /// Fails on I/O errors and daemon errors.
  pub async fn query_substitutable_paths(
    &mut self,
    paths: &[String],
  ) -> Result<Vec<String>, Error> {
    self
      .run(op::QUERY_SUBSTITUTABLE_PATHS, async |this| {
        write_strings(&mut this.stream, paths).await?;
        this.finish_quietly().await?;
        Ok(read_strings(&mut this.stream).await?)
      })
      .await
  }

  /// `QueryMissing`.
  ///
  /// # Errors
  ///
  /// Fails on I/O errors and daemon errors.
  pub async fn query_missing(
    &mut self,
    targets: &[DerivedPath],
  ) -> Result<Missing, Error> {
    self
      .run(op::QUERY_MISSING, async |this| {
        DerivedPath::write_list(targets, &mut this.stream).await?;
        this.finish_quietly().await?;
        Ok(Missing {
          will_build:      read_strings(&mut this.stream).await?,
          will_substitute: read_strings(&mut this.stream).await?,
          unknown:         read_strings(&mut this.stream).await?,
          download_size:   read_u64(&mut this.stream).await?,
          nar_size:        read_u64(&mut this.stream).await?,
        })
      })
      .await
  }

  /// `QueryDerivationOutputMap`, returning `None` for unresolved outputs.
  ///
  /// # Errors
  ///
  /// Fails on I/O errors and daemon errors.
  pub async fn query_derivation_output_map(
    &mut self,
    drv_path: &str,
  ) -> Result<Vec<(String, Option<String>)>, Error> {
    self
      .run(op::QUERY_DERIVATION_OUTPUT_MAP, async |this| {
        write_bytes(&mut this.stream, drv_path).await?;
        this.finish_quietly().await?;
        Ok(
          read_string_map(&mut this.stream)
            .await?
            .into_iter()
            .map(|(name, path)| (name, Some(path).filter(|p| !p.is_empty())))
            .collect(),
        )
      })
      .await
  }

  /// `AddToStore`, sending `dump` as the framed content-addressed payload.
  ///
  /// # Errors
  ///
  /// Fails on I/O errors and daemon errors.
  pub async fn add_to_store(
    &mut self,
    name: &str,
    method: &str,
    references: &[String],
    dump: &[u8],
  ) -> Result<(String, PathInfo), Error> {
    self
      .run(op::ADD_TO_STORE, async |this| {
        write_bytes(&mut this.stream, name).await?;
        write_bytes(&mut this.stream, method).await?;
        write_strings(&mut this.stream, references).await?;
        write_bool(&mut this.stream, false).await?; // repair
        write_framed(&mut this.stream, dump, DUMP_CHUNK).await?;
        this.finish_quietly().await?;
        let path = read_string(&mut this.stream).await?;
        let info = PathInfo::read(&mut this.stream).await?;
        Ok((path, info))
      })
      .await
  }

  /// `BuildPaths`. Use `async move` for `on_message` if the future must be
  /// `Send`.
  ///
  /// # Errors
  ///
  /// Fails on I/O errors and daemon errors, including failed builds.
  pub async fn build_paths(
    &mut self,
    targets: &[DerivedPath],
    mode: BuildMode,
    mut on_message: impl AsyncFnMut(Message),
  ) -> Result<(), Error> {
    self
      .run(op::BUILD_PATHS, async |this| {
        DerivedPath::write_list(targets, &mut this.stream).await?;
        write_u64(&mut this.stream, mode.into()).await?;
        this.finish(&mut on_message).await?;
        read_u64(&mut this.stream).await?;
        Ok(())
      })
      .await
  }

  /// `QueryPathInfo`.
  ///
  /// # Errors
  ///
  /// Fails on I/O errors and daemon errors.
  pub async fn query_path_info(
    &mut self,
    path: &str,
  ) -> Result<Option<PathInfo>, Error> {
    self
      .run(op::QUERY_PATH_INFO, async |this| {
        write_bytes(&mut this.stream, path).await?;
        this.finish_quietly().await?;
        if !read_bool(&mut this.stream).await? {
          return Ok(None);
        }
        Ok(Some(PathInfo::read(&mut this.stream).await?))
      })
      .await
  }

  /// `BuildDerivation`. Use `async move` for `on_message` if the future must be
  /// `Send`.
  ///
  /// # Errors
  ///
  /// Fails on I/O errors and daemon errors. Failed builds come back as a
  /// `BuildResult` with a failure status.
  pub async fn build_derivation(
    &mut self,
    drv_path: &str,
    drv: &BasicDerivation,
    mode: BuildMode,
    mut on_message: impl AsyncFnMut(Message),
  ) -> Result<BuildResult, Error> {
    self
      .run(op::BUILD_DERIVATION, async |this| {
        write_bytes(&mut this.stream, drv_path).await?;
        drv.write(&mut this.stream).await?;
        write_u64(&mut this.stream, mode.into()).await?;
        this.finish(&mut on_message).await?;
        Ok(BuildResult::read(&mut this.stream).await?)
      })
      .await
  }

  /// `NarFromPath`, copying the NAR into `out`.
  ///
  /// # Errors
  ///
  /// Fails on I/O errors, daemon errors and malformed NARs.
  pub async fn nar_from_path<W>(
    &mut self,
    path: &str,
    out: &mut W,
  ) -> Result<(), Error>
  where
    W: AsyncWrite + Unpin + ?Sized,
  {
    self
      .run(op::NAR_FROM_PATH, async |this| {
        write_bytes(&mut this.stream, path).await?;
        this.finish_quietly().await?;
        nar::copy(&mut this.stream, out).await?;
        out.flush().await?;
        Ok(())
      })
      .await
  }

  /// `BuildPathsWithResults`, returning one result per target in order. Use
  /// `async move` for `on_message` if the future must be `Send`.
  ///
  /// # Errors
  ///
  /// Fails on I/O errors and daemon errors. Individual build failures come
  /// back as results with a failure status, not as an error.
  pub async fn build_paths_with_results(
    &mut self,
    targets: &[DerivedPath],
    mode: BuildMode,
    mut on_message: impl AsyncFnMut(Message),
  ) -> Result<Vec<KeyedBuildResult>, Error> {
    self
      .run(op::BUILD_PATHS_WITH_RESULTS, async |this| {
        DerivedPath::write_list(targets, &mut this.stream).await?;
        write_u64(&mut this.stream, mode.into()).await?;
        this.finish(&mut on_message).await?;
        let n = read_count(&mut this.stream).await?;
        let mut results = Vec::with_capacity(n.min(1024));
        for _ in 0..n {
          results.push(KeyedBuildResult::read(&mut this.stream).await?);
        }
        Ok(results)
      })
      .await
  }

  /// Build each `(drv_path, output_name)` target and return its store path.
  ///
  /// # Errors
  ///
  /// Fails on invalid targets, I/O errors, daemon errors, failed or omitted
  /// builds, or missing outputs.
  pub async fn build_outputs<D, O>(
    &mut self,
    targets: &[(D, O)],
  ) -> Result<Vec<String>, Error>
  where
    D: AsRef<str>,
    O: AsRef<str>,
  {
    if targets.is_empty() {
      return Ok(Vec::new());
    }
    let derived = parse_build_targets(targets)?;

    let mut logs = BuildLogCapture::default();
    let results = match self
      .build_paths_with_results(&derived, BuildMode::Normal, async |message| {
        logs.record(message);
      })
      .await
    {
      Ok(results) => results,
      Err(Error::Daemon(mut msg)) => {
        append_log_tail(&mut msg, &logs.global);
        return Err(Error::Daemon(msg));
      },
      Err(other) => return Err(other),
    };

    for keyed in &results {
      if !keyed.result.status.is_success() {
        let mut msg = if keyed.result.error_msg.is_empty() {
          format!(
            "build of '{}' failed ({:?})",
            keyed.path, keyed.result.status
          )
        } else {
          keyed.result.error_msg.clone()
        };
        append_log_tail(&mut msg, logs.tail_for(&keyed.path));
        return Err(Error::Daemon(msg));
      }
    }

    let mut output_maps =
      BTreeMap::<String, Vec<(String, Option<String>)>>::new();
    let mut out_paths = Vec::with_capacity(targets.len());
    for ((drv, output), wanted) in targets.iter().zip(&derived) {
      let drv = drv.as_ref();
      let output = output.as_ref();
      let Some(keyed) = results.iter().find(|keyed| keyed.path == *wanted)
      else {
        return Err(Error::Daemon(format!(
          "daemon returned no build result for {wanted}"
        )));
      };
      let path = if let Some(path) = keyed.result.output_path(output) {
        path
      } else {
        if !output_maps.contains_key(drv) {
          let map = self.query_derivation_output_map(drv).await?;
          output_maps.insert(drv.to_owned(), map);
        }
        output_maps
          .get(drv)
          .and_then(|entries| {
            entries.iter().find_map(|(name, path)| {
              (name == output)
                .then_some(path.as_deref())
                .flatten()
                .filter(|p| !p.is_empty())
                .map(str::to_owned)
            })
          })
          .ok_or_else(|| {
            Error::Daemon(format!(
              "derivation {drv}!{output} produced no output path"
            ))
          })?
      };
      out_paths.push(path);
    }

    Ok(out_paths)
  }

  /// `QueryReferrers`: paths that directly reference `path`.
  ///
  /// # Errors
  ///
  /// Fails on I/O errors and daemon errors.
  pub async fn query_referrers(
    &mut self,
    path: &str,
  ) -> Result<Vec<String>, Error> {
    self
      .run(op::QUERY_REFERRERS, async |this| {
        write_bytes(&mut this.stream, path).await?;
        this.finish_quietly().await?;
        Ok(read_strings(&mut this.stream).await?)
      })
      .await
  }

  /// `QueryValidDerivers`: derivations known to produce `path`.
  ///
  /// # Errors
  ///
  /// Fails on I/O errors and daemon errors.
  pub async fn query_valid_derivers(
    &mut self,
    path: &str,
  ) -> Result<Vec<String>, Error> {
    self
      .run(op::QUERY_VALID_DERIVERS, async |this| {
        write_bytes(&mut this.stream, path).await?;
        this.finish_quietly().await?;
        Ok(read_strings(&mut this.stream).await?)
      })
      .await
  }

  /// `QueryPathFromHashPart`: the valid path whose hash part is `hash_part`.
  ///
  /// # Errors
  ///
  /// Fails on I/O errors and daemon errors.
  pub async fn query_path_from_hash_part(
    &mut self,
    hash_part: &str,
  ) -> Result<Option<String>, Error> {
    self
      .run(op::QUERY_PATH_FROM_HASH_PART, async |this| {
        write_bytes(&mut this.stream, hash_part).await?;
        this.finish_quietly().await?;
        let path = read_string(&mut this.stream).await?;
        Ok((!path.is_empty()).then_some(path))
      })
      .await
  }

  /// `AddSignatures`: attach `sigs` to the valid path `path`.
  ///
  /// # Errors
  ///
  /// Fails on I/O errors and daemon errors.
  pub async fn add_signatures(
    &mut self,
    path: &str,
    sigs: &[String],
  ) -> Result<(), Error> {
    self
      .run(op::ADD_SIGNATURES, async |this| {
        write_bytes(&mut this.stream, path).await?;
        write_strings(&mut this.stream, sigs).await?;
        this.finish_quietly().await?;
        read_u64(&mut this.stream).await?;
        Ok(())
      })
      .await
  }

  /// `AddTempRoot`: protect `path` from garbage collection for this session.
  ///
  /// # Errors
  ///
  /// Fails on I/O errors and daemon errors.
  pub async fn add_temp_root(&mut self, path: &str) -> Result<(), Error> {
    self
      .run(op::ADD_TEMP_ROOT, async |this| {
        write_bytes(&mut this.stream, path).await?;
        this.finish_quietly().await?;
        read_u64(&mut this.stream).await?;
        Ok(())
      })
      .await
  }

  /// `AddIndirectRoot`: register an indirect garbage-collector root.
  ///
  /// # Errors
  ///
  /// Fails on I/O errors and daemon errors.
  pub async fn add_indirect_root(&mut self, path: &str) -> Result<(), Error> {
    self
      .run(op::ADD_INDIRECT_ROOT, async |this| {
        write_bytes(&mut this.stream, path).await?;
        this.finish_quietly().await?;
        read_u64(&mut this.stream).await?;
        Ok(())
      })
      .await
  }

  /// `FindRoots`: list the garbage-collector roots as `(link, target)` pairs.
  ///
  /// # Errors
  ///
  /// Fails on I/O errors and daemon errors.
  pub async fn find_roots(&mut self) -> Result<Vec<Root>, Error> {
    self
      .run(op::FIND_ROOTS, async |this| {
        this.finish_quietly().await?;
        let n = read_count(&mut this.stream).await?;
        let mut roots = Vec::with_capacity(n.min(1024));
        for _ in 0..n {
          roots.push(Root {
            link:   read_string(&mut this.stream).await?,
            target: read_string(&mut this.stream).await?,
          });
        }
        Ok(roots)
      })
      .await
  }

  /// `CollectGarbage`. Use `async move` for `on_message` if the future must be
  /// `Send`.
  ///
  /// # Errors
  ///
  /// Fails on I/O errors and daemon errors.
  pub async fn collect_garbage(
    &mut self,
    options: &GcOptions,
    mut on_message: impl AsyncFnMut(Message),
  ) -> Result<GcResult, Error> {
    let (action, paths) = match &options.action {
      GcAction::ReturnLive => (0, &[][..]),
      GcAction::ReturnDead => (1, &[][..]),
      GcAction::DeleteDead => (2, &[][..]),
      GcAction::DeleteSpecific(paths) => (3, paths.as_slice()),
    };
    self
      .run(op::COLLECT_GARBAGE, async |this| {
        write_u64(&mut this.stream, action).await?;
        write_strings(&mut this.stream, paths).await?;
        write_bool(&mut this.stream, false).await?; // ignoreLiveness
        write_u64(&mut this.stream, options.max_freed.unwrap_or(u64::MAX))
          .await?;
        for _ in 0..3 {
          write_u64(&mut this.stream, 0).await?; // obsolete
        }
        this.finish(&mut on_message).await?;
        let paths = read_strings(&mut this.stream).await?;
        let bytes_freed = read_u64(&mut this.stream).await?;
        read_u64(&mut this.stream).await?; // obsolete
        Ok(GcResult { paths, bytes_freed })
      })
      .await
  }

  /// Point `gc_root` at `store_path` and register it as a permanent GC root.
  ///
  /// Returns the absolutised link path. Relative paths resolve against the
  /// daemon's working directory. Requires a trusted connection.
  ///
  /// # Errors
  ///
  /// Fails on I/O errors and daemon errors.
  pub async fn add_perm_root(
    &mut self,
    store_path: &str,
    gc_root: &str,
  ) -> Result<String, Error> {
    self
      .run(op::ADD_PERM_ROOT, async |this| {
        write_bytes(&mut this.stream, store_path).await?;
        write_bytes(&mut this.stream, gc_root).await?;
        this.finish_quietly().await?;
        Ok(read_string(&mut this.stream).await?)
      })
      .await
  }

  /// `QueryRealisation`: realisations of the derivation output `id`, each the
  /// realisation's JSON serialisation.
  ///
  /// `id` is a `DrvOutput`, `hash!output-name`.
  ///
  /// # Errors
  ///
  /// Fails on I/O errors and daemon errors.
  pub async fn query_realisation(
    &mut self,
    id: &str,
  ) -> Result<Vec<String>, Error> {
    self
      .run(op::QUERY_REALISATION, async |this| {
        write_bytes(&mut this.stream, id).await?;
        this.finish_quietly().await?;
        Ok(read_strings(&mut this.stream).await?)
      })
      .await
  }

  /// `RegisterDrvOutput`: record a realisation, given as its JSON
  /// serialisation.
  ///
  /// # Errors
  ///
  /// Fails on I/O errors and daemon errors.
  pub async fn register_drv_output(
    &mut self,
    realisation: &str,
  ) -> Result<(), Error> {
    self
      .run(op::REGISTER_DRV_OUTPUT, async |this| {
        write_bytes(&mut this.stream, realisation).await?;
        this.finish_quietly().await
      })
      .await
  }

  /// Stream `nar` into the store under `path`. The daemon rejects the upload
  /// unless `info.nar_size` and `info.nar_hash` match.
  ///
  /// # Errors
  ///
  /// Fails on I/O errors and daemon errors.
  pub async fn add_to_store_nar<R>(
    &mut self,
    path: &str,
    info: &PathInfo,
    nar: &mut R,
    check_sigs: bool,
  ) -> Result<(), Error>
  where
    R: AsyncRead + Unpin + ?Sized,
  {
    self
      .run(op::ADD_TO_STORE_NAR, async |this| {
        write_bytes(&mut this.stream, path).await?;
        info.write(&mut this.stream).await?;
        write_bool(&mut this.stream, false).await?; // repair
        write_bool(&mut this.stream, !check_sigs).await?;
        copy_framed(nar, &mut this.stream, DUMP_CHUNK).await?;
        this.finish_quietly().await
      })
      .await
  }

  /// `AddMultipleToStore`: add several paths from one framed stream. Each
  /// item is a store path, its [`PathInfo`] and its NAR bytes; the recorded
  /// `nar_size` is taken from the NAR length.
  ///
  /// # Errors
  ///
  /// Fails on I/O errors and daemon errors.
  pub async fn add_multiple_to_store(
    &mut self,
    items: &[(String, PathInfo, Vec<u8>)],
    check_sigs: bool,
  ) -> Result<(), Error> {
    self
      .run(op::ADD_MULTIPLE_TO_STORE, async |this| {
        write_bool(&mut this.stream, false).await?; // repair
        write_bool(&mut this.stream, !check_sigs).await?;
        write_frames(
          &mut this.stream,
          &(items.len() as u64).to_le_bytes(),
          DUMP_CHUNK,
        )
        .await?;
        let mut metadata = Vec::new();
        for (path, info, nar) in items {
          write_upload(&mut this.stream, &mut metadata, path, info, nar)
            .await?;
        }
        write_u64(&mut this.stream, 0).await?;
        this.finish_quietly().await
      })
      .await
  }
}

fn parse_build_targets<D, O>(
  targets: &[(D, O)],
) -> Result<Vec<DerivedPath>, Error>
where
  D: AsRef<str>,
  O: AsRef<str>,
{
  let mut derived = Vec::with_capacity(targets.len());
  for (drv, output) in targets {
    let drv = drv.as_ref();
    let output = output.as_ref();
    if drv.is_empty() || drv.contains('!') {
      return Err(Error::Io(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("invalid derivation path '{drv}'"),
      )));
    }
    if output.is_empty() || output.contains(['!', ',', '*']) {
      return Err(Error::Io(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("invalid output name '{output}'"),
      )));
    }
    derived.push(DerivedPath::Built {
      drv:     drv.to_owned(),
      outputs: Outputs::Names(vec![output.to_owned()]),
    });
  }
  Ok(derived)
}

#[derive(Default)]
struct BuildLogCapture {
  global:          VecDeque<String>,
  activity_drv:    BTreeMap<u64, String>,
  activity_parent: BTreeMap<u64, u64>,
  activity_logs:   BTreeMap<u64, VecDeque<String>>,
}

impl BuildLogCapture {
  fn build_activity_for(&self, id: u64) -> u64 {
    let mut current = id;
    for _ in 0..16 {
      if self.activity_drv.contains_key(&current) {
        return current;
      }
      let Some(&parent) = self.activity_parent.get(&current) else {
        break;
      };
      if parent == 0 || parent == current {
        break;
      }
      current = parent;
    }
    id
  }

  fn record(&mut self, message: Message) {
    match message {
      Message::Next(text) => push_log_lines(&mut self.global, &text),
      Message::StartActivity {
        id,
        kind,
        fields,
        parent,
        ..
      } => {
        if parent != 0 {
          self.activity_parent.insert(id, parent);
        }
        if kind == ACT_BUILD
          && let Some(Field::String(drv)) = fields.into_iter().next()
        {
          self.activity_drv.insert(id, drv);
        }
      },
      Message::Result {
        id,
        kind: RES_BUILD_LOG_LINE | RES_POST_BUILD_LOG_LINE,
        fields,
      } => {
        if let Some(Field::String(text)) = fields.into_iter().next() {
          push_log_lines(&mut self.global, &text);
          let owner = self.build_activity_for(id);
          let entry = self
            .activity_logs
            .entry(owner)
            .or_insert_with(|| VecDeque::with_capacity(BUILD_LOG_TAIL));
          push_log_lines(entry, &text);
        }
      },
      _ => {},
    }
  }

  fn tail_for(&self, path: &DerivedPath) -> &VecDeque<String> {
    match path {
      DerivedPath::Built { drv, .. } => {
        self
          .activity_drv
          .iter()
          .rev()
          .find_map(|(id, name)| {
            (name == drv)
              .then(|| self.activity_logs.get(id))
              .flatten()
              .filter(|lines| !lines.is_empty())
          })
          .unwrap_or(&self.global)
      },
      DerivedPath::Opaque(_) => &self.global,
    }
  }
}

fn push_log_lines(buf: &mut VecDeque<String>, text: &str) {
  for line in text.lines() {
    let trimmed = line.trim_end();
    if !trimmed.is_empty() {
      if buf.len() == BUILD_LOG_TAIL {
        buf.pop_front();
      }
      buf.push_back(trimmed.to_owned());
    }
  }
}

fn append_log_tail(msg: &mut String, lines: &VecDeque<String>) {
  for line in lines {
    msg.push('\n');
    msg.push_str(line);
  }
}

async fn write_upload<W>(
  w: &mut W,
  metadata: &mut Vec<u8>,
  path: &str,
  info: &PathInfo,
  nar: &[u8],
) -> io::Result<()>
where
  W: AsyncWrite + Unpin,
{
  metadata.clear();
  write_bytes(metadata, path).await?;
  info.write_with_nar_size(metadata, nar.len() as u64).await?;
  write_frames(w, metadata, DUMP_CHUNK).await?;
  write_frames(w, nar, DUMP_CHUNK).await
}

#[cfg(test)]
mod tests {
  use std::io;

  use tokio::io::join;

  use super::*;
  use crate::{
    handshake::{PROTOCOL_VERSION, WORKER_MAGIC_2},
    stderr::write_message,
  };

  #[tokio::test]
  async fn invalid_boolean_replies_are_rejected() {
    let mut reply = Vec::new();
    write_u64(&mut reply, WORKER_MAGIC_2).await.unwrap();
    write_u64(&mut reply, PROTOCOL_VERSION).await.unwrap();
    write_bytes(&mut reply, "test daemon").await.unwrap();
    write_u64(&mut reply, 1).await.unwrap();
    write_message(&mut reply, &Message::Last).await.unwrap();
    write_message(&mut reply, &Message::Last).await.unwrap();
    write_u64(&mut reply, 2).await.unwrap();
    PathInfo::default().write(&mut reply).await.unwrap();

    let mut sent = Vec::new();
    let mut client = Client::connect(join(reply.as_slice(), &mut sent))
      .await
      .unwrap();
    let Error::Io(error) = client.is_valid_path("path").await.unwrap_err()
    else {
      panic!("expected a wire decoding error");
    };
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);

    let mut sent = Vec::new();
    let mut client = Client::connect(join(reply.as_slice(), &mut sent))
      .await
      .unwrap();
    let Error::Io(error) = client.query_path_info("path").await.unwrap_err()
    else {
      panic!("expected a wire decoding error");
    };
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
  }

  #[test]
  fn parse_remote_socket_handles_nix_uris() {
    let default = PathBuf::from(DEFAULT_DAEMON_SOCKET);
    for case in [
      "",
      "daemon",
      "daemon?max-connections=1",
      "unix://",
      "unix://?foo=1",
    ] {
      assert_eq!(parse_remote_socket(case).unwrap(), default, "{case:?}");
    }
    assert_eq!(
      parse_remote_socket("unix:///tmp/my%20dir/socket?store=/alt").unwrap(),
      PathBuf::from("/tmp/my dir/socket")
    );
    assert_eq!(
      parse_remote_socket_with_default("daemon?x=1", || {
        PathBuf::from("/custom/sock")
      })
      .unwrap(),
      PathBuf::from("/custom/sock")
    );
    assert_eq!(
      parse_remote_socket_with_default("unix://", || {
        PathBuf::from("/custom/sock")
      })
      .unwrap(),
      PathBuf::from("/custom/sock")
    );
    for bad in [
      "auto",
      "local",
      "ssh-ng://host",
      "unix:///tmp/%2",
      "unix:///tmp/%ZZ",
      "unix:///tmp/%00bad",
    ] {
      assert!(parse_remote_socket(bad).is_err(), "{bad:?}");
    }
  }
}
