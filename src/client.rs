//! A worker protocol client, for talking to a nix-daemon or a remote store.

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufStream};

use crate::{
  BasicDerivation,
  BuildResult,
  ClientSettings,
  DerivedPath,
  Error,
  KeyedBuildResult,
  PathInfo,
  framed::write_framed,
  handshake::{self, ServerHello, Trust},
  nar,
  op,
  server::{Missing, Root},
  stderr::{Message, read_message},
  wire::{
    read_count,
    read_string,
    read_string_map,
    read_strings,
    read_u64,
    write_bool,
    write_bytes,
    write_count,
    write_strings,
    write_u64,
  },
};

const DUMP_CHUNK: usize = 64 << 10;

/// One connection to a nix-daemon.
pub struct Client<S> {
  stream: BufStream<S>,
  hello:  ServerHello,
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
    Ok(Self { stream, hello })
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

  async fn start(&mut self, opcode: u64) -> Result<(), Error> {
    write_u64(&mut self.stream, opcode).await?;
    Ok(())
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
    self.start(op::IS_VALID_PATH).await?;
    write_bytes(&mut self.stream, path).await?;
    self.finish_quietly().await?;
    Ok(read_u64(&mut self.stream).await? != 0)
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
    self.start(op::SET_OPTIONS).await?;
    settings.write(&mut self.stream).await?;
    self.finish_quietly().await
  }

  /// `EnsurePath`.
  ///
  /// # Errors
  ///
  /// Fails on I/O errors and daemon errors.
  pub async fn ensure_path(&mut self, path: &str) -> Result<(), Error> {
    self.start(op::ENSURE_PATH).await?;
    write_bytes(&mut self.stream, path).await?;
    self.finish_quietly().await?;
    read_u64(&mut self.stream).await?;
    Ok(())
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
    self.start(op::QUERY_VALID_PATHS).await?;
    write_strings(&mut self.stream, paths).await?;
    write_bool(&mut self.stream, substitute).await?;
    self.finish_quietly().await?;
    Ok(read_strings(&mut self.stream).await?)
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
    self.start(op::QUERY_SUBSTITUTABLE_PATHS).await?;
    write_strings(&mut self.stream, paths).await?;
    self.finish_quietly().await?;
    Ok(read_strings(&mut self.stream).await?)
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
    self.start(op::QUERY_MISSING).await?;
    DerivedPath::write_list(targets, &mut self.stream).await?;
    self.finish_quietly().await?;
    Ok(Missing {
      will_build:      read_strings(&mut self.stream).await?,
      will_substitute: read_strings(&mut self.stream).await?,
      unknown:         read_strings(&mut self.stream).await?,
      download_size:   read_u64(&mut self.stream).await?,
      nar_size:        read_u64(&mut self.stream).await?,
    })
  }

  /// `QueryDerivationOutputMap`.
  ///
  /// # Errors
  ///
  /// Fails on I/O errors and daemon errors.
  pub async fn query_derivation_output_map(
    &mut self,
    drv_path: &str,
  ) -> Result<Vec<(String, String)>, Error> {
    self.start(op::QUERY_DERIVATION_OUTPUT_MAP).await?;
    write_bytes(&mut self.stream, drv_path).await?;
    self.finish_quietly().await?;
    Ok(
      read_string_map(&mut self.stream)
        .await?
        .into_iter()
        .collect(),
    )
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
    self.start(op::ADD_TO_STORE).await?;
    write_bytes(&mut self.stream, name).await?;
    write_bytes(&mut self.stream, method).await?;
    write_strings(&mut self.stream, references).await?;
    write_bool(&mut self.stream, false).await?; // repair
    write_framed(&mut self.stream, dump, DUMP_CHUNK).await?;
    self.finish_quietly().await?;
    let path = read_string(&mut self.stream).await?;
    let info = PathInfo::read(&mut self.stream).await?;
    Ok((path, info))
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
    mode: u64,
    mut on_message: impl AsyncFnMut(Message),
  ) -> Result<(), Error> {
    self.start(op::BUILD_PATHS).await?;
    DerivedPath::write_list(targets, &mut self.stream).await?;
    write_u64(&mut self.stream, mode).await?;
    self.finish(&mut on_message).await?;
    read_u64(&mut self.stream).await?;
    Ok(())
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
    self.start(op::QUERY_PATH_INFO).await?;
    write_bytes(&mut self.stream, path).await?;
    self.finish_quietly().await?;
    if read_u64(&mut self.stream).await? == 0 {
      return Ok(None);
    }
    Ok(Some(PathInfo::read(&mut self.stream).await?))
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
    mode: u64,
    mut on_message: impl AsyncFnMut(Message),
  ) -> Result<BuildResult, Error> {
    self.start(op::BUILD_DERIVATION).await?;
    write_bytes(&mut self.stream, drv_path).await?;
    drv.write(&mut self.stream).await?;
    write_u64(&mut self.stream, mode).await?;
    self.finish(&mut on_message).await?;
    Ok(BuildResult::read(&mut self.stream).await?)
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
    self.start(op::NAR_FROM_PATH).await?;
    write_bytes(&mut self.stream, path).await?;
    self.finish_quietly().await?;
    nar::copy(&mut self.stream, out).await?;
    out.flush().await?;
    Ok(())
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
    mode: u64,
    mut on_message: impl AsyncFnMut(Message),
  ) -> Result<Vec<KeyedBuildResult>, Error> {
    self.start(op::BUILD_PATHS_WITH_RESULTS).await?;
    DerivedPath::write_list(targets, &mut self.stream).await?;
    write_u64(&mut self.stream, mode).await?;
    self.finish(&mut on_message).await?;
    let n = read_count(&mut self.stream).await?;
    let mut results = Vec::with_capacity(n.min(1024));
    for _ in 0..n {
      results.push(KeyedBuildResult::read(&mut self.stream).await?);
    }
    Ok(results)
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
    self.start(op::QUERY_REFERRERS).await?;
    write_bytes(&mut self.stream, path).await?;
    self.finish_quietly().await?;
    Ok(read_strings(&mut self.stream).await?)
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
    self.start(op::QUERY_VALID_DERIVERS).await?;
    write_bytes(&mut self.stream, path).await?;
    self.finish_quietly().await?;
    Ok(read_strings(&mut self.stream).await?)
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
    self.start(op::QUERY_PATH_FROM_HASH_PART).await?;
    write_bytes(&mut self.stream, hash_part).await?;
    self.finish_quietly().await?;
    let path = read_string(&mut self.stream).await?;
    Ok((!path.is_empty()).then_some(path))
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
    self.start(op::ADD_SIGNATURES).await?;
    write_bytes(&mut self.stream, path).await?;
    write_strings(&mut self.stream, sigs).await?;
    self.finish_quietly().await?;
    read_u64(&mut self.stream).await?;
    Ok(())
  }

  /// `AddTempRoot`: protect `path` from garbage collection for this session.
  ///
  /// # Errors
  ///
  /// Fails on I/O errors and daemon errors.
  pub async fn add_temp_root(&mut self, path: &str) -> Result<(), Error> {
    self.start(op::ADD_TEMP_ROOT).await?;
    write_bytes(&mut self.stream, path).await?;
    self.finish_quietly().await?;
    read_u64(&mut self.stream).await?;
    Ok(())
  }

  /// `AddIndirectRoot`: register an indirect garbage-collector root.
  ///
  /// # Errors
  ///
  /// Fails on I/O errors and daemon errors.
  pub async fn add_indirect_root(&mut self, path: &str) -> Result<(), Error> {
    self.start(op::ADD_INDIRECT_ROOT).await?;
    write_bytes(&mut self.stream, path).await?;
    self.finish_quietly().await?;
    read_u64(&mut self.stream).await?;
    Ok(())
  }

  /// `FindRoots`: list the garbage-collector roots as `(link, target)` pairs.
  ///
  /// # Errors
  ///
  /// Fails on I/O errors and daemon errors.
  pub async fn find_roots(&mut self) -> Result<Vec<Root>, Error> {
    self.start(op::FIND_ROOTS).await?;
    self.finish_quietly().await?;
    let n = read_count(&mut self.stream).await?;
    let mut roots = Vec::with_capacity(n.min(1024));
    for _ in 0..n {
      roots.push(Root {
        link:   read_string(&mut self.stream).await?,
        target: read_string(&mut self.stream).await?,
      });
    }
    Ok(roots)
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
    self.start(op::QUERY_REALISATION).await?;
    write_bytes(&mut self.stream, id).await?;
    self.finish_quietly().await?;
    Ok(read_strings(&mut self.stream).await?)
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
    self.start(op::REGISTER_DRV_OUTPUT).await?;
    write_bytes(&mut self.stream, realisation).await?;
    self.finish_quietly().await
  }

  /// `AddToStoreNar`: add a path whose metadata is already known, streaming
  /// `nar` as the framed NAR payload. `info.nar_size` is overwritten with the
  /// length of `nar`, which is what the daemon reads.
  ///
  /// # Errors
  ///
  /// Fails on I/O errors and daemon errors.
  pub async fn add_to_store_nar(
    &mut self,
    path: &str,
    info: &PathInfo,
    nar: &[u8],
    check_sigs: bool,
  ) -> Result<(), Error> {
    let mut info = info.clone();
    info.nar_size = nar.len() as u64;
    self.start(op::ADD_TO_STORE_NAR).await?;
    write_bytes(&mut self.stream, path).await?;
    info.write(&mut self.stream).await?;
    write_bool(&mut self.stream, false).await?; // repair
    write_bool(&mut self.stream, !check_sigs).await?;
    write_framed(&mut self.stream, nar, DUMP_CHUNK).await?;
    self.finish_quietly().await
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
    let mut payload = Vec::new();
    write_count(&mut payload, items.len()).await?;
    for (path, info, nar) in items {
      let mut info = info.clone();
      info.nar_size = nar.len() as u64;
      write_bytes(&mut payload, path).await?;
      info.write(&mut payload).await?;
      payload.extend_from_slice(nar);
    }
    self.start(op::ADD_MULTIPLE_TO_STORE).await?;
    write_bool(&mut self.stream, false).await?; // repair
    write_bool(&mut self.stream, !check_sigs).await?;
    write_framed(&mut self.stream, &payload, DUMP_CHUNK).await?;
    self.finish_quietly().await
  }
}
