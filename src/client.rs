//! A worker protocol client, for talking to a nix-daemon or a remote store.

use std::io;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufStream};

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
  PathInfo,
  framed::{copy_framed, write_framed, write_frames},
  handshake::{self, ServerHello, Trust},
  nar,
  op,
  server::{Missing, Root},
  stderr::{Message, read_message},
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

const DUMP_CHUNK: usize = 64 << 10;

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
}
