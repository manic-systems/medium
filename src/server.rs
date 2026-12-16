//! The server side of the worker protocol: decode ops, hand them to a
//! [`Handler`], encode the replies.

use std::{io, pin::pin};

use tokio::io::{
  AsyncBufReadExt,
  AsyncRead,
  AsyncReadExt,
  AsyncWrite,
  AsyncWriteExt,
  BufReader,
  BufWriter,
  copy,
  join,
  sink,
};

use crate::{
  BasicDerivation,
  BuildMode,
  BuildResult,
  BuildStatus,
  ClientSettings,
  DerivedPath,
  Error,
  FramedReader,
  KeyedBuildResult,
  PathInfo,
  handshake,
  op,
  stderr::{Logger, Message, write_message},
  wire::{
    invalid,
    read_bool,
    read_count,
    read_string,
    read_strings,
    read_u64,
    write_bool,
    write_bytes,
    write_count,
    write_string_map,
    write_strings,
    write_u64,
  },
};

/// Why an op failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpError {
  /// The op failed; the message goes to the client and the connection stays
  /// open.
  Failed(String),
  /// The op failed and the connection cannot continue; the message goes to
  /// the client, then [`serve`] returns an error.
  Fatal(String),
}

impl OpError {
  /// A recoverable failure: the message goes to the client and the connection
  /// stays open.
  pub fn failed(message: impl Into<String>) -> Self {
    Self::Failed(message.into())
  }
}

/// A byte stream an op reads from the client, such as a NAR.
pub type Source<'a> = dyn AsyncRead + Unpin + 'a;

/// Arguments of `AddToStore`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddToStore {
  /// Store path name, the part after the hash.
  pub name:       String,
  /// Content-addressing method string, such as `fixed:r:sha256`.
  pub method:     String,
  /// References the new path should record.
  pub references: Vec<String>,
}

/// Result of `QueryMissing`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Missing {
  /// Targets that need to be built.
  pub will_build:      Vec<String>,
  /// Targets that can be substituted.
  pub will_substitute: Vec<String>,
  /// Targets whose status could not be determined.
  pub unknown:         Vec<String>,
  /// Total download size of the substitutable targets, in bytes.
  pub download_size:   u64,
  /// Total NAR size of the substitutable targets, in bytes.
  pub nar_size:        u64,
}

/// A garbage-collector root: a filesystem link and the store path it keeps
/// alive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Root {
  /// The link that holds the root, such as a GC-roots symlink.
  pub link:   String,
  /// The store path the link protects.
  pub target: String,
}

/// Streams a NAR to the client as the result of `NarFromPath`.
pub struct NarOut<'a> {
  w:       &'a mut (dyn AsyncWrite + Unpin + 'a),
  started: bool,
}

impl NarOut<'_> {
  /// Send the next part of the NAR.
  ///
  /// # Errors
  ///
  /// Fails if the client connection fails.
  pub async fn write(&mut self, chunk: &[u8]) -> io::Result<()> {
    if !self.started {
      write_message(self.w, &Message::Last).await?;
      self.started = true;
    }
    self.w.write_all(chunk).await
  }
}

/// Implements the ops medium supports. Argument decoding, reply encoding, mode
/// checks and stream draining are done by [`serve`].
#[allow(async_fn_in_trait)]
pub trait Handler {
  /// Whether `path` is present and valid.
  async fn is_valid_path(&mut self, path: String) -> Result<bool, OpError>;

  /// Store a content-addressed dump. `dump` is the rest of the framed
  /// stream; anything left unread is drained.
  async fn add_to_store(
    &mut self,
    request: AddToStore,
    dump: &mut Source<'_>,
  ) -> Result<(String, PathInfo), OpError>;

  /// Make sure `path` is valid, substituting it if necessary.
  async fn ensure_path(&mut self, path: String) -> Result<(), OpError>;

  /// Protect `path` from garbage collection for the connection's lifetime.
  /// The default is a no-op, for stores without a collector.
  async fn add_temp_root(&mut self, _path: String) -> Result<(), OpError> {
    Ok(())
  }

  /// Register an indirect garbage-collector root pointing at `path`. The
  /// default is a no-op, for stores without a collector.
  async fn add_indirect_root(&mut self, _path: String) -> Result<(), OpError> {
    Ok(())
  }

  /// List the garbage-collector roots as `(link, target)` pairs. The default
  /// returns none.
  async fn find_roots(&mut self) -> Result<Vec<Root>, OpError> {
    Ok(Vec::new())
  }

  /// Apply the client's build settings. The default ignores them.
  async fn set_options(
    &mut self,
    _settings: ClientSettings,
  ) -> Result<(), OpError> {
    Ok(())
  }

  /// Metadata of `path`, or `None` if it is not valid.
  async fn query_path_info(
    &mut self,
    path: String,
  ) -> Result<Option<PathInfo>, OpError>;

  /// The valid path whose hash part is `hash_part`, if any. The default
  /// returns none.
  async fn query_path_from_hash_part(
    &mut self,
    _hash_part: String,
  ) -> Result<Option<String>, OpError> {
    Ok(None)
  }

  /// Filter `paths` down to the ones that are valid, substituting first if
  /// `substitute` is set.
  async fn query_valid_paths(
    &mut self,
    paths: Vec<String>,
    substitute: bool,
  ) -> Result<Vec<String>, OpError>;

  /// Filter `paths` to those available from a substituter. The default
  /// returns none.
  async fn query_substitutable_paths(
    &mut self,
    _paths: Vec<String>,
  ) -> Result<Vec<String>, OpError> {
    Ok(Vec::new())
  }

  /// Paths that directly reference `path`. The default returns none.
  async fn query_referrers(
    &mut self,
    _path: String,
  ) -> Result<Vec<String>, OpError> {
    Ok(Vec::new())
  }

  /// Derivations known to produce `path`. The default returns none.
  async fn query_valid_derivers(
    &mut self,
    _path: String,
  ) -> Result<Vec<String>, OpError> {
    Ok(Vec::new())
  }

  /// Attach `sigs` to the valid path `path`. The default is a no-op.
  async fn add_signatures(
    &mut self,
    _path: String,
    _sigs: Vec<String>,
  ) -> Result<(), OpError> {
    Ok(())
  }

  /// Build a derivation in normal mode.
  async fn build_derivation(
    &mut self,
    drv_path: String,
    drv: BasicDerivation,
    log: &mut Logger<'_>,
  ) -> Result<BuildResult, OpError>;

  /// Stream a NAR. Errors after the first write end the connection.
  async fn nar_from_path(
    &mut self,
    path: String,
    out: &mut NarOut<'_>,
  ) -> Result<(), OpError>;

  /// Store a NAR whose metadata the client already knows. Also drives each
  /// item of `AddMultipleToStore`.
  async fn add_to_store_nar(
    &mut self,
    path: String,
    info: PathInfo,
    nar: &mut Source<'_>,
  ) -> Result<(), OpError>;

  /// Classify `targets` into to-build, to-substitute and unknown.
  async fn query_missing(
    &mut self,
    targets: Vec<DerivedPath>,
  ) -> Result<Missing, OpError>;

  /// Output names to store paths, or `None` for unresolved outputs.
  async fn query_derivation_output_map(
    &mut self,
    drv_path: String,
  ) -> Result<Vec<(String, Option<String>)>, OpError>;

  /// Realisations of the content-addressed derivation output `id`, each the
  /// realisation's JSON serialisation. The default returns none.
  ///
  /// `id` is a `DrvOutput`, `hash!output-name`. medium always negotiates a
  /// protocol new enough (1.31) to carry full realisations rather than bare
  /// output paths.
  async fn query_realisation(
    &mut self,
    _id: String,
  ) -> Result<Vec<String>, OpError> {
    Ok(Vec::new())
  }

  /// Record a content-addressed realisation, given as its JSON
  /// serialisation. The default is a no-op.
  ///
  /// medium always negotiates protocol 1.31 or newer, where the realisation
  /// is sent as one JSON value rather than an id and output path.
  async fn register_drv_output(
    &mut self,
    _realisation: String,
  ) -> Result<(), OpError> {
    Ok(())
  }

  /// Build targets in normal mode, one result per target in order. Serves
  /// both `BuildPaths` and `BuildPathsWithResults`.
  async fn build_paths(
    &mut self,
    targets: Vec<DerivedPath>,
    log: &mut Logger<'_>,
  ) -> Result<Vec<KeyedBuildResult>, OpError>;
}

const BAD_MODE: &str = "medium: only normal build mode is supported";

/// What to send after the stderr messages of a successful op.
enum Reply {
  None,
  Bool(bool),
  One,
  Strings(Vec<String>),
  OptionalPath(Option<String>),
  Roots(Vec<Root>),
  PathInfo(Option<PathInfo>),
  ValidPathInfo(String, PathInfo),
  Missing(Missing),
  OutputMap(Vec<(String, Option<String>)>),
  BuildResult(BuildResult),
  KeyedBuildResults(Vec<KeyedBuildResult>),
  /// The handler streamed the result itself.
  Streamed,
}

/// How an op ended.
enum Outcome {
  Reply(Reply),
  Failed(String),
  /// The client hung up while the op was running.
  HungUp,
}

/// Serve one client connection: handshake, then ops until the client closes
/// the connection.
///
/// # Errors
///
/// Fails on handshake errors, malformed requests, unknown ops, I/O errors,
/// and [`OpError::Fatal`].
pub async fn serve<R, W, H>(
  reader: R,
  writer: W,
  daemon_version: &str,
  handler: &mut H,
) -> Result<(), Error>
where
  R: AsyncRead + Unpin,
  W: AsyncWrite + Unpin,
  H: Handler,
{
  let mut reader = BufReader::new(reader);
  let mut writer = BufWriter::new(writer);
  handshake::server(&mut join(&mut reader, &mut writer), daemon_version)
    .await?;

  loop {
    let opcode = match read_u64(&mut reader).await {
      Ok(n) => n,
      Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
      Err(e) => return Err(e.into()),
    };
    let outcome = match run_op(opcode, &mut reader, &mut writer, handler).await
    {
      Ok(outcome) => outcome,
      Err(OpFailure::Fatal(message)) => {
        write_message(&mut writer, &Message::Error(message.clone())).await?;
        writer.flush().await?;
        return Err(Error::Aborted(message));
      },
      Err(OpFailure::Connection(e)) => return Err(e),
    };
    match outcome {
      Outcome::HungUp => return Ok(()),
      Outcome::Failed(message) => {
        write_message(&mut writer, &Message::Error(message)).await?;
      },
      Outcome::Reply(reply) => {
        if !matches!(reply, Reply::Streamed) {
          write_message(&mut writer, &Message::Last).await?;
        }
        write_reply(&mut writer, reply).await?;
      },
    }
    writer.flush().await?;
  }
}

/// Why an op ended the session.
enum OpFailure {
  /// Tell the client, then stop.
  Fatal(String),
  /// The connection itself is unusable.
  Connection(Error),
}

impl From<io::Error> for OpFailure {
  fn from(e: io::Error) -> Self {
    Self::Connection(e.into())
  }
}

/// Turn a handler result into an outcome, keeping fatal errors apart.
fn outcome<T>(
  result: Result<T, OpError>,
  reply: impl FnOnce(T) -> Reply,
) -> Result<Outcome, OpFailure> {
  match result {
    Ok(value) => Ok(Outcome::Reply(reply(value))),
    Err(OpError::Failed(message)) => Ok(Outcome::Failed(message)),
    Err(OpError::Fatal(message)) => Err(OpFailure::Fatal(message)),
  }
}

/// Run `fut` while watching for the client closing its side of the
/// connection. Returns `None` if it did.
async fn unless_hung_up<R, F>(
  reader: &mut BufReader<R>,
  fut: F,
) -> Option<F::Output>
where
  R: AsyncRead + Unpin,
  F: Future,
{
  let mut fut = pin!(fut);
  let mut watching = true;
  loop {
    tokio::select! {
      biased;
      out = &mut fut => return Some(out),
      buffered = reader.fill_buf(), if watching => match buffered {
        Ok([]) | Err(_) => return None,
        Ok(_) => watching = false,
      },
    }
  }
}

#[allow(clippy::too_many_lines)]
async fn run_op<R, W, H>(
  opcode: u64,
  reader: &mut BufReader<R>,
  writer: &mut W,
  handler: &mut H,
) -> Result<Outcome, OpFailure>
where
  R: AsyncRead + Unpin,
  W: AsyncWrite + Unpin,
  H: Handler,
{
  match opcode {
    op::IS_VALID_PATH => {
      let path = read_string(reader).await?;
      outcome(handler.is_valid_path(path).await, Reply::Bool)
    },
    op::ADD_TO_STORE => {
      let request = AddToStore {
        name:       read_string(reader).await?,
        method:     read_string(reader).await?,
        references: read_strings(reader).await?,
      };
      read_bool(reader).await?; // repair
      let mut dump = FramedReader::new(reader);
      let result = handler.add_to_store(request, &mut dump).await;
      dump.drain().await?;
      outcome(result, |(path, info)| Reply::ValidPathInfo(path, info))
    },
    op::BUILD_PATHS => {
      let targets = DerivedPath::read_list(reader).await?;
      if read_u64(reader).await? != u64::from(BuildMode::Normal) {
        return Ok(Outcome::Failed(BAD_MODE.into()));
      }
      let mut log = Logger::new(writer);
      let Some(result) =
        unless_hung_up(reader, handler.build_paths(targets, &mut log)).await
      else {
        return Ok(Outcome::HungUp);
      };
      match result {
        Ok(results) => {
          let failed = results.iter().find(|r| !r.result.status.is_success());
          Ok(match failed {
            None => Outcome::Reply(Reply::One),
            Some(r) if !r.result.error_msg.is_empty() => {
              Outcome::Failed(r.result.error_msg.clone())
            },
            Some(r) => Outcome::Failed(format!("build of '{}' failed", r.path)),
          })
        },
        Err(e) => outcome(Err::<(), _>(e), |()| Reply::None),
      }
    },
    op::ENSURE_PATH => {
      let path = read_string(reader).await?;
      outcome(handler.ensure_path(path).await, |()| Reply::One)
    },
    op::ADD_TEMP_ROOT => {
      let path = read_string(reader).await?;
      outcome(handler.add_temp_root(path).await, |()| Reply::One)
    },
    op::ADD_INDIRECT_ROOT => {
      let path = read_string(reader).await?;
      outcome(handler.add_indirect_root(path).await, |()| Reply::One)
    },
    op::FIND_ROOTS => outcome(handler.find_roots().await, Reply::Roots),
    op::QUERY_REFERRERS => {
      let path = read_string(reader).await?;
      outcome(handler.query_referrers(path).await, Reply::Strings)
    },
    op::QUERY_VALID_DERIVERS => {
      let path = read_string(reader).await?;
      outcome(handler.query_valid_derivers(path).await, Reply::Strings)
    },
    op::QUERY_PATH_FROM_HASH_PART => {
      let hash_part = read_string(reader).await?;
      outcome(
        handler.query_path_from_hash_part(hash_part).await,
        Reply::OptionalPath,
      )
    },
    op::ADD_SIGNATURES => {
      let path = read_string(reader).await?;
      let sigs = read_strings(reader).await?;
      outcome(handler.add_signatures(path, sigs).await, |()| Reply::One)
    },
    op::QUERY_REALISATION => {
      let id = read_string(reader).await?;
      outcome(handler.query_realisation(id).await, Reply::Strings)
    },
    op::REGISTER_DRV_OUTPUT => {
      let realisation = read_string(reader).await?;
      outcome(handler.register_drv_output(realisation).await, |()| {
        Reply::None
      })
    },
    op::SET_OPTIONS => {
      let settings = ClientSettings::read(reader).await?;
      outcome(handler.set_options(settings).await, |()| Reply::None)
    },
    op::QUERY_PATH_INFO => {
      let path = read_string(reader).await?;
      outcome(handler.query_path_info(path).await, Reply::PathInfo)
    },
    op::QUERY_VALID_PATHS => {
      let paths = read_strings(reader).await?;
      let substitute = read_bool(reader).await?;
      outcome(
        handler.query_valid_paths(paths, substitute).await,
        Reply::Strings,
      )
    },
    op::QUERY_SUBSTITUTABLE_PATHS => {
      let paths = read_strings(reader).await?;
      outcome(
        handler.query_substitutable_paths(paths).await,
        Reply::Strings,
      )
    },
    op::BUILD_DERIVATION => {
      let drv_path = read_string(reader).await?;
      let drv = BasicDerivation::read(reader).await?;
      if read_u64(reader).await? != u64::from(BuildMode::Normal) {
        return Ok(Outcome::Reply(Reply::BuildResult(BuildResult::failure(
          BuildStatus::MiscFailure,
          BAD_MODE,
        ))));
      }
      let mut log = Logger::new(writer);
      let Some(result) = unless_hung_up(
        reader,
        handler.build_derivation(drv_path, drv, &mut log),
      )
      .await
      else {
        return Ok(Outcome::HungUp);
      };
      outcome(result, Reply::BuildResult)
    },
    op::NAR_FROM_PATH => {
      let path = read_string(reader).await?;
      let mut out = NarOut {
        w:       writer,
        started: false,
      };
      let result = handler.nar_from_path(path, &mut out).await;
      match result {
        Ok(()) if !out.started => Ok(Outcome::Reply(Reply::None)),
        Ok(()) => Ok(Outcome::Reply(Reply::Streamed)),
        Err(OpError::Failed(message)) if !out.started => {
          Ok(Outcome::Failed(message))
        },
        Err(OpError::Fatal(message)) if !out.started => {
          Err(OpFailure::Fatal(message))
        },
        // Part of the NAR is out; the client cannot tell an error from data.
        Err(OpError::Failed(message) | OpError::Fatal(message)) => {
          Err(OpFailure::Connection(Error::Aborted(message)))
        },
      }
    },
    op::ADD_TO_STORE_NAR => {
      let path = read_string(reader).await?;
      let info = PathInfo::read(reader).await?;
      read_bool(reader).await?; // repair
      read_bool(reader).await?; // dontCheckSigs
      let mut nar = FramedReader::new(reader);
      let result = handler.add_to_store_nar(path, info, &mut nar).await;
      nar.drain().await?;
      outcome(result, |()| Reply::None)
    },
    op::QUERY_MISSING => {
      let targets = DerivedPath::read_list(reader).await?;
      outcome(handler.query_missing(targets).await, Reply::Missing)
    },
    op::QUERY_DERIVATION_OUTPUT_MAP => {
      let drv_path = read_string(reader).await?;
      outcome(
        handler.query_derivation_output_map(drv_path).await,
        Reply::OutputMap,
      )
    },
    op::ADD_MULTIPLE_TO_STORE => {
      read_bool(reader).await?; // repair
      read_bool(reader).await?; // dontCheckSigs
      let mut stream = FramedReader::new(reader);
      let result = add_multiple(&mut stream, handler).await;
      stream.drain().await?;
      // The stream is drained, so a malformed item only fails this op.
      match result {
        Ok(()) => Ok(Outcome::Reply(Reply::None)),
        Err(AddMultipleError::Op(e)) => {
          outcome(Err::<(), _>(e), |()| Reply::None)
        },
        Err(AddMultipleError::Io(e)) => Ok(Outcome::Failed(e.to_string())),
      }
    },
    op::BUILD_PATHS_WITH_RESULTS => {
      let targets = DerivedPath::read_list(reader).await?;
      if read_u64(reader).await? != u64::from(BuildMode::Normal) {
        let results = targets
          .into_iter()
          .map(|path| {
            KeyedBuildResult {
              path,
              result: BuildResult::failure(BuildStatus::MiscFailure, BAD_MODE),
            }
          })
          .collect();
        return Ok(Outcome::Reply(Reply::KeyedBuildResults(results)));
      }
      let mut log = Logger::new(writer);
      let Some(result) =
        unless_hung_up(reader, handler.build_paths(targets, &mut log)).await
      else {
        return Ok(Outcome::HungUp);
      };
      outcome(result, Reply::KeyedBuildResults)
    },
    other => {
      Err(OpFailure::Fatal(format!(
        "medium: unsupported operation {other}"
      )))
    },
  }
}

enum AddMultipleError {
  Op(OpError),
  Io(io::Error),
}

async fn add_multiple<R, H>(
  stream: &mut FramedReader<'_, R>,
  handler: &mut H,
) -> Result<(), AddMultipleError>
where
  R: AsyncRead + Unpin + ?Sized,
  H: Handler,
{
  let count = read_count(stream).await.map_err(AddMultipleError::Io)?;
  for _ in 0..count {
    let path = read_string(stream).await.map_err(AddMultipleError::Io)?;
    let info = PathInfo::read(stream).await.map_err(AddMultipleError::Io)?;
    // The NAR follows inline and only `narSize` says where it ends.
    if info.nar_size == 0 {
      return Err(AddMultipleError::Io(invalid(format!(
        "{path} has no NAR size"
      ))));
    }
    let mut nar = (&mut *stream).take(info.nar_size);
    handler
      .add_to_store_nar(path, info, &mut nar)
      .await
      .map_err(AddMultipleError::Op)?;
    copy(&mut nar, &mut sink())
      .await
      .map_err(AddMultipleError::Io)?;
  }
  Ok(())
}

async fn write_reply<W>(w: &mut W, reply: Reply) -> io::Result<()>
where
  W: AsyncWrite + Unpin,
{
  match reply {
    Reply::None | Reply::Streamed => Ok(()),
    Reply::Bool(b) => write_bool(w, b).await,
    Reply::One => write_u64(w, 1).await,
    Reply::Strings(paths) => write_strings(w, &paths).await,
    Reply::OptionalPath(path) => write_bytes(w, path.unwrap_or_default()).await,
    Reply::Roots(roots) => {
      write_count(w, roots.len()).await?;
      for root in &roots {
        write_bytes(w, &root.link).await?;
        write_bytes(w, &root.target).await?;
      }
      Ok(())
    },
    Reply::PathInfo(None) => write_u64(w, 0).await,
    Reply::PathInfo(Some(info)) => {
      write_u64(w, 1).await?;
      info.write(w).await
    },
    Reply::ValidPathInfo(path, info) => {
      write_bytes(w, path).await?;
      info.write(w).await
    },
    Reply::Missing(missing) => {
      write_strings(w, &missing.will_build).await?;
      write_strings(w, &missing.will_substitute).await?;
      write_strings(w, &missing.unknown).await?;
      write_u64(w, missing.download_size).await?;
      write_u64(w, missing.nar_size).await
    },
    Reply::OutputMap(outputs) => {
      write_string_map(
        w,
        outputs
          .iter()
          .map(|(k, v)| (k.as_str(), v.as_deref().unwrap_or_default())),
      )
      .await
    },
    Reply::BuildResult(result) => result.write(w).await,
    Reply::KeyedBuildResults(results) => {
      write_count(w, results.len()).await?;
      for result in &results {
        result.write(w).await?;
      }
      Ok(())
    },
  }
}
