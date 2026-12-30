use std::{collections::HashMap, io};

use medium::{
  AddToStore,
  BasicDerivation,
  BuildMode,
  BuildResult,
  BuildStatus,
  Client,
  DerivedPath,
  Error,
  Handler,
  Missing,
  NarOut,
  OpError,
  PathInfo,
  Root,
  Source,
  ca,
  handshake,
  op,
  serve,
  stderr::{
    ACT_POST_BUILD_HOOK,
    Field,
    LVL_INFO,
    Logger,
    Message,
    RES_POST_BUILD_LOG_LINE,
    read_message,
  },
  wire::{read_bool, write_bool, write_bytes, write_count, write_u64},
  write_framed,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex, split};

#[derive(Default)]
struct Store {
  nars:         HashMap<String, Vec<u8>>,
  sigs:         HashMap<String, Vec<String>>,
  temp_roots:   Vec<String>,
  realisations: Vec<String>,
  upload:       UploadBehavior,
  download:     DownloadBehavior,
}

#[derive(Default)]
enum UploadBehavior {
  #[default]
  Read,
  Ignore,
  Fail,
  Fatal,
}

#[derive(Default)]
enum DownloadBehavior {
  #[default]
  Read,
  Empty,
  EmptyWrite,
  FailBefore,
  FailAfter,
}

#[allow(
  clippy::unused_async_trait_impl,
  reason = "the test handler implements the async Handler trait"
)]
impl Handler for Store {
  async fn is_valid_path(&mut self, path: String) -> Result<bool, OpError> {
    Ok(self.nars.contains_key(&path))
  }

  async fn add_to_store(
    &mut self,
    request: AddToStore,
    dump: &mut Source<'_>,
  ) -> Result<(String, PathInfo), OpError> {
    let mut bytes = Vec::new();
    dump
      .read_to_end(&mut bytes)
      .await
      .map_err(|e| OpError::failed(e.to_string()))?;
    let path = format!(
      "/nix/store/00000000000000000000000000000000-{}",
      request.name
    );
    let info = PathInfo {
      nar_size: bytes.len() as u64,
      ..PathInfo::default()
    };
    self.nars.insert(path.clone(), bytes);
    Ok((path, info))
  }

  async fn ensure_path(&mut self, _: String) -> Result<(), OpError> {
    Ok(())
  }

  async fn add_temp_root(&mut self, path: String) -> Result<(), OpError> {
    self.temp_roots.push(path);
    Ok(())
  }

  async fn query_path_info(
    &mut self,
    _: String,
  ) -> Result<Option<PathInfo>, OpError> {
    Ok(None)
  }

  async fn query_path_from_hash_part(
    &mut self,
    hash_part: String,
  ) -> Result<Option<String>, OpError> {
    Ok(Some(format!("/nix/store/{hash_part}-x")))
  }

  async fn query_valid_paths(
    &mut self,
    paths: Vec<String>,
    _: bool,
  ) -> Result<Vec<String>, OpError> {
    Ok(
      paths
        .into_iter()
        .filter(|p| self.nars.contains_key(p))
        .collect(),
    )
  }

  async fn query_referrers(
    &mut self,
    path: String,
  ) -> Result<Vec<String>, OpError> {
    Ok(vec![format!("{path}.referrer")])
  }

  async fn query_valid_derivers(
    &mut self,
    path: String,
  ) -> Result<Vec<String>, OpError> {
    Ok(vec![format!("{path}.drv")])
  }

  async fn add_signatures(
    &mut self,
    path: String,
    sigs: Vec<String>,
  ) -> Result<(), OpError> {
    self.sigs.insert(path, sigs);
    Ok(())
  }

  async fn find_roots(&mut self) -> Result<Vec<Root>, OpError> {
    Ok(vec![Root {
      link:   "/nix/var/nix/gcroots/x".into(),
      target: "/nix/store/00000000000000000000000000000000-x".into(),
    }])
  }

  async fn query_realisation(
    &mut self,
    id: String,
  ) -> Result<Vec<String>, OpError> {
    Ok(vec![format!("{{\"id\":\"{id}\"}}")])
  }

  async fn register_drv_output(
    &mut self,
    realisation: String,
  ) -> Result<(), OpError> {
    self.realisations.push(realisation);
    Ok(())
  }

  async fn build_derivation(
    &mut self,
    _: String,
    _: BasicDerivation,
    _: &mut Logger<'_>,
  ) -> Result<BuildResult, OpError> {
    Err(OpError::failed("no builder"))
  }

  async fn nar_from_path(
    &mut self,
    path: String,
    out: &mut NarOut<'_>,
  ) -> Result<(), OpError> {
    match self.download {
      DownloadBehavior::Read => {},
      DownloadBehavior::Empty => return Ok(()),
      DownloadBehavior::EmptyWrite => {
        out
          .write(&[])
          .await
          .map_err(|e| OpError::Fatal(e.to_string()))?;
        return Ok(());
      },
      DownloadBehavior::FailBefore => return Err(OpError::failed("no NAR")),
      DownloadBehavior::FailAfter => {
        out
          .write(&[42; 16 * 1024])
          .await
          .map_err(|e| OpError::Fatal(e.to_string()))?;
        return Err(OpError::failed("NAR source failed"));
      },
    }
    let nar = self
      .nars
      .get(&path)
      .ok_or_else(|| OpError::failed(format!("no such path {path}")))?;
    out
      .write(nar)
      .await
      .map_err(|e| OpError::Fatal(e.to_string()))
  }

  async fn add_to_store_nar(
    &mut self,
    path: String,
    _: PathInfo,
    nar: &mut Source<'_>,
  ) -> Result<(), OpError> {
    match self.upload {
      UploadBehavior::Read => {},
      UploadBehavior::Ignore => return Ok(()),
      UploadBehavior::Fail => return Err(OpError::failed("upload rejected")),
      UploadBehavior::Fatal => {
        return Err(OpError::Fatal("fatal upload".into()));
      },
    }
    let mut bytes = Vec::new();
    nar
      .read_to_end(&mut bytes)
      .await
      .map_err(|e| OpError::failed(e.to_string()))?;
    self.nars.insert(path, bytes);
    Ok(())
  }

  async fn query_missing(
    &mut self,
    targets: Vec<DerivedPath>,
  ) -> Result<Missing, OpError> {
    Ok(Missing {
      will_build: targets.iter().map(ToString::to_string).collect(),
      ..Missing::default()
    })
  }

  async fn query_derivation_output_map(
    &mut self,
    drv_path: String,
  ) -> Result<Vec<(String, Option<String>)>, OpError> {
    Ok(vec![("out".into(), Some(drv_path))])
  }

  async fn build_paths(
    &mut self,
    targets: Vec<DerivedPath>,
    _: &mut Logger<'_>,
  ) -> Result<Vec<medium::KeyedBuildResult>, OpError> {
    Ok(
      targets
        .into_iter()
        .map(|path| {
          medium::KeyedBuildResult {
            path,
            result: BuildResult {
              status: BuildStatus::AlreadyValid,
              ..BuildResult::default()
            },
          }
        })
        .collect(),
    )
  }
}

fn sample_nar() -> Vec<u8> {
  let body = b"hello";
  [&ca::file_nar_header(5), &body[..], &ca::file_nar_trailer(5)].concat()
}

#[tokio::test]
async fn handshake_and_ops() {
  let (client_io, server_io) = duplex(64 * 1024);
  let (sr, sw) = split(server_io);
  let mut store = Store::default();

  let server = async move { serve(sr, sw, "medium test", &mut store).await };

  let client = async move {
    let mut client = Client::connect(client_io).await.unwrap();
    assert_eq!(client.daemon_version(), "medium test");

    let targets =
      vec!["/nix/store/xxx-foo.drv!out".parse::<DerivedPath>().unwrap()];
    let missing = client.query_missing(&targets).await.unwrap();
    assert_eq!(missing.will_build, vec![
      "/nix/store/xxx-foo.drv!out".to_owned()
    ]);

    let nar = sample_nar();
    let (path, info) = client
      .add_to_store("hello", "fixed:r:sha256", &[], &nar)
      .await
      .unwrap();
    assert_eq!(info.nar_size, nar.len() as u64);
    assert!(client.is_valid_path(&path).await.unwrap());

    let mut out = Vec::new();
    client.nar_from_path(&path, &mut out).await.unwrap();
    assert_eq!(out, nar);

    let referrers = client.query_referrers(&path).await.unwrap();
    assert_eq!(referrers, vec![format!("{path}.referrer")]);

    let derivers = client.query_valid_derivers(&path).await.unwrap();
    assert_eq!(derivers, vec![format!("{path}.drv")]);

    let from_hash = client.query_path_from_hash_part("abc123").await.unwrap();
    assert_eq!(from_hash.as_deref(), Some("/nix/store/abc123-x"));

    client
      .add_signatures(&path, &["cache.nixos.org-1:sig".into()])
      .await
      .unwrap();

    client.add_temp_root(&path).await.unwrap();
    client.add_indirect_root(&path).await.unwrap();

    let roots = client.find_roots().await.unwrap();
    assert_eq!(roots.len(), 1);
    assert_eq!(roots[0].link, "/nix/var/nix/gcroots/x");

    let id = "sha256:0000000000000000000000000000000000000000000000000000000000000000!out";
    let realisations = client.query_realisation(id).await.unwrap();
    assert_eq!(realisations, vec![format!("{{\"id\":\"{id}\"}}")]);
    client
      .register_drv_output(&format!("{{\"id\":\"{id}\"}}"))
      .await
      .unwrap();

    let nar2 = sample_nar();
    let nar_path = "/nix/store/11111111111111111111111111111111-nar";
    let info = PathInfo {
      nar_size: nar2.len() as u64,
      ..PathInfo::default()
    };
    client
      .add_to_store_nar(nar_path, &info, &mut nar2.as_slice(), true)
      .await
      .unwrap();
    assert!(client.is_valid_path(nar_path).await.unwrap());

    let multi_path = "/nix/store/22222222222222222222222222222222-multi";
    client
      .add_multiple_to_store(
        &[(multi_path.into(), PathInfo::default(), sample_nar())],
        true,
      )
      .await
      .unwrap();
    assert!(client.is_valid_path(multi_path).await.unwrap());

    let results = client
      .build_paths_with_results(&targets, BuildMode::Normal, async |_| {})
      .await
      .unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].result.status, BuildStatus::AlreadyValid);
  };

  let (server_result, ()) = tokio::join!(server, client);
  server_result.unwrap();
}

async fn assert_next_request_aligned(stream: &mut DuplexStream) {
  write_u64(stream, op::IS_VALID_PATH).await.unwrap();
  write_bytes(stream, "present").await.unwrap();
  assert_eq!(read_message(stream).await.unwrap(), Message::Last);
  assert!(read_bool(stream).await.unwrap());
}

fn failure_store(upload: UploadBehavior, download: DownloadBehavior) -> Store {
  Store {
    nars: HashMap::from([("present".into(), sample_nar())]),
    upload,
    download,
    ..Store::default()
  }
}

async fn send_single_upload(
  stream: &mut DuplexStream,
  size: u64,
  bytes: &[u8],
) {
  write_u64(stream, op::ADD_TO_STORE_NAR).await.unwrap();
  write_bytes(stream, "uploaded").await.unwrap();
  PathInfo {
    nar_size: size,
    ..PathInfo::default()
  }
  .write(stream)
  .await
  .unwrap();
  write_bool(stream, false).await.unwrap();
  write_bool(stream, true).await.unwrap();
  write_framed(stream, bytes, 2).await.unwrap();
}

async fn send_multiple_upload(
  stream: &mut DuplexStream,
  items: &[(&str, u64, &[u8])],
) {
  let mut payload = Vec::new();
  write_count(&mut payload, items.len()).await.unwrap();
  for (path, size, bytes) in items {
    write_bytes(&mut payload, path).await.unwrap();
    PathInfo {
      nar_size: *size,
      ..PathInfo::default()
    }
    .write(&mut payload)
    .await
    .unwrap();
    payload.extend_from_slice(bytes);
  }
  write_u64(stream, op::ADD_MULTIPLE_TO_STORE).await.unwrap();
  write_bool(stream, false).await.unwrap();
  write_bool(stream, true).await.unwrap();
  write_framed(stream, &payload, 3).await.unwrap();
}

#[tokio::test]
async fn single_upload_size_mismatch_fails_and_preserves_next_request() {
  for size in [2, 4] {
    let (mut client, server) = duplex(64 * 1024);
    let (reader, writer) = split(server);
    let mut store =
      failure_store(UploadBehavior::Ignore, DownloadBehavior::Read);
    let server = serve(reader, writer, "test", &mut store);
    let client = async move {
      handshake::client(&mut client).await.unwrap();
      send_single_upload(&mut client, size, b"abc").await;
      assert!(matches!(
        read_message(&mut client).await.unwrap(),
        Message::Error(_)
      ));
      assert_next_request_aligned(&mut client).await;
    };
    let (result, ()) = tokio::join!(server, client);
    result.unwrap();
  }
}

#[tokio::test]
async fn single_upload_handler_cannot_read_past_declared_size() {
  let (mut client, server) = duplex(64 * 1024);
  let (reader, writer) = split(server);
  let mut store = failure_store(UploadBehavior::Read, DownloadBehavior::Read);
  let server = serve(reader, writer, "test", &mut store);
  let client = async move {
    handshake::client(&mut client).await.unwrap();
    send_single_upload(&mut client, 2, b"abc").await;
    assert!(matches!(
      read_message(&mut client).await.unwrap(),
      Message::Error(_)
    ));
    assert_next_request_aligned(&mut client).await;
  };
  let (result, ()) = tokio::join!(server, client);
  result.unwrap();
  assert_eq!(store.nars.get("uploaded").unwrap(), b"ab");
}

#[tokio::test]
async fn truncated_final_batch_item_fails_after_early_handler_return() {
  let (mut client, server) = duplex(64 * 1024);
  let (reader, writer) = split(server);
  let mut store = failure_store(UploadBehavior::Ignore, DownloadBehavior::Read);
  let server = serve(reader, writer, "test", &mut store);
  let client = async move {
    handshake::client(&mut client).await.unwrap();
    send_multiple_upload(&mut client, &[
      ("first", 3, b"abc"),
      ("last", 4, b"def"),
    ])
    .await;
    assert!(matches!(
      read_message(&mut client).await.unwrap(),
      Message::Error(_)
    ));
    assert_next_request_aligned(&mut client).await;
  };
  let (result, ()) = tokio::join!(server, client);
  result.unwrap();
}

#[tokio::test]
async fn rejected_uploads_drain_payload_and_remaining_batch_items() {
  let (mut client, server) = duplex(64 * 1024);
  let (reader, writer) = split(server);
  let mut store = failure_store(UploadBehavior::Fail, DownloadBehavior::Read);
  let server = serve(reader, writer, "test", &mut store);
  let client = async move {
    handshake::client(&mut client).await.unwrap();
    send_single_upload(&mut client, 3, b"abc").await;
    assert!(matches!(
      read_message(&mut client).await.unwrap(),
      Message::Error(_)
    ));
    assert_next_request_aligned(&mut client).await;
    send_multiple_upload(&mut client, &[
      ("first", 3, b"abc"),
      ("last", 3, b"def"),
    ])
    .await;
    assert!(matches!(
      read_message(&mut client).await.unwrap(),
      Message::Error(_)
    ));
    assert_next_request_aligned(&mut client).await;
  };
  let (result, ()) = tokio::join!(server, client);
  result.unwrap();
}

#[tokio::test]
async fn empty_or_failed_nar_response_preserves_next_request() {
  for download in [
    DownloadBehavior::Empty,
    DownloadBehavior::EmptyWrite,
    DownloadBehavior::FailBefore,
  ] {
    let (mut client, server) = duplex(64 * 1024);
    let (reader, writer) = split(server);
    let mut store = failure_store(UploadBehavior::Read, download);
    let server = serve(reader, writer, "test", &mut store);
    let client = async move {
      handshake::client(&mut client).await.unwrap();
      write_u64(&mut client, op::NAR_FROM_PATH).await.unwrap();
      write_bytes(&mut client, "present").await.unwrap();
      assert!(matches!(
        read_message(&mut client).await.unwrap(),
        Message::Error(_)
      ));
      assert_next_request_aligned(&mut client).await;
    };
    let (result, ()) = tokio::join!(server, client);
    result.unwrap();
  }
}

#[tokio::test]
async fn failed_partial_nar_ends_connection_without_error_trailer() {
  let (mut client, server) = duplex(64 * 1024);
  let (reader, writer) = split(server);
  let mut store =
    failure_store(UploadBehavior::Read, DownloadBehavior::FailAfter);
  let server = serve(reader, writer, "test", &mut store);
  let client = async move {
    handshake::client(&mut client).await.unwrap();
    write_u64(&mut client, op::NAR_FROM_PATH).await.unwrap();
    write_bytes(&mut client, "present").await.unwrap();
    assert_eq!(read_message(&mut client).await.unwrap(), Message::Last);
    let mut payload = Vec::new();
    client.read_to_end(&mut payload).await.unwrap();
    assert_eq!(payload, vec![42; 16 * 1024]);
  };
  let (result, ()) = tokio::join!(server, client);
  assert!(matches!(result, Err(Error::Aborted(_))));
}

#[tokio::test]
async fn only_eof_before_an_opcode_is_a_clean_disconnect() {
  for bytes in 0..8 {
    let (mut client, server) = duplex(64 * 1024);
    let (reader, writer) = split(server);
    let mut store = Store::default();
    let server = serve(reader, writer, "test", &mut store);
    let client = async move {
      handshake::client(&mut client).await.unwrap();
      client
        .write_all(&op::IS_VALID_PATH.to_le_bytes()[..bytes])
        .await
        .unwrap();
      client.shutdown().await.unwrap();
    };
    let (result, ()) = tokio::join!(server, client);
    if bytes == 0 {
      result.unwrap();
    } else {
      assert!(
        matches!(result, Err(Error::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof)
      );
    }
  }
}

#[tokio::test]
async fn unread_valid_uploads_are_drained_before_next_request() {
  let (mut client, server) = duplex(64 * 1024);
  let (reader, writer) = split(server);
  let mut store = failure_store(UploadBehavior::Ignore, DownloadBehavior::Read);
  let server = serve(reader, writer, "test", &mut store);
  let client = async move {
    handshake::client(&mut client).await.unwrap();
    send_single_upload(&mut client, 3, b"abc").await;
    assert_eq!(read_message(&mut client).await.unwrap(), Message::Last);
    assert_next_request_aligned(&mut client).await;
    send_multiple_upload(&mut client, &[
      ("first", 3, b"abc"),
      ("last", 3, b"def"),
    ])
    .await;
    assert_eq!(read_message(&mut client).await.unwrap(), Message::Last);
    assert_next_request_aligned(&mut client).await;
  };
  let (result, ()) = tokio::join!(server, client);
  result.unwrap();
}

#[tokio::test]
async fn fatal_upload_error_is_not_downgraded_by_truncation() {
  let (mut client, server) = duplex(64 * 1024);
  let (reader, writer) = split(server);
  let mut store = failure_store(UploadBehavior::Fatal, DownloadBehavior::Read);
  let server = serve(reader, writer, "test", &mut store);
  let client = async move {
    handshake::client(&mut client).await.unwrap();
    send_single_upload(&mut client, 4, b"abc").await;
    assert_eq!(
      read_message(&mut client).await.unwrap(),
      Message::Error("fatal upload".into())
    );
    client.shutdown().await.unwrap();
    let mut trailing = Vec::new();
    client.read_to_end(&mut trailing).await.unwrap();
    assert_eq!(trailing, b"");
  };
  let (result, ()) = tokio::join!(server, client);
  assert!(
    matches!(result, Err(Error::Aborted(message)) if message == "fatal upload")
  );
}

fn fail_all(
  targets: Vec<DerivedPath>,
  status: BuildStatus,
  msg: &str,
) -> Vec<medium::KeyedBuildResult> {
  targets
    .into_iter()
    .map(|path| {
      medium::KeyedBuildResult {
        path,
        result: BuildResult::failure(status, msg),
      }
    })
    .collect()
}

async fn multi_target_fail(
  targets: Vec<DerivedPath>,
  logger: &mut Logger<'_>,
) -> Vec<medium::KeyedBuildResult> {
  let bad_drv = "/nix/store/00bgd045z0d4icpbc2yyz4gx48ak44la-bad.drv";
  let noisy_drv = "/nix/store/00bgd045z0d4icpbc2yyz4gx48ak44la-noisy.drv";
  logger.start_build(10, bad_drv, "local").await.unwrap();
  logger.log_line(10, "fatal in bad drv").await.unwrap();
  logger
    .send(&Message::StartActivity {
      id:     11,
      level:  LVL_INFO,
      kind:   ACT_POST_BUILD_HOOK,
      text:   "post-build hook".into(),
      fields: Vec::new(),
      parent: 10,
    })
    .await
    .unwrap();
  logger
    .send(&Message::Result {
      id:     11,
      kind:   RES_POST_BUILD_LOG_LINE,
      fields: vec![Field::String("child hook detail".into())],
    })
    .await
    .unwrap();
  logger.start_build(20, noisy_drv, "local").await.unwrap();
  for i in 0..30 {
    logger
      .log_line(20, &format!("noisy sibling line {i}"))
      .await
      .unwrap();
  }
  targets
    .into_iter()
    .map(|path| {
      let result = match &path {
        DerivedPath::Built { drv, .. } if drv == bad_drv => {
          BuildResult::failure(BuildStatus::PermanentFailure, "bad drv failed")
        },
        _ => {
          BuildResult {
            status: BuildStatus::Built,
            ..BuildResult::default()
          }
        },
      };
      medium::KeyedBuildResult { path, result }
    })
    .collect()
}

enum BuildBehavior {
  Success,
  Fail { empty_msg: bool },
  OmitTarget,
  DaemonError,
  PostBuildLogFail,
  MultiTargetFail,
}

struct BuildStore {
  behavior: BuildBehavior,
}

#[allow(
  clippy::unused_async_trait_impl,
  reason = "the test handler implements the async Handler trait"
)]
impl Handler for BuildStore {
  async fn is_valid_path(&mut self, _: String) -> Result<bool, OpError> {
    Ok(false)
  }

  async fn add_to_store(
    &mut self,
    r: AddToStore,
    _: &mut Source<'_>,
  ) -> Result<(String, PathInfo), OpError> {
    Ok((r.name, PathInfo::default()))
  }

  async fn ensure_path(&mut self, _: String) -> Result<(), OpError> {
    Ok(())
  }

  async fn query_path_info(
    &mut self,
    _: String,
  ) -> Result<Option<PathInfo>, OpError> {
    Ok(None)
  }

  async fn query_valid_paths(
    &mut self,
    _: Vec<String>,
    _: bool,
  ) -> Result<Vec<String>, OpError> {
    Ok(Vec::new())
  }

  async fn build_derivation(
    &mut self,
    _: String,
    _: BasicDerivation,
    _: &mut Logger<'_>,
  ) -> Result<BuildResult, OpError> {
    Err(OpError::failed("unused"))
  }

  async fn nar_from_path(
    &mut self,
    _: String,
    _: &mut NarOut<'_>,
  ) -> Result<(), OpError> {
    Err(OpError::failed("unused"))
  }

  async fn add_to_store_nar(
    &mut self,
    _: String,
    _: PathInfo,
    _: &mut Source<'_>,
  ) -> Result<(), OpError> {
    Ok(())
  }

  async fn query_missing(
    &mut self,
    _: Vec<DerivedPath>,
  ) -> Result<Missing, OpError> {
    Ok(Missing::default())
  }

  async fn query_derivation_output_map(
    &mut self,
    drv: String,
  ) -> Result<Vec<(String, Option<String>)>, OpError> {
    if drv.ends_with("-no-out.drv") {
      return Ok(Vec::new());
    }
    Ok(vec![(
      "out".into(),
      Some(drv.trim_end_matches(".drv").to_owned()),
    )])
  }

  async fn build_paths(
    &mut self,
    targets: Vec<DerivedPath>,
    logger: &mut Logger<'_>,
  ) -> Result<Vec<medium::KeyedBuildResult>, OpError> {
    match self.behavior {
      BuildBehavior::DaemonError => {
        logger.next("first line\nsecond line").await.unwrap();
        Err(OpError::failed("daemon exploded"))
      },
      BuildBehavior::Fail { empty_msg } => {
        logger.log_line(1, "compiler error: boom").await.unwrap();
        let msg = if empty_msg { "" } else { "builder failed" };
        Ok(fail_all(targets, BuildStatus::TimedOut, msg))
      },
      BuildBehavior::PostBuildLogFail => {
        logger
          .send(&Message::Result {
            id:     1,
            kind:   RES_POST_BUILD_LOG_LINE,
            fields: vec![Field::String("post-build hook failed".into())],
          })
          .await
          .unwrap();
        Ok(fail_all(
          targets,
          BuildStatus::PermanentFailure,
          "hook error",
        ))
      },
      BuildBehavior::MultiTargetFail => {
        Ok(multi_target_fail(targets, logger).await)
      },
      BuildBehavior::OmitTarget => Ok(Vec::new()),
      BuildBehavior::Success => {
        Ok(
          targets
            .into_iter()
            .map(|path| {
              let result = match &path {
                DerivedPath::Built { drv, .. } if drv.ends_with("-ca.drv") => {
                  BuildResult {
                    status: BuildStatus::Built,
                    ..BuildResult::default()
                  }
                  .with_outputs([(
                    "out",
                    "/nix/store/00bgd045z0d4icpbc2yyz4gx48ak44la-ca",
                  )])
                },
                _ => {
                  BuildResult {
                    status: BuildStatus::AlreadyValid,
                    ..BuildResult::default()
                  }
                },
              };
              medium::KeyedBuildResult { path, result }
            })
            .collect(),
        )
      },
    }
  }
}

async fn run_build_outputs(
  behavior: BuildBehavior,
  targets: Vec<(&'static str, &'static str)>,
) -> Result<Vec<String>, Error> {
  let (client_io, server_io) = duplex(64 * 1024);
  let (reader, writer) = split(server_io);
  let mut store = BuildStore { behavior };
  let server = serve(reader, writer, "test", &mut store);
  let client = async move {
    let mut client = Client::connect(client_io).await.unwrap();
    client.build_outputs(&targets).await
  };
  let (res, out) = tokio::join!(server, client);
  res.unwrap();
  out
}

#[tokio::test]
async fn build_outputs_resolves_realisations_fallback_and_errors() {
  assert_eq!(
    run_build_outputs(BuildBehavior::Success, Vec::new())
      .await
      .unwrap(),
    Vec::<String>::new()
  );

  let paths = run_build_outputs(BuildBehavior::Success, vec![
    ("/nix/store/00bgd045z0d4icpbc2yyz4gx48ak44la-ca.drv", "out"),
    ("/nix/store/00bgd045z0d4icpbc2yyz4gx48ak44la-ia.drv", "out"),
  ])
  .await
  .unwrap();
  assert_eq!(paths, [
    "/nix/store/00bgd045z0d4icpbc2yyz4gx48ak44la-ca",
    "/nix/store/00bgd045z0d4icpbc2yyz4gx48ak44la-ia",
  ]);

  for bad in [
    ("", "out"),
    ("foo!out", "out"),
    ("/nix/store/a.drv", ""),
    ("/nix/store/a.drv", "*"),
    ("/nix/store/a.drv", "out,dev"),
    ("/nix/store/a.drv", "out!dev"),
  ] {
    let err = run_build_outputs(BuildBehavior::Success, vec![bad])
      .await
      .unwrap_err();
    assert!(
      matches!(err, Error::Io(ref e) if e.kind() == io::ErrorKind::InvalidInput),
      "{bad:?}: {err}"
    );
  }

  let Error::Daemon(msg) =
    run_build_outputs(BuildBehavior::OmitTarget, vec![(
      "/nix/store/00bgd045z0d4icpbc2yyz4gx48ak44la-ia.drv",
      "out",
    )])
    .await
    .unwrap_err()
  else {
    panic!("expected daemon error for omitted result");
  };
  assert!(msg.contains("no build result"), "{msg}");

  let Error::Daemon(msg) = run_build_outputs(BuildBehavior::Success, vec![(
    "/nix/store/00bgd045z0d4icpbc2yyz4gx48ak44la-no-out.drv",
    "out",
  )])
  .await
  .unwrap_err() else {
    panic!("expected daemon error for missing output");
  };
  assert!(msg.contains("produced no output path"), "{msg}");

  let Error::Daemon(msg) = run_build_outputs(
    BuildBehavior::Fail { empty_msg: true },
    vec![("/nix/store/00bgd045z0d4icpbc2yyz4gx48ak44la-bad.drv", "out")],
  )
  .await
  .unwrap_err() else {
    panic!("expected daemon error");
  };
  assert!(msg.contains("TimedOut"), "{msg}");
  assert!(msg.contains("compiler error: boom"), "{msg}");

  let Error::Daemon(msg) =
    run_build_outputs(BuildBehavior::DaemonError, vec![(
      "/nix/store/00bgd045z0d4icpbc2yyz4gx48ak44la-bad.drv",
      "out",
    )])
    .await
    .unwrap_err()
  else {
    panic!("expected daemon error");
  };
  assert!(msg.contains("daemon exploded"), "{msg}");
  assert!(msg.contains("first line\nsecond line"), "{msg}");

  let Error::Daemon(msg) = run_build_outputs(
    BuildBehavior::PostBuildLogFail,
    vec![("/nix/store/00bgd045z0d4icpbc2yyz4gx48ak44la-bad.drv", "out")],
  )
  .await
  .unwrap_err() else {
    panic!("expected daemon error");
  };
  assert!(msg.contains("post-build hook failed"), "{msg}");

  let Error::Daemon(msg) =
    run_build_outputs(BuildBehavior::MultiTargetFail, vec![
      ("/nix/store/00bgd045z0d4icpbc2yyz4gx48ak44la-bad.drv", "out"),
      (
        "/nix/store/00bgd045z0d4icpbc2yyz4gx48ak44la-noisy.drv",
        "out",
      ),
    ])
    .await
    .unwrap_err()
  else {
    panic!("expected daemon error");
  };
  assert!(msg.contains("fatal in bad drv"), "{msg}");
  assert!(msg.contains("child hook detail"), "{msg}");
  assert!(!msg.contains("noisy sibling line"), "{msg}");
}

#[cfg(unix)]
mod unix_socket {
  use std::{env, fs, path::Path, process};

  use medium::{Client, serve};
  use tokio::net::UnixListener;

  use super::{BuildBehavior, BuildStore};

  async fn check_connect(listener: UnixListener, sock_path: &Path) {
    let server = async move {
      let (stream, _) = listener.accept().await.unwrap();
      let (reader, writer) = stream.into_split();
      let mut store = BuildStore {
        behavior: BuildBehavior::Success,
      };
      serve(reader, writer, "unix-test", &mut store)
        .await
        .unwrap();
    };
    let client = async {
      let mut client = Client::connect_unix(sock_path).await.unwrap();
      assert_eq!(client.daemon_version(), "unix-test");
      assert!(!client.is_valid_path("/nix/store/x").await.unwrap());
    };
    tokio::join!(server, client);
  }

  #[tokio::test]
  async fn connect_unix_handles_real_socket() {
    let base = env::temp_dir().join(format!("medium-sock-{}", process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let sock_path = base.join("daemon.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    check_connect(listener, &sock_path).await;
    let _ = fs::remove_dir_all(&base);
  }

  #[cfg(target_os = "linux")]
  #[tokio::test]
  async fn connect_unix_handles_long_socket_path() {
    use std::{os::fd::AsRawFd, path::PathBuf};

    let base = env::temp_dir().join(format!(
      "medium-sock-{}-{}",
      process::id(),
      "a".repeat(100)
    ));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let sock_path = base.join("daemon.sock");
    assert!(sock_path.as_os_str().as_encoded_bytes().len() >= 108);
    let dir = fs::File::open(&base).unwrap();
    let via_fd = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()))
      .join("daemon.sock");
    let listener = UnixListener::bind(&via_fd).unwrap();
    drop(dir);
    check_connect(listener, &sock_path).await;
    let _ = fs::remove_dir_all(&base);
  }
}
