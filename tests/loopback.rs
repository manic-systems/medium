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
  stderr::{Logger, Message, read_message},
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
    assert!(trailing.is_empty());
  };
  let (result, ()) = tokio::join!(server, client);
  assert!(
    matches!(result, Err(Error::Aborted(message)) if message == "fatal upload")
  );
}
