//! Arbitrary bytes after a valid client handshake, served by a handler that
//! accepts everything. The server must not panic and must stop at EOF.

#![no_main]

use libfuzzer_sys::fuzz_target;
use medium::{
  AddToStore,
  BasicDerivation,
  BuildResult,
  DerivedPath,
  Handler,
  KeyedBuildResult,
  Missing,
  NarOut,
  OpError,
  PathInfo,
  Source,
  stderr::Logger,
};
use tokio::io::AsyncReadExt;

struct Accept;

async fn drain(source: &mut Source<'_>) -> Result<(), OpError> {
  let mut sink = Vec::new();
  source
    .read_to_end(&mut sink)
    .await
    .map(drop)
    .map_err(|e| OpError::Failed(e.to_string()))
}

impl Handler for Accept {
  async fn is_valid_path(&mut self, _: String) -> Result<bool, OpError> {
    Ok(true)
  }

  async fn add_to_store(
    &mut self,
    request: AddToStore,
    dump: &mut Source<'_>,
  ) -> Result<(String, PathInfo), OpError> {
    drain(dump).await?;
    Ok((request.name, PathInfo::default()))
  }

  async fn ensure_path(&mut self, _: String) -> Result<(), OpError> {
    Ok(())
  }

  async fn query_path_info(&mut self, _: String) -> Result<Option<PathInfo>, OpError> {
    Ok(Some(PathInfo::default()))
  }

  async fn query_valid_paths(
    &mut self,
    paths: Vec<String>,
    _: bool,
  ) -> Result<Vec<String>, OpError> {
    Ok(paths)
  }

  async fn build_derivation(
    &mut self,
    drv_path: String,
    _: BasicDerivation,
    log: &mut Logger<'_>,
  ) -> Result<BuildResult, OpError> {
    log
      .start_build(1, &drv_path, "fuzz")
      .await
      .map_err(|e| OpError::Fatal(e.to_string()))?;
    Ok(BuildResult::default())
  }

  async fn nar_from_path(&mut self, path: String, out: &mut NarOut<'_>) -> Result<(), OpError> {
    out
      .write(path.as_bytes())
      .await
      .map_err(|e| OpError::Fatal(e.to_string()))
  }

  async fn add_to_store_nar(
    &mut self,
    _: String,
    _: PathInfo,
    nar: &mut Source<'_>,
  ) -> Result<(), OpError> {
    drain(nar).await
  }

  async fn query_missing(&mut self, targets: Vec<DerivedPath>) -> Result<Missing, OpError> {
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
  ) -> Result<Vec<KeyedBuildResult>, OpError> {
    Ok(
      targets
        .into_iter()
        .map(|path| {
          KeyedBuildResult {
            path,
            result: BuildResult::default(),
          }
        })
        .collect(),
    )
  }
}

const HELLO: [u64; 4] = [0x6e69_7863, 0x123, 0, 0];

fuzz_target!(|data: &[u8]| {
  let mut input: Vec<u8> = HELLO.iter().flat_map(|n| n.to_le_bytes()).collect();
  input.extend_from_slice(data);
  let rt = tokio::runtime::Builder::new_current_thread()
    .build()
    .unwrap();
  let mut output = Vec::new();
  let _ = rt.block_on(medium::serve(
    input.as_slice(),
    &mut output,
    "medium fuzz",
    &mut Accept,
  ));
});
