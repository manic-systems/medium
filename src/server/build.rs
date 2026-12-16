use tokio::io::{AsyncRead, AsyncWrite, BufReader};

use super::{
  BAD_MODE,
  Handler,
  OpFailure,
  Outcome,
  Reply,
  outcome,
  unless_hung_up,
};
use crate::{
  BasicDerivation,
  BuildMode,
  BuildResult,
  BuildStatus,
  DerivedPath,
  KeyedBuildResult,
  stderr::Logger,
  wire::{read_string, read_u64},
};

pub(super) async fn build_paths<R, W, H>(
  reader: &mut BufReader<R>,
  writer: &mut W,
  handler: &mut H,
) -> Result<Outcome, OpFailure>
where
  R: AsyncRead + Unpin,
  W: AsyncWrite + Unpin,
  H: Handler,
{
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
}

pub(super) async fn build_derivation<R, W, H>(
  reader: &mut BufReader<R>,
  writer: &mut W,
  handler: &mut H,
) -> Result<Outcome, OpFailure>
where
  R: AsyncRead + Unpin,
  W: AsyncWrite + Unpin,
  H: Handler,
{
  let drv_path = read_string(reader).await?;
  let drv = BasicDerivation::read(reader).await?;
  if read_u64(reader).await? != u64::from(BuildMode::Normal) {
    return Ok(Outcome::Reply(Reply::BuildResult(BuildResult::failure(
      BuildStatus::MiscFailure,
      BAD_MODE,
    ))));
  }
  let mut log = Logger::new(writer);
  let Some(result) =
    unless_hung_up(reader, handler.build_derivation(drv_path, drv, &mut log))
      .await
  else {
    return Ok(Outcome::HungUp);
  };
  outcome(result, Reply::BuildResult)
}

pub(super) async fn build_paths_with_results<R, W, H>(
  reader: &mut BufReader<R>,
  writer: &mut W,
  handler: &mut H,
) -> Result<Outcome, OpFailure>
where
  R: AsyncRead + Unpin,
  W: AsyncWrite + Unpin,
  H: Handler,
{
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
}
