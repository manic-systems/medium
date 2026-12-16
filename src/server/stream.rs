use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, copy, sink};

use super::{
  AddToStore,
  Handler,
  NarOut,
  OpError,
  OpFailure,
  Outcome,
  Reply,
  outcome,
};
use crate::{
  Error,
  FramedReader,
  PathInfo,
  wire::{invalid, read_bool, read_count, read_string, read_strings},
};

pub(super) async fn add_to_store<R, H>(
  reader: &mut R,
  handler: &mut H,
) -> Result<Outcome, OpFailure>
where
  R: AsyncRead + Unpin,
  H: Handler,
{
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
}

pub(super) async fn nar_from_path<R, W, H>(
  reader: &mut R,
  writer: &mut W,
  handler: &mut H,
) -> Result<Outcome, OpFailure>
where
  R: AsyncRead + Unpin,
  W: AsyncWrite + Unpin,
  H: Handler,
{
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
    // Part of the NAR is out, so the client cannot tell an error from data.
    Err(OpError::Failed(message) | OpError::Fatal(message)) => {
      Err(OpFailure::Connection(Error::Aborted(message)))
    },
  }
}

pub(super) async fn add_to_store_nar<R, H>(
  reader: &mut R,
  handler: &mut H,
) -> Result<Outcome, OpFailure>
where
  R: AsyncRead + Unpin,
  H: Handler,
{
  let path = read_string(reader).await?;
  let info = PathInfo::read(reader).await?;
  read_bool(reader).await?; // repair
  read_bool(reader).await?; // dontCheckSigs
  let mut nar = FramedReader::new(reader);
  let result = handler.add_to_store_nar(path, info, &mut nar).await;
  nar.drain().await?;
  outcome(result, |()| Reply::None)
}

pub(super) async fn add_multiple_to_store<R, H>(
  reader: &mut R,
  handler: &mut H,
) -> Result<Outcome, OpFailure>
where
  R: AsyncRead + Unpin,
  H: Handler,
{
  read_bool(reader).await?; // repair
  read_bool(reader).await?; // dontCheckSigs
  let mut stream = FramedReader::new(reader);
  let result = add_multiple(&mut stream, handler).await;
  stream.drain().await?;
  // The stream is drained, so a malformed item only fails this op.
  match result {
    Ok(()) => Ok(Outcome::Reply(Reply::None)),
    Err(AddMultipleError::Op(e)) => outcome(Err::<(), _>(e), |()| Reply::None),
    Err(AddMultipleError::Io(e)) => Ok(Outcome::Failed(e.to_string())),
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
