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
  if out.started {
    // The stderr terminator was already attempted, so errors cannot be sent.
    return result
      .map(|()| Outcome::Reply(Reply::Streamed))
      .map_err(|e| {
        let (OpError::Failed(message) | OpError::Fatal(message)) = e;
        OpFailure::Connection(Error::Aborted(message))
      });
  }
  outcome(
    result.and_then(|()| Err(OpError::failed("handler returned no NAR data"))),
    |()| Reply::None,
  )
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
  let mut stream = FramedReader::new(reader);
  let result = add_sized_nar(&mut stream, handler, path, info).await;
  let extra = copy(&mut stream, &mut sink()).await?;
  if extra != 0 && result.is_ok() {
    return Ok(Outcome::Failed("NAR exceeds declared size".into()));
  }
  upload_outcome(result)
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
  upload_outcome(result)
}

enum UploadError {
  Op(OpError),
  Io(io::Error),
}

fn upload_outcome(
  result: Result<(), UploadError>,
) -> Result<Outcome, OpFailure> {
  // Framing was drained, so a malformed payload only fails this operation.
  match result {
    Ok(()) => Ok(Outcome::Reply(Reply::None)),
    Err(UploadError::Op(e)) => outcome(Err::<(), _>(e), |()| Reply::None),
    Err(UploadError::Io(e)) => Ok(Outcome::Failed(e.to_string())),
  }
}

async fn add_multiple<R, H>(
  stream: &mut FramedReader<'_, R>,
  handler: &mut H,
) -> Result<(), UploadError>
where
  R: AsyncRead + Unpin + ?Sized,
  H: Handler,
{
  let count = read_count(stream).await.map_err(UploadError::Io)?;
  for _ in 0..count {
    let path = read_string(stream).await.map_err(UploadError::Io)?;
    let info = PathInfo::read(stream).await.map_err(UploadError::Io)?;
    // Inline NARs have no framing of their own.
    if info.nar_size == 0 {
      return Err(UploadError::Io(invalid(format!("{path} has no NAR size"))));
    }
    add_sized_nar(stream, handler, path, info).await?;
  }
  Ok(())
}

async fn add_sized_nar<R, H>(
  stream: &mut R,
  handler: &mut H,
  path: String,
  info: PathInfo,
) -> Result<(), UploadError>
where
  R: AsyncRead + Unpin + ?Sized,
  H: Handler,
{
  let mut nar = stream.take(info.nar_size);
  let result = handler.add_to_store_nar(path, info, &mut nar).await;
  copy(&mut nar, &mut sink()).await.map_err(UploadError::Io)?;
  result.map_err(UploadError::Op)?;
  if nar.limit() != 0 {
    return Err(UploadError::Io(io::Error::new(
      io::ErrorKind::UnexpectedEof,
      "NAR is shorter than declared size",
    )));
  }
  Ok(())
}
