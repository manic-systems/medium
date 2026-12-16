//! Framed streams: `(u64 len, len bytes)` chunks without padding, ended by a
//! chunk of length zero.

use std::{
  io,
  pin::Pin,
  task::{Context, Poll, ready},
};

use tokio::io::{
  AsyncRead,
  AsyncReadExt,
  AsyncWrite,
  AsyncWriteExt,
  ReadBuf,
  copy,
  sink,
};

/// Reads the payload of a framed stream from the underlying reader.
///
/// Reaching the terminating empty frame is end of file. Running out of input
/// before it is an `UnexpectedEof` error.
pub struct FramedReader<'a, R: ?Sized> {
  inner:         &'a mut R,
  header:        [u8; 8],
  header_filled: usize,
  remaining:     u64,
  done:          bool,
}

impl<'a, R: AsyncRead + Unpin + ?Sized> FramedReader<'a, R> {
  /// Wrap a reader, reading from the start of a framed stream.
  pub fn new(inner: &'a mut R) -> Self {
    Self {
      inner,
      header: [0; 8],
      header_filled: 0,
      remaining: 0,
      done: false,
    }
  }

  /// Read and discard the rest of the stream, leaving the underlying reader
  /// positioned after it.
  ///
  /// # Errors
  ///
  /// Fails if the underlying reader fails or ends early.
  pub async fn drain(&mut self) -> io::Result<()> {
    copy(self, &mut sink()).await.map(drop)
  }
}

fn eof() -> io::Error {
  io::Error::new(io::ErrorKind::UnexpectedEof, "framed stream ended early")
}

impl<R: AsyncRead + Unpin + ?Sized> AsyncRead for FramedReader<'_, R> {
  fn poll_read(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
  ) -> Poll<io::Result<()>> {
    let this = &mut *self;
    loop {
      if this.done || buf.remaining() == 0 {
        return Poll::Ready(Ok(()));
      }
      if this.remaining > 0 {
        let want = usize::try_from(this.remaining)
          .unwrap_or(usize::MAX)
          .min(buf.remaining());
        let mut sub = ReadBuf::new(buf.initialize_unfilled_to(want));
        ready!(Pin::new(&mut *this.inner).poll_read(cx, &mut sub))?;
        let got = sub.filled().len();
        if got == 0 {
          return Poll::Ready(Err(eof()));
        }
        buf.advance(got);
        this.remaining -= got as u64;
        return Poll::Ready(Ok(()));
      }
      let mut sub = ReadBuf::new(&mut this.header[this.header_filled..]);
      ready!(Pin::new(&mut *this.inner).poll_read(cx, &mut sub))?;
      let got = sub.filled().len();
      if got == 0 {
        return Poll::Ready(Err(eof()));
      }
      this.header_filled += got;
      if this.header_filled == 8 {
        this.header_filled = 0;
        this.remaining = u64::from_le_bytes(this.header);
        this.done = this.remaining == 0;
      }
    }
  }
}

/// Write `data` as a framed stream of chunks of at most `chunk` bytes,
/// including the terminating empty frame.
///
/// # Errors
///
/// Fails if the underlying writer fails.
pub async fn write_framed<W>(
  w: &mut W,
  data: &[u8],
  chunk: usize,
) -> io::Result<()>
where
  W: AsyncWrite + Unpin + ?Sized,
{
  write_frames(w, data, chunk).await?;
  w.write_u64_le(0).await
}

pub(crate) async fn write_frames<W>(
  w: &mut W,
  data: &[u8],
  chunk: usize,
) -> io::Result<()>
where
  W: AsyncWrite + Unpin + ?Sized,
{
  for part in data.chunks(chunk.max(1)) {
    w.write_u64_le(part.len() as u64).await?;
    w.write_all(part).await?;
  }
  Ok(())
}

/// Stream `r` as framed chunks of at most `chunk` bytes, ending with a zero
/// frame.
///
/// # Errors
///
/// Fails if reading or writing fails.
pub async fn copy_framed<R, W>(
  r: &mut R,
  w: &mut W,
  chunk: usize,
) -> io::Result<()>
where
  R: AsyncRead + Unpin + ?Sized,
  W: AsyncWrite + Unpin + ?Sized,
{
  let mut buf = vec![0; chunk.max(1)];
  loop {
    let n = r.read(&mut buf).await?;
    if n == 0 {
      return w.write_u64_le(0).await;
    }
    w.write_u64_le(n as u64).await?;
    w.write_all(&buf[..n]).await?;
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  async fn framed(data: &[u8], chunk: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    write_framed(&mut buf, data, chunk).await.unwrap();
    buf
  }

  #[tokio::test]
  async fn round_trip() {
    let data: Vec<u8> = (0..=255).cycle().take(1000).collect();
    for chunk in [1, 7, 8, 64, 1000, 4096] {
      let buf = framed(&data, chunk).await;
      let mut input = buf.as_slice();
      let mut reader = FramedReader::new(&mut input);
      let mut out = Vec::new();
      reader.read_to_end(&mut out).await.unwrap();
      assert_eq!(out, data, "chunk {chunk}");
      assert_eq!(input, b"");
    }
  }

  #[tokio::test]
  async fn frames_are_not_padded() {
    let buf = framed(b"abc", 64).await;
    assert_eq!(buf.len(), 8 + 3 + 8);
    assert_eq!(&buf[..8], 3u64.to_le_bytes());
    assert_eq!(&buf[8..11], b"abc");
    assert_eq!(&buf[11..], 0u64.to_le_bytes());
  }

  #[tokio::test]
  async fn empty_stream() {
    let buf = framed(b"", 64).await;
    assert_eq!(buf, 0u64.to_le_bytes());
    let mut input = buf.as_slice();
    let mut out = Vec::new();
    FramedReader::new(&mut input)
      .read_to_end(&mut out)
      .await
      .unwrap();
    assert_eq!(out, b"");
  }

  #[tokio::test]
  async fn drain_stops_after_terminator() {
    let mut buf = framed(b"hello world", 4).await;
    buf.extend_from_slice(b"next");
    let mut input = buf.as_slice();
    let mut reader = FramedReader::new(&mut input);
    let mut first = [0u8; 2];
    reader.read_exact(&mut first).await.unwrap();
    reader.drain().await.unwrap();
    assert_eq!(input, b"next");
  }

  #[tokio::test]
  async fn truncated_stream_fails() {
    let buf = framed(b"hello", 64).await;
    let mut input = &buf[..buf.len() - 8];
    let mut out = Vec::new();
    let err = FramedReader::new(&mut input)
      .read_to_end(&mut out)
      .await
      .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
  }
}
