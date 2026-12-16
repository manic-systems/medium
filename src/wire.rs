//! Primitive values of the worker protocol.
//!
//! Integers are little-endian u64, booleans are integers, byte strings are a
//! u64 length followed by the bytes zero-padded to a multiple of 8, and
//! collections are a count followed by their items.

use std::{collections::BTreeMap, io};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Largest byte string accepted from a peer, including derivation environment
/// values.
pub const MAX_STRING: usize = 64 << 20;

/// Largest collection count accepted from a peer.
pub const MAX_COUNT: u64 = 1 << 24;

pub(crate) fn invalid(message: impl Into<String>) -> io::Error {
  io::Error::new(io::ErrorKind::InvalidData, message.into())
}

const fn pad_len(len: usize) -> usize {
  (8 - len % 8) % 8
}

/// Read a little-endian `u64`.
///
/// # Errors
///
/// Fails if the reader fails.
pub async fn read_u64<R>(r: &mut R) -> io::Result<u64>
where
  R: AsyncRead + Unpin + ?Sized,
{
  r.read_u64_le().await
}

/// Read a boolean, encoded as a `u64` that must be 0 or 1.
///
/// # Errors
///
/// Fails if the reader fails or the value is neither 0 nor 1.
pub async fn read_bool<R>(r: &mut R) -> io::Result<bool>
where
  R: AsyncRead + Unpin + ?Sized,
{
  match read_u64(r).await? {
    0 => Ok(false),
    1 => Ok(true),
    n => Err(invalid(format!("invalid boolean {n}"))),
  }
}

/// Read a length-prefixed byte string of at most `max` bytes, checking that
/// its padding to the next multiple of 8 is zero.
///
/// # Errors
///
/// Fails on I/O errors, a length above `max` or `usize::MAX`, and non-zero
/// padding.
pub async fn read_bytes_limited<R>(r: &mut R, max: usize) -> io::Result<Vec<u8>>
where
  R: AsyncRead + Unpin + ?Sized,
{
  let len = read_u64(r).await?;
  let len = usize::try_from(len).map_err(|_| {
    invalid(format!("byte string length {len} does not fit in usize"))
  })?;
  if len > max {
    return Err(invalid(format!("byte string of {len} bytes is too large")));
  }
  let mut buf = vec![0; len];
  r.read_exact(&mut buf).await?;
  let mut padding = [0; 8];
  let pad = pad_len(len);
  r.read_exact(&mut padding[..pad]).await?;
  if padding.iter().any(|&b| b != 0) {
    return Err(invalid("non-zero padding"));
  }
  Ok(buf)
}

/// Read a length-prefixed byte string of at most [`MAX_STRING`] bytes.
///
/// # Errors
///
/// As [`read_bytes_limited`] with a limit of [`MAX_STRING`].
pub async fn read_bytes<R>(r: &mut R) -> io::Result<Vec<u8>>
where
  R: AsyncRead + Unpin + ?Sized,
{
  read_bytes_limited(r, MAX_STRING).await
}

/// Read a length-prefixed UTF-8 string of at most [`MAX_STRING`] bytes.
///
/// # Errors
///
/// As [`read_bytes`], and fails if the bytes are not valid UTF-8.
pub async fn read_string<R>(r: &mut R) -> io::Result<String>
where
  R: AsyncRead + Unpin + ?Sized,
{
  String::from_utf8(read_bytes(r).await?).map_err(|e| invalid(e.to_string()))
}

/// Like [`read_string`], replacing invalid UTF-8 with U+FFFD.
///
/// # Errors
///
/// As [`read_bytes`].
pub async fn read_string_lossy<R>(r: &mut R) -> io::Result<String>
where
  R: AsyncRead + Unpin + ?Sized,
{
  Ok(match String::from_utf8(read_bytes(r).await?) {
    Ok(s) => s,
    Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
  })
}

/// Read a collection count, rejecting counts above [`MAX_COUNT`].
///
/// # Errors
///
/// Fails if the reader fails or the count exceeds [`MAX_COUNT`].
pub async fn read_count<R>(r: &mut R) -> io::Result<usize>
where
  R: AsyncRead + Unpin + ?Sized,
{
  let n = read_u64(r).await?;
  if n > MAX_COUNT {
    return Err(invalid(format!("collection of {n} items is too large")));
  }
  usize::try_from(n).map_err(|e| invalid(e.to_string()))
}

/// Read a count-prefixed list of strings.
///
/// # Errors
///
/// As [`read_count`] and [`read_string`].
pub async fn read_strings<R>(r: &mut R) -> io::Result<Vec<String>>
where
  R: AsyncRead + Unpin + ?Sized,
{
  let n = read_count(r).await?;
  let mut out = Vec::with_capacity(n.min(1024));
  for _ in 0..n {
    out.push(read_string(r).await?);
  }
  Ok(out)
}

/// Read a count-prefixed map of string keys to string values.
///
/// # Errors
///
/// As [`read_count`] and [`read_string`].
pub async fn read_string_map<R>(
  r: &mut R,
) -> io::Result<BTreeMap<String, String>>
where
  R: AsyncRead + Unpin + ?Sized,
{
  let n = read_count(r).await?;
  let mut out = BTreeMap::new();
  for _ in 0..n {
    let key = read_string(r).await?;
    let value = read_string(r).await?;
    out.insert(key, value);
  }
  Ok(out)
}

/// Write a little-endian `u64`.
///
/// # Errors
///
/// Fails if the writer fails.
pub async fn write_u64<W>(w: &mut W, n: u64) -> io::Result<()>
where
  W: AsyncWrite + Unpin + ?Sized,
{
  w.write_u64_le(n).await
}

/// Write a boolean as a `u64` of 0 or 1.
///
/// # Errors
///
/// Fails if the writer fails.
pub async fn write_bool<W>(w: &mut W, b: bool) -> io::Result<()>
where
  W: AsyncWrite + Unpin + ?Sized,
{
  write_u64(w, u64::from(b)).await
}

/// Write a byte string: a `u64` length, the bytes, then zero padding to the
/// next multiple of 8.
///
/// # Errors
///
/// Fails if the writer fails.
pub async fn write_bytes<W>(w: &mut W, b: impl AsRef<[u8]>) -> io::Result<()>
where
  W: AsyncWrite + Unpin + ?Sized,
{
  let b = b.as_ref();
  write_u64(w, b.len() as u64).await?;
  w.write_all(b).await?;
  let padding = [0; 8];
  w.write_all(&padding[..pad_len(b.len())]).await
}

/// Write a collection count as a `u64`.
///
/// # Errors
///
/// Fails if the writer fails.
pub async fn write_count<W>(w: &mut W, n: usize) -> io::Result<()>
where
  W: AsyncWrite + Unpin + ?Sized,
{
  write_u64(w, n as u64).await
}

/// Write a count-prefixed list of byte strings.
///
/// # Errors
///
/// Fails if the writer fails.
pub async fn write_strings<W, I, S>(w: &mut W, items: I) -> io::Result<()>
where
  W: AsyncWrite + Unpin + ?Sized,
  I: IntoIterator<Item = S>,
  I::IntoIter: ExactSizeIterator,
  S: AsRef<[u8]>,
{
  let items = items.into_iter();
  write_count(w, items.len()).await?;
  for item in items {
    write_bytes(w, item).await?;
  }
  Ok(())
}

/// Write a count-prefixed map of byte-string keys to byte-string values.
///
/// # Errors
///
/// Fails if the writer fails.
pub async fn write_string_map<W, I, K, V>(w: &mut W, items: I) -> io::Result<()>
where
  W: AsyncWrite + Unpin + ?Sized,
  I: IntoIterator<Item = (K, V)>,
  I::IntoIter: ExactSizeIterator,
  K: AsRef<[u8]>,
  V: AsRef<[u8]>,
{
  let items = items.into_iter();
  write_count(w, items.len()).await?;
  for (key, value) in items {
    write_bytes(w, key).await?;
    write_bytes(w, value).await?;
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

  async fn encoded<F>(f: F) -> Vec<u8>
  where
    F: AsyncFnOnce(&mut Vec<u8>) -> io::Result<()>,
  {
    let mut buf = Vec::new();
    f(&mut buf).await.unwrap();
    buf
  }

  #[tokio::test]
  async fn integers_are_little_endian() {
    let buf = encoded(async |w| write_u64(w, 0x0102_0304).await).await;
    assert_eq!(buf, [4, 3, 2, 1, 0, 0, 0, 0]);
    assert_eq!(read_u64(&mut buf.as_slice()).await.unwrap(), 0x0102_0304);
  }

  #[tokio::test]
  async fn bools() {
    let buf = encoded(async |w| write_bool(w, true).await).await;
    assert_eq!(buf, [1, 0, 0, 0, 0, 0, 0, 0]);
    assert!(read_bool(&mut buf.as_slice()).await.unwrap());
    let two = 2u64.to_le_bytes();
    assert!(read_bool(&mut two.as_slice()).await.is_err());
  }

  #[tokio::test]
  async fn strings_are_padded() {
    for (s, len) in [("", 8), ("a", 16), ("12345678", 16), ("123456789", 24)] {
      let buf = encoded(async |w| write_bytes(w, s).await).await;
      assert_eq!(buf.len(), len, "{s:?}");
      assert_eq!(&buf[..8], (s.len() as u64).to_le_bytes());
      assert!(buf[8 + s.len()..].iter().all(|&b| b == 0));
      assert_eq!(read_string(&mut buf.as_slice()).await.unwrap(), s);
    }
  }

  #[tokio::test]
  async fn nonzero_padding_rejected() {
    let mut buf = encoded(async |w| write_bytes(w, "a").await).await;
    buf[12] = 1;
    assert!(read_string(&mut buf.as_slice()).await.is_err());
  }

  #[tokio::test]
  async fn collections() {
    let buf = encoded(async |w| write_strings(w, ["a", "bc"]).await).await;
    assert_eq!(read_strings(&mut buf.as_slice()).await.unwrap(), [
      "a", "bc"
    ]);

    let map = BTreeMap::from([
      ("k".to_owned(), "v".to_owned()),
      ("x".to_owned(), String::new()),
    ]);
    let buf = encoded(async |w| write_string_map(w, &map).await).await;
    assert_eq!(read_string_map(&mut buf.as_slice()).await.unwrap(), map);
  }

  #[tokio::test]
  async fn huge_counts_rejected() {
    let buf = u64::MAX.to_le_bytes();
    assert!(read_strings(&mut buf.as_slice()).await.is_err());
  }

  #[tokio::test]
  async fn huge_strings_rejected() {
    let buf = u64::MAX.to_le_bytes();
    assert!(read_string(&mut buf.as_slice()).await.is_err());
  }
}
