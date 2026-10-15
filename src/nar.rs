//! NAR helpers that work on the raw byte stream.

use std::io;

use tokio::io::{
  AsyncRead,
  AsyncReadExt,
  AsyncWrite,
  AsyncWriteExt,
  copy as copy_bytes,
};

use crate::wire::{
  invalid,
  read_bytes_limited,
  read_u64,
  write_bytes,
  write_u64,
};

/// Longest token in a NAR: a symlink target.
const MAX_TOKEN: usize = 4096;

async fn token<R, W>(r: &mut R, w: &mut W) -> io::Result<Vec<u8>>
where
  R: AsyncRead + Unpin + ?Sized,
  W: AsyncWrite + Unpin + ?Sized,
{
  let tok = read_bytes_limited(r, MAX_TOKEN).await?;
  write_bytes(w, &tok).await?;
  Ok(tok)
}

async fn expect<R, W>(r: &mut R, w: &mut W, want: &str) -> io::Result<()>
where
  R: AsyncRead + Unpin + ?Sized,
  W: AsyncWrite + Unpin + ?Sized,
{
  let tok = token(r, w).await?;
  if tok != want.as_bytes() {
    return Err(invalid(format!(
      "malformed NAR: expected {want:?}, got {:?}",
      String::from_utf8_lossy(&tok)
    )));
  }
  Ok(())
}

async fn contents<R, W>(r: &mut R, w: &mut W) -> io::Result<()>
where
  R: AsyncRead + Unpin + ?Sized,
  W: AsyncWrite + Unpin + ?Sized,
{
  let len = read_u64(r).await?;
  write_u64(w, len).await?;
  let copied = copy_bytes(&mut (&mut *r).take(len), w).await?;
  if copied != len {
    return Err(io::ErrorKind::UnexpectedEof.into());
  }
  let pad = usize::try_from(len.wrapping_neg() % 8).unwrap_or(0);
  let mut padding = [0u8; 8];
  r.read_exact(&mut padding[..pad]).await?;
  if padding.iter().any(|&b| b != 0) {
    return Err(invalid("malformed NAR: non-zero padding"));
  }
  w.write_all(&padding[..pad]).await
}

/// Copy exactly one NAR from `r` to `w`, parsing it to find where it ends.
///
/// # Errors
///
/// Fails if the input is not a well-formed NAR or on I/O errors.
pub async fn copy<R, W>(r: &mut R, w: &mut W) -> io::Result<()>
where
  R: AsyncRead + Unpin + ?Sized,
  W: AsyncWrite + Unpin + ?Sized,
{
  enum Next {
    Node,
    NodeDone,
    DirEntry,
  }

  expect(r, w, "nix-archive-1").await?;
  let mut depth = 0usize;
  let mut next = Next::Node;
  loop {
    next = match next {
      Next::Node => {
        expect(r, w, "(").await?;
        expect(r, w, "type").await?;
        match token(r, w).await?.as_slice() {
          b"regular" => {
            let mut tok = token(r, w).await?;
            if tok == b"executable" {
              expect(r, w, "").await?;
              tok = token(r, w).await?;
            }
            if tok != b"contents" {
              return Err(invalid("malformed NAR: expected \"contents\""));
            }
            contents(r, w).await?;
            expect(r, w, ")").await?;
            Next::NodeDone
          },
          b"symlink" => {
            expect(r, w, "target").await?;
            token(r, w).await?;
            expect(r, w, ")").await?;
            Next::NodeDone
          },
          b"directory" => {
            depth += 1;
            Next::DirEntry
          },
          other => {
            return Err(invalid(format!(
              "malformed NAR: unknown node type {:?}",
              String::from_utf8_lossy(other)
            )));
          },
        }
      },
      Next::NodeDone => {
        if depth == 0 {
          return Ok(());
        }
        expect(r, w, ")").await?;
        Next::DirEntry
      },
      Next::DirEntry => {
        match token(r, w).await?.as_slice() {
          b"entry" => {
            expect(r, w, "(").await?;
            expect(r, w, "name").await?;
            token(r, w).await?;
            expect(r, w, "node").await?;
            Next::Node
          },
          b")" => {
            depth -= 1;
            Next::NodeDone
          },
          _ => {
            return Err(invalid("malformed NAR: expected \"entry\" or \")\""));
          },
        }
      },
    };
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn tok(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u64).to_le_bytes());
    out.extend_from_slice(s);
    out.resize(out.len() + (8 - s.len() % 8) % 8, 0);
  }

  fn file(out: &mut Vec<u8>, executable: bool, data: &[u8]) {
    tok(out, b"(");
    tok(out, b"type");
    tok(out, b"regular");
    if executable {
      tok(out, b"executable");
      tok(out, b"");
    }
    tok(out, b"contents");
    tok(out, data);
    tok(out, b")");
  }

  fn symlink(out: &mut Vec<u8>, target: &[u8]) {
    tok(out, b"(");
    tok(out, b"type");
    tok(out, b"symlink");
    tok(out, b"target");
    tok(out, target);
    tok(out, b")");
  }

  fn entry(out: &mut Vec<u8>, name: &[u8], node: impl FnOnce(&mut Vec<u8>)) {
    tok(out, b"entry");
    tok(out, b"(");
    tok(out, b"name");
    tok(out, name);
    tok(out, b"node");
    node(out);
    tok(out, b")");
  }

  fn sample_nar() -> Vec<u8> {
    let mut buf = Vec::new();
    tok(&mut buf, b"nix-archive-1");
    tok(&mut buf, b"(");
    tok(&mut buf, b"type");
    tok(&mut buf, b"directory");
    entry(&mut buf, b"bin", |o| {
      tok(o, b"(");
      tok(o, b"type");
      tok(o, b"directory");
      tok(o, b")");
    });
    entry(&mut buf, b"exe", |o| file(o, true, b"#!/bin/sh"));
    entry(&mut buf, b"link", |o| symlink(o, b"exe"));
    entry(&mut buf, b"sub", |o| {
      tok(o, b"(");
      tok(o, b"type");
      tok(o, b"directory");
      entry(o, b"f", |o| file(o, false, b"abc"));
      tok(o, b")");
    });
    tok(&mut buf, b")");
    buf
  }

  #[tokio::test]
  async fn copies_exactly_one_nar() {
    let nar = sample_nar();
    let mut input = nar.clone();
    input.extend_from_slice(b"trailing");
    let mut r = input.as_slice();
    let mut out = Vec::new();
    copy(&mut r, &mut out).await.unwrap();
    assert_eq!(out, nar);
    assert_eq!(r, b"trailing");
  }

  #[tokio::test]
  async fn single_file() {
    let mut nar = Vec::new();
    tok(&mut nar, b"nix-archive-1");
    file(&mut nar, false, b"hello");
    let mut out = Vec::new();
    copy(&mut nar.as_slice(), &mut out).await.unwrap();
    assert_eq!(out, nar);
  }

  #[tokio::test]
  async fn truncated_nar_fails() {
    let nar = sample_nar();
    let mut out = Vec::new();
    assert!(copy(&mut &nar[..nar.len() - 16], &mut out).await.is_err());
  }
}
