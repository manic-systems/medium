//! Connection handshakes, server and client side.

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use crate::{
  Error,
  stderr::{Message, read_message, write_message},
  wire::{read_string, read_u64, write_bytes, write_u64},
};

/// Magic the client sends first to identify the worker protocol.
pub const WORKER_MAGIC_1: u64 = 0x6E69_7863;
/// Magic the server sends back to confirm the worker protocol.
pub const WORKER_MAGIC_2: u64 = 0x6478_696F;

/// Protocol 1.35, the version medium speaks on both sides.
pub const PROTOCOL_VERSION: u64 = 0x123;

const fn major(version: u64) -> u64 {
  version >> 8
}

const fn minor(version: u64) -> u64 {
  version & 0xFF
}

/// Run the server side of the handshake. Returns the client's version.
///
/// # Errors
///
/// Fails on bad magic, a client older than 1.35, and I/O errors.
pub async fn server<S>(
  stream: &mut S,
  daemon_version: &str,
) -> Result<u64, Error>
where
  S: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
  let magic = read_u64(stream).await?;
  if magic != WORKER_MAGIC_1 {
    return Err(Error::Protocol(format!("bad client magic {magic:#x}")));
  }
  write_u64(stream, WORKER_MAGIC_2).await?;
  write_u64(stream, PROTOCOL_VERSION).await?;
  stream.flush().await?;

  let client = read_u64(stream).await?;
  if major(client) != 1 || minor(client) < minor(PROTOCOL_VERSION) {
    return Err(Error::Version(client));
  }
  if read_u64(stream).await? != 0 {
    read_u64(stream).await?; // CPU affinity
  }
  read_u64(stream).await?; // reserveSpace

  write_bytes(stream, daemon_version).await?;
  write_u64(stream, 1).await?; // trusted
  write_message(stream, &Message::Last).await?;
  stream.flush().await?;
  Ok(client)
}

/// Whether the daemon treats the client as trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust {
  /// Privileged ops are allowed.
  Trusted,
  /// Privileged ops are rejected.
  NotTrusted,
}

/// What the daemon told us during the client handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHello {
  /// Protocol version the daemon offered, as `major << 8 | minor`.
  pub version:        u64,
  /// Free-form daemon version string.
  pub daemon_version: String,
  /// Daemon trust classification, or `None` if unreported.
  pub trust:          Option<Trust>,
}

/// Run the client side of the handshake.
///
/// # Errors
///
/// Fails on bad magic, a daemon older than 1.35, an unknown trust status, and
/// I/O errors.
pub async fn client<S>(stream: &mut S) -> Result<ServerHello, Error>
where
  S: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
  write_u64(stream, WORKER_MAGIC_1).await?;
  stream.flush().await?;
  let magic = read_u64(stream).await?;
  if magic != WORKER_MAGIC_2 {
    return Err(Error::Protocol(format!("bad daemon magic {magic:#x}")));
  }
  let version = read_u64(stream).await?;
  if major(version) != 1 || minor(version) < minor(PROTOCOL_VERSION) {
    return Err(Error::Version(version));
  }
  write_u64(stream, PROTOCOL_VERSION).await?;
  write_u64(stream, 0).await?; // CPU affinity
  write_u64(stream, 0).await?; // reserveSpace
  stream.flush().await?;

  let daemon_version = read_string(stream).await?;
  let trust = match read_u64(stream).await? {
    0 => None,
    1 => Some(Trust::Trusted),
    2 => Some(Trust::NotTrusted),
    other => {
      return Err(Error::Protocol(format!("unknown trust status {other}")));
    },
  };
  loop {
    match read_message(stream).await? {
      Message::Last => break,
      Message::Error(message) => return Err(Error::Daemon(message)),
      _ => {},
    }
  }
  Ok(ServerHello {
    version,
    daemon_version,
    trust,
  })
}
