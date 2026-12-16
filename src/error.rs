use std::io;

use thiserror::Error;

/// Anything that can go wrong talking the worker protocol, on either side.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum Error {
  /// An underlying I/O error.
  #[error(transparent)]
  Io(#[from] io::Error),
  /// The peer sent something that is not valid worker protocol.
  #[error("protocol error: {0}")]
  Protocol(String),
  /// The peer speaks an unsupported protocol version.
  #[error("unsupported protocol version {}.{}", .0 >> 8, .0 & 0xFF)]
  Version(u64),
  /// The daemon reported an error for an op.
  #[error("{0}")]
  Daemon(String),
  /// Connection out of sync after an earlier op failed partway.
  #[error("the connection is out of sync after an earlier op failed")]
  Poisoned,
  /// An op failed in a way that ends the session.
  #[error("{0}")]
  Aborted(String),
}
