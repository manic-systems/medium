//! The stderr channel that precedes every op result.

use std::io;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use crate::wire::{
  invalid,
  read_count,
  read_string_lossy,
  read_u64,
  write_bytes,
  write_u64,
};

/// A line of text for the client to display.
pub const STDERR_NEXT: u64 = 0x6F6C_6D67;
/// The daemon asks the client for input; medium never sends this.
pub const STDERR_READ: u64 = 0x6461_7461;
/// The daemon sends raw output; medium never sends this.
pub const STDERR_WRITE: u64 = 0x6461_7416;
/// The stderr messages are done and the op result follows.
pub const STDERR_LAST: u64 = 0x616C_7473;
/// The op failed, with a structured error.
pub const STDERR_ERROR: u64 = 0x6378_7470;
/// An activity started, such as a build.
pub const STDERR_START_ACTIVITY: u64 = 0x5354_5254;
/// An activity stopped.
pub const STDERR_STOP_ACTIVITY: u64 = 0x5354_4F50;
/// A result for a running activity, such as a build log line.
pub const STDERR_RESULT: u64 = 0x5253_4C54;

/// Activity type of a derivation build.
pub const ACT_BUILD: u64 = 105;
/// Result type of one build log line.
pub const RES_BUILD_LOG_LINE: u64 = 101;
/// Log level used for build activities.
pub const LVL_INFO: u64 = 3;

/// A typed field of an activity or result message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Field {
  /// An unsigned integer field.
  Int(u64),
  /// A string field.
  String(String),
}

/// One message read from the stderr channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
  /// A line of text for the client to display.
  Next(String),
  /// An activity started.
  StartActivity {
    /// Activity id, chosen by the sender.
    id:     u64,
    /// Log level, such as [`LVL_INFO`].
    level:  u64,
    /// Activity type, such as [`ACT_BUILD`].
    kind:   u64,
    /// Human-readable description.
    text:   String,
    /// Typed fields describing the activity.
    fields: Vec<Field>,
    /// Parent activity id, or 0 for none.
    parent: u64,
  },
  /// An activity stopped.
  StopActivity {
    /// Id of the activity that stopped.
    id: u64,
  },
  /// A result for a running activity.
  Result {
    /// Id of the activity the result belongs to.
    id:     u64,
    /// Result type, such as [`RES_BUILD_LOG_LINE`].
    kind:   u64,
    /// Typed fields carrying the result.
    fields: Vec<Field>,
  },
  /// The op failed with this message, followed by its trace lines. Ends the
  /// reply.
  Error(String),
  /// The op succeeded and its result follows. Ends the stderr messages.
  Last,
}

async fn write_fields<W>(w: &mut W, fields: &[Field]) -> io::Result<()>
where
  W: AsyncWrite + Unpin + ?Sized,
{
  write_u64(w, fields.len() as u64).await?;
  for field in fields {
    match field {
      Field::Int(n) => {
        write_u64(w, 0).await?;
        write_u64(w, *n).await?;
      },
      Field::String(s) => {
        write_u64(w, 1).await?;
        write_bytes(w, s).await?;
      },
    }
  }
  Ok(())
}

async fn read_fields<R>(r: &mut R) -> io::Result<Vec<Field>>
where
  R: AsyncRead + Unpin + ?Sized,
{
  let n = read_count(r).await?;
  let mut fields = Vec::with_capacity(n.min(16));
  for _ in 0..n {
    fields.push(match read_u64(r).await? {
      0 => Field::Int(read_u64(r).await?),
      1 => Field::String(read_string_lossy(r).await?),
      tag => return Err(invalid(format!("unknown field type {tag}"))),
    });
  }
  Ok(fields)
}

/// Write a message to the stderr channel. Does not flush.
///
/// # Errors
///
/// Fails if the writer fails.
pub async fn write_message<W>(w: &mut W, message: &Message) -> io::Result<()>
where
  W: AsyncWrite + Unpin + ?Sized,
{
  match message {
    Message::Next(text) => {
      write_u64(w, STDERR_NEXT).await?;
      write_bytes(w, text).await
    },
    Message::StartActivity {
      id,
      level,
      kind,
      text,
      fields,
      parent,
    } => {
      write_u64(w, STDERR_START_ACTIVITY).await?;
      write_u64(w, *id).await?;
      write_u64(w, *level).await?;
      write_u64(w, *kind).await?;
      write_bytes(w, text).await?;
      write_fields(w, fields).await?;
      write_u64(w, *parent).await
    },
    Message::StopActivity { id } => {
      write_u64(w, STDERR_STOP_ACTIVITY).await?;
      write_u64(w, *id).await
    },
    Message::Result { id, kind, fields } => {
      write_u64(w, STDERR_RESULT).await?;
      write_u64(w, *id).await?;
      write_u64(w, *kind).await?;
      write_fields(w, fields).await
    },
    Message::Error(text) => {
      write_u64(w, STDERR_ERROR).await?;
      write_bytes(w, "Error").await?;
      write_u64(w, 0).await?;
      write_bytes(w, "Error").await?;
      write_bytes(w, text).await?;
      write_u64(w, 0).await?;
      write_u64(w, 0).await
    },
    Message::Last => write_u64(w, STDERR_LAST).await,
  }
}

/// Read one message from the stderr channel.
///
/// # Errors
///
/// Fails on I/O errors, unknown message types, and `STDERR_READ` or
/// `STDERR_WRITE`, which medium never handles.
pub async fn read_message<R>(r: &mut R) -> io::Result<Message>
where
  R: AsyncRead + Unpin + ?Sized,
{
  Ok(match read_u64(r).await? {
    STDERR_NEXT => Message::Next(read_string_lossy(r).await?),
    STDERR_START_ACTIVITY => {
      Message::StartActivity {
        id:     read_u64(r).await?,
        level:  read_u64(r).await?,
        kind:   read_u64(r).await?,
        text:   read_string_lossy(r).await?,
        fields: read_fields(r).await?,
        parent: read_u64(r).await?,
      }
    },
    STDERR_STOP_ACTIVITY => {
      Message::StopActivity {
        id: read_u64(r).await?,
      }
    },
    STDERR_RESULT => {
      Message::Result {
        id:     read_u64(r).await?,
        kind:   read_u64(r).await?,
        fields: read_fields(r).await?,
      }
    },
    STDERR_ERROR => {
      let _type = read_string_lossy(r).await?;
      let _level = read_u64(r).await?;
      let _name = read_string_lossy(r).await?;
      let mut message = read_string_lossy(r).await?;
      if read_u64(r).await? != 0 {
        return Err(invalid("error with a position is not supported"));
      }
      let traces = read_count(r).await?;
      for _ in 0..traces {
        if read_u64(r).await? != 0 {
          return Err(invalid("trace with a position is not supported"));
        }
        message.push('\n');
        message.push_str(&read_string_lossy(r).await?);
      }
      Message::Error(message)
    },
    STDERR_LAST => Message::Last,
    STDERR_READ | STDERR_WRITE => {
      return Err(invalid("daemon asked for a data transfer"));
    },
    other => return Err(invalid(format!("unknown stderr message {other:#x}"))),
  })
}

/// Sends progress messages to the client while an op runs.
///
/// Every call writes and flushes one message.
pub struct Logger<'a> {
  w: &'a mut (dyn AsyncWrite + Unpin + 'a),
}

impl<'a> Logger<'a> {
  /// Wrap a writer so an op can send progress messages to the client.
  pub fn new(w: &'a mut (dyn AsyncWrite + Unpin + 'a)) -> Self {
    Self { w }
  }

  /// Send any message.
  ///
  /// # Errors
  ///
  /// Fails if the client connection fails.
  pub async fn send(&mut self, message: &Message) -> io::Result<()> {
    write_message(self.w, message).await?;
    self.w.flush().await
  }

  /// Send a plain text message.
  ///
  /// # Errors
  ///
  /// Fails if the client connection fails.
  pub async fn next(&mut self, text: impl Into<String>) -> io::Result<()> {
    self.send(&Message::Next(text.into())).await
  }

  /// Start a build activity for `drv` on `builder`.
  ///
  /// # Errors
  ///
  /// Fails if the client connection fails.
  pub async fn start_build(
    &mut self,
    id: u64,
    drv: &str,
    builder: &str,
  ) -> io::Result<()> {
    self
      .send(&Message::StartActivity {
        id,
        level: LVL_INFO,
        kind: ACT_BUILD,
        text: format!("building '{drv}' on {builder}"),
        fields: vec![
          Field::String(drv.to_owned()),
          Field::String(format!("medium:{builder}")),
          Field::Int(1),
          Field::Int(1),
        ],
        parent: 0,
      })
      .await
  }

  /// Send one build log line for an activity.
  ///
  /// # Errors
  ///
  /// Fails if the client connection fails.
  pub async fn log_line(&mut self, id: u64, line: &str) -> io::Result<()> {
    self
      .send(&Message::Result {
        id,
        kind: RES_BUILD_LOG_LINE,
        fields: vec![Field::String(line.to_owned())],
      })
      .await
  }

  /// Stop an activity.
  ///
  /// # Errors
  ///
  /// Fails if the client connection fails.
  pub async fn stop(&mut self, id: u64) -> io::Result<()> {
    self.send(&Message::StopActivity { id }).await
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn constants() {
    assert_eq!(STDERR_NEXT, 0x6F6C_6D67);
    assert_eq!(STDERR_LAST, 0x616C_7473);
    assert_eq!(STDERR_ERROR, 0x6378_7470);
    assert_eq!(STDERR_START_ACTIVITY, 0x5354_5254);
    assert_eq!(STDERR_STOP_ACTIVITY, 0x5354_4F50);
    assert_eq!(STDERR_RESULT, 0x5253_4C54);
  }

  #[tokio::test]
  async fn error_bytes() {
    let mut buf = Vec::new();
    write_message(&mut buf, &Message::Error("boom".into()))
      .await
      .unwrap();
    let mut expected = Vec::new();
    expected.extend_from_slice(&0x6378_7470u64.to_le_bytes());
    expected.extend_from_slice(&5u64.to_le_bytes());
    expected.extend_from_slice(b"Error\0\0\0");
    expected.extend_from_slice(&0u64.to_le_bytes());
    expected.extend_from_slice(&5u64.to_le_bytes());
    expected.extend_from_slice(b"Error\0\0\0");
    expected.extend_from_slice(&4u64.to_le_bytes());
    expected.extend_from_slice(b"boom\0\0\0\0");
    expected.extend_from_slice(&0u64.to_le_bytes());
    expected.extend_from_slice(&0u64.to_le_bytes());
    assert_eq!(buf, expected);
  }

  #[tokio::test]
  async fn messages_round_trip() {
    let messages = [
      Message::Next("hello\n".into()),
      Message::StartActivity {
        id:     1,
        level:  3,
        kind:   105,
        text:   "building".into(),
        fields: vec![Field::String("x".into()), Field::Int(1)],
        parent: 0,
      },
      Message::Result {
        id:     1,
        kind:   101,
        fields: vec![Field::String("line".into())],
      },
      Message::StopActivity { id: 1 },
      Message::Error("bad".into()),
      Message::Last,
    ];
    for message in messages {
      let mut buf = Vec::new();
      write_message(&mut buf, &message).await.unwrap();
      let mut input = buf.as_slice();
      assert_eq!(read_message(&mut input).await.unwrap(), message);
      assert_eq!(input, b"");
    }
  }
}
