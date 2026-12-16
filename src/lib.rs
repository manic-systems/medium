//! The Nix worker protocol, server and client.
//!
//! A Nix client uses the worker protocol to talk to `nix-daemon` over a Unix
//! socket or another byte stream. After a version handshake, each operation
//! consists of a request, stderr progress messages, and a reply. This crate
//! implements protocol 1.35 (`0x123`) over [`tokio`].
//!
//! [`serve`] decodes requests, checks build modes, drains stream payloads, and
//! encodes replies. A [`Handler`] implements store operations. Optional methods
//! default to empty or no-op replies for stores that do not support them.
//! [`Client`] connects to a daemon or another worker protocol server.
//!
//! [`wire`] provides the wire encoding, [`hallmark`] provides store paths and
//! content addressing, and [`nar::copy`] copies a NAR without buffering it.
//!
//! # Server
//!
//! ```no_run
//! use medium::{serve, Handler, OpError, PathInfo};
//! use tokio::net::UnixListener;
//! # use medium::{AddToStore, BasicDerivation, BuildResult, DerivedPath, KeyedBuildResult, Missing, NarOut, Source, stderr::Logger};
//!
//! struct MyStore;
//!
//! impl Handler for MyStore {
//!   async fn is_valid_path(&mut self, _p: String) -> Result<bool, OpError> {
//!     Ok(false)
//!   }
//!   // Required ops elided; optional ops use their defaults.
//! #   async fn add_to_store(&mut self, r: AddToStore, _d: &mut Source<'_>) -> Result<(String, PathInfo), OpError> { Ok((r.name, PathInfo::default())) }
//! #   async fn ensure_path(&mut self, _: String) -> Result<(), OpError> { Ok(()) }
//! #   async fn query_path_info(&mut self, _: String) -> Result<Option<PathInfo>, OpError> { Ok(None) }
//! #   async fn query_valid_paths(&mut self, p: Vec<String>, _: bool) -> Result<Vec<String>, OpError> { Ok(p) }
//! #   async fn build_derivation(&mut self, _: String, _: BasicDerivation, _: &mut Logger<'_>) -> Result<BuildResult, OpError> { Err(OpError::failed("no builder")) }
//! #   async fn nar_from_path(&mut self, _: String, _: &mut NarOut<'_>) -> Result<(), OpError> { Err(OpError::failed("no nar")) }
//! #   async fn add_to_store_nar(&mut self, _: String, _: PathInfo, _: &mut Source<'_>) -> Result<(), OpError> { Ok(()) }
//! #   async fn query_missing(&mut self, t: Vec<DerivedPath>) -> Result<Missing, OpError> { Ok(Missing::default()) }
//! #   async fn query_derivation_output_map(&mut self, d: String) -> Result<Vec<(String, Option<String>)>, OpError> { Ok(vec![("out".into(), Some(d))]) }
//! #   async fn build_paths(&mut self, _: Vec<DerivedPath>, _: &mut Logger<'_>) -> Result<Vec<KeyedBuildResult>, OpError> { Ok(Vec::new()) }
//! }
//!
//! async fn run(listener: UnixListener) -> std::io::Result<()> {
//!   loop {
//!     let (conn, _) = listener.accept().await?;
//!     let (reader, writer) = conn.into_split();
//!     let mut store = MyStore;
//!     // `serve` borrows the handler; run it per connection (or move it into
//!     // a `tokio::task::spawn_local` on a `LocalSet`, since the op futures
//!     // hold non-`Send` stream borrows).
//!     let _ = serve(reader, writer, "medium 1.0", &mut store).await;
//!   }
//! }
//! ```
//!
//! # Client
//!
//! ```no_run
//! use medium::Client;
//! use tokio::net::UnixStream;
//!
//! async fn query(path: &str) -> Result<(), medium::Error> {
//!   let conn = UnixStream::connect("/nix/var/nix/daemon-socket/socket").await?;
//!   let mut client = Client::connect(conn).await?;
//!   if let Some(info) = client.query_path_info(path).await? {
//!     println!("nar size {}", info.nar_size);
//!   }
//!   Ok(())
//! }
//! ```
#![warn(missing_docs)]

pub mod ca;
pub mod client;
mod error;
mod framed;
pub mod handshake;
pub mod nar;
pub mod server;
pub mod stderr;
mod types;
pub mod wire;

pub use client::*;
pub use error::*;
pub use framed::*;
pub use handshake::{ServerHello, Trust};
pub use server::*;
pub use types::*;
