//! The Nix worker protocol, server and client.
//!
//! The worker protocol is the wire protocol a Nix client speaks to a
//! `nix-daemon` over a Unix socket (or any byte stream): a handshake that
//! negotiates a version, then a sequence of operations, each a request, a
//! stream of stderr-channel progress messages, and a reply. medium implements
//! protocol 1.35 (magic `0x123`) on both sides, async over [`tokio`].
//!
//! - [`serve`] drives a [`Handler`]: it decodes ops, checks build modes, drains
//!   leftover stream payloads and encodes replies, so a handler only implements
//!   store behaviour. Required [`Handler`] methods cover the core of a store;
//!   the rest default to empty or no-op replies, so a partial store still
//!   speaks the full protocol.
//! - [`Client`] talks to a real `nix-daemon` or any peer speaking the protocol.
//!
//! Wire primitives live in [`wire`]; store paths and content addressing come
//! from [`hallmark`]. NAR copying ([`nar::copy`]) is streaming.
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

pub use client::Client;
pub use error::Error;
pub use framed::{FramedReader, copy_framed, write_framed};
pub use handshake::{ServerHello, Trust};
pub use server::{
  AddToStore,
  Handler,
  Missing,
  NarOut,
  OpError,
  Root,
  Source,
  serve,
};
pub use types::{
  BasicDerivation,
  BuildMode,
  BuildResult,
  BuildStatus,
  ClientSettings,
  DerivationOutput,
  DerivedPath,
  GcAction,
  GcOptions,
  GcResult,
  KeyedBuildResult,
  OutputKind,
  Outputs,
  PathInfo,
  hex_encode,
  op,
  parse_nar_hash,
};
