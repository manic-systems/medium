//! Values exchanged by worker protocol ops.

use std::{
  collections::BTreeMap,
  fmt::{self, Write as _},
  io,
  pin::pin,
  str::{CharIndices, FromStr},
  task::{Context, Poll, Waker},
};

use hallmark::{nixbase32, store_path::STORE_DIR_WITH_SLASH};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::{
  Error,
  wire::{
    invalid,
    read_bool,
    read_count,
    read_string,
    read_string_map,
    read_strings,
    read_u64,
    write_bool,
    write_bytes,
    write_count,
    write_string_map,
    write_strings,
    write_u64,
  },
};

/// Worker protocol op numbers, matching the `WorkerProto::Op` enum of Nix and
/// Lix. The values are stable across protocol versions; new ops are gated by
/// the negotiated version rather than by renumbering.
pub mod op {
  /// `IsValidPath`: is a store path present and valid?
  pub const IS_VALID_PATH: u64 = 1;
  /// `QueryReferrers`: paths that directly reference a given path.
  pub const QUERY_REFERRERS: u64 = 6;
  /// `AddToStore`: add a content-addressed dump to the store.
  pub const ADD_TO_STORE: u64 = 7;
  /// `BuildPaths`: realise targets, replying with a single success flag.
  pub const BUILD_PATHS: u64 = 9;
  /// `EnsurePath`: make sure a path is valid, substituting if needed.
  pub const ENSURE_PATH: u64 = 10;
  /// `AddTempRoot`: protect a path from garbage collection for the session.
  pub const ADD_TEMP_ROOT: u64 = 11;
  /// `AddIndirectRoot`: register an indirect GC root (a symlink).
  pub const ADD_INDIRECT_ROOT: u64 = 12;
  /// `FindRoots`: list the garbage-collector roots.
  pub const FIND_ROOTS: u64 = 14;
  /// `SetOptions`: send the client's build settings.
  pub const SET_OPTIONS: u64 = 19;
  /// `CollectGarbage`, list or delete store paths.
  pub const COLLECT_GARBAGE: u64 = 20;
  /// `QueryPathInfo`: metadata of a valid path.
  pub const QUERY_PATH_INFO: u64 = 26;
  /// `QueryPathFromHashPart`: the path whose hash part matches.
  pub const QUERY_PATH_FROM_HASH_PART: u64 = 29;
  /// `QueryValidPaths`: filter a set down to the valid paths.
  pub const QUERY_VALID_PATHS: u64 = 31;
  /// `QuerySubstitutablePaths`: filter a set down to the substitutable paths.
  pub const QUERY_SUBSTITUTABLE_PATHS: u64 = 32;
  /// `QueryValidDerivers`: derivations known to produce a path.
  pub const QUERY_VALID_DERIVERS: u64 = 33;
  /// `BuildDerivation`: realise a single derivation, replying with a result.
  pub const BUILD_DERIVATION: u64 = 36;
  /// `AddSignatures`: attach signatures to a valid path.
  pub const ADD_SIGNATURES: u64 = 37;
  /// `NarFromPath`: stream the NAR serialisation of a path.
  pub const NAR_FROM_PATH: u64 = 38;
  /// `AddToStoreNar`: add a path whose metadata the client already knows.
  pub const ADD_TO_STORE_NAR: u64 = 39;
  /// `QueryMissing`: classify targets as to-build, to-substitute or unknown.
  pub const QUERY_MISSING: u64 = 40;
  /// `QueryDerivationOutputMap`: output names to store paths for a derivation.
  pub const QUERY_DERIVATION_OUTPUT_MAP: u64 = 41;
  /// `RegisterDrvOutput`: record a content-addressed realisation.
  pub const REGISTER_DRV_OUTPUT: u64 = 42;
  /// `QueryRealisation`: look up the realisations of a derivation output.
  pub const QUERY_REALISATION: u64 = 43;
  /// `AddMultipleToStore`: add several paths from one framed stream.
  pub const ADD_MULTIPLE_TO_STORE: u64 = 44;
  /// `BuildPathsWithResults`: realise targets, replying per target.
  pub const BUILD_PATHS_WITH_RESULTS: u64 = 46;
  /// `AddPermRoot`, create a permanent GC root symlink.
  pub const ADD_PERM_ROOT: u64 = 47;
}

/// How to realise build targets, matching `BuildMode` of Nix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BuildMode {
  /// Build or substitute missing outputs.
  #[default]
  Normal = 0,
  /// Rebuild or re-substitute corrupt outputs.
  Repair = 1,
  /// Rebuild valid outputs and check determinism.
  Check  = 2,
}

impl TryFrom<u64> for BuildMode {
  type Error = Error;

  fn try_from(n: u64) -> Result<Self, Error> {
    match n {
      0 => Ok(Self::Normal),
      1 => Ok(Self::Repair),
      2 => Ok(Self::Check),
      n => Err(Error::Protocol(format!("unknown build mode {n}"))),
    }
  }
}

impl From<BuildMode> for u64 {
  fn from(mode: BuildMode) -> Self {
    mode as Self
  }
}

/// How building one target went, matching `BuildResult::Status` of Nix.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BuildStatus {
  /// The outputs were built.
  #[default]
  Built                  = 0,
  /// The outputs were fetched from a substituter.
  Substituted            = 1,
  /// The outputs were already valid, so nothing was done.
  AlreadyValid           = 2,
  /// The build failed and retrying will not help.
  PermanentFailure       = 3,
  /// An input was not available.
  InputRejected          = 4,
  /// An output was rejected, for example by output checks.
  OutputRejected         = 5,
  /// The build failed but retrying might succeed.
  TransientFailure       = 6,
  /// A previous failure was cached and reused.
  CachedFailure          = 7,
  /// The build exceeded its time limit.
  TimedOut               = 8,
  /// The build failed for an unclassified reason.
  MiscFailure            = 9,
  /// A dependency of the target failed to build.
  DependencyFailed       = 10,
  /// The build produced more log output than allowed.
  LogLimitExceeded       = 11,
  /// A check build found the output to be non-deterministic.
  NotDeterministic       = 12,
  /// The derivation resolved to one whose outputs were already valid.
  ResolvesToAlreadyValid = 13,
  /// No substituters were configured to fetch the outputs.
  NoSubstituters         = 14,
}

impl BuildStatus {
  /// Whether the outputs are valid.
  #[must_use]
  pub const fn is_success(self) -> bool {
    matches!(
      self,
      Self::Built
        | Self::Substituted
        | Self::AlreadyValid
        | Self::ResolvesToAlreadyValid
    )
  }
}

impl TryFrom<u64> for BuildStatus {
  type Error = Error;

  fn try_from(n: u64) -> Result<Self, Error> {
    Ok(match n {
      0 => Self::Built,
      1 => Self::Substituted,
      2 => Self::AlreadyValid,
      3 => Self::PermanentFailure,
      4 => Self::InputRejected,
      5 => Self::OutputRejected,
      6 => Self::TransientFailure,
      7 => Self::CachedFailure,
      8 => Self::TimedOut,
      9 => Self::MiscFailure,
      10 => Self::DependencyFailed,
      11 => Self::LogLimitExceeded,
      12 => Self::NotDeterministic,
      13 => Self::ResolvesToAlreadyValid,
      14 => Self::NoSubstituters,
      n => return Err(Error::Protocol(format!("unknown build status {n}"))),
    })
  }
}

impl From<BuildStatus> for u64 {
  fn from(status: BuildStatus) -> Self {
    status as Self
  }
}

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Encode bytes as lowercase base16, the form NAR hashes take on the wire.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
  let mut s = String::with_capacity(bytes.len() * 2);
  for b in bytes {
    s.push(char::from(HEX[usize::from(b >> 4)]));
    s.push(char::from(HEX[usize::from(b & 0xF)]));
  }
  s
}

/// Metadata of a valid store path, without the path itself.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PathInfo {
  /// Full deriver path, if known.
  pub deriver:           Option<String>,
  /// SHA-256 of the NAR serialisation.
  pub nar_hash:          [u8; 32],
  /// Store paths this path refers to, possibly including itself.
  pub references:        Vec<String>,
  /// When the path was registered, in seconds since the Unix epoch.
  pub registration_time: u64,
  /// Size in bytes of the NAR serialisation.
  pub nar_size:          u64,
  /// Whether this path is the ultimate output of a local build.
  pub ultimate:          bool,
  /// Signatures over the path's fingerprint.
  pub sigs:              Vec<String>,
  /// Content address, if the path is content-addressed.
  pub ca:                Option<String>,
}

impl PathInfo {
  /// # Errors
  ///
  /// Fails on I/O errors and malformed values.
  pub async fn read<R>(r: &mut R) -> io::Result<Self>
  where
    R: AsyncRead + Unpin + ?Sized,
  {
    let deriver = Some(read_string(r).await?).filter(|d| !d.is_empty());
    let hash = read_string(r).await?;
    let nar_hash = parse_nar_hash(&hash)
      .ok_or_else(|| invalid(format!("invalid NAR hash {hash:?}")))?;
    Ok(Self {
      deriver,
      nar_hash,
      references: read_strings(r).await?,
      registration_time: read_u64(r).await?,
      nar_size: read_u64(r).await?,
      ultimate: read_bool(r).await?,
      sigs: read_strings(r).await?,
      ca: Some(read_string(r).await?).filter(|ca| !ca.is_empty()),
    })
  }

  /// # Errors
  ///
  /// Fails if the writer fails.
  pub async fn write<W>(&self, w: &mut W) -> io::Result<()>
  where
    W: AsyncWrite + Unpin + ?Sized,
  {
    self.write_with_nar_size(w, self.nar_size).await
  }

  /// Write metadata with a measured NAR size without changing this value.
  pub(crate) async fn write_with_nar_size<W>(
    &self,
    w: &mut W,
    nar_size: u64,
  ) -> io::Result<()>
  where
    W: AsyncWrite + Unpin + ?Sized,
  {
    write_bytes(w, self.deriver.as_deref().unwrap_or_default()).await?;
    write_bytes(w, hex_encode(&self.nar_hash)).await?;
    write_strings(w, &self.references).await?;
    write_u64(w, self.registration_time).await?;
    write_u64(w, nar_size).await?;
    write_bool(w, self.ultimate).await?;
    write_strings(w, &self.sigs).await?;
    write_bytes(w, self.ca.as_deref().unwrap_or_default()).await
  }
}

/// Which outputs of a derivation a [`DerivedPath`] asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outputs {
  /// Every output of the derivation.
  All,
  /// Only the named outputs.
  Names(Vec<String>),
}

/// A build target: a plain store path, or outputs of a derivation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DerivedPath {
  /// A concrete store path, built verbatim.
  Opaque(String),
  /// Outputs of a derivation, identified by its `.drv` path.
  Built {
    /// Path of the `.drv` file.
    drv:     String,
    /// Which of its outputs are wanted.
    outputs: Outputs,
  },
}

impl fmt::Display for DerivedPath {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Opaque(path) => f.write_str(path),
      Self::Built {
        drv,
        outputs: Outputs::All,
      } => write!(f, "{drv}!*"),
      Self::Built {
        drv,
        outputs: Outputs::Names(names),
      } => write!(f, "{drv}!{}", names.join(",")),
    }
  }
}

impl FromStr for DerivedPath {
  type Err = String;

  fn from_str(s: &str) -> Result<Self, Self::Err> {
    let Some((drv, outputs)) = s.split_once('!') else {
      return Ok(Self::Opaque(s.to_owned()));
    };
    if drv.is_empty() || outputs.contains('!') {
      return Err(format!("invalid derived path {s:?}"));
    }
    let outputs = if outputs == "*" {
      Outputs::All
    } else {
      let names: Vec<String> = outputs.split(',').map(str::to_owned).collect();
      if names.iter().any(String::is_empty) {
        return Err(format!("invalid derived path {s:?}"));
      }
      Outputs::Names(names)
    };
    Ok(Self::Built {
      drv: drv.to_owned(),
      outputs,
    })
  }
}

impl DerivedPath {
  /// # Errors
  ///
  /// Fails on I/O errors and malformed values.
  pub async fn read<R>(r: &mut R) -> io::Result<Self>
  where
    R: AsyncRead + Unpin + ?Sized,
  {
    read_string(r).await?.parse().map_err(invalid)
  }

  /// # Errors
  ///
  /// Fails if the writer fails.
  pub async fn write<W>(&self, w: &mut W) -> io::Result<()>
  where
    W: AsyncWrite + Unpin + ?Sized,
  {
    write_bytes(w, self.to_string()).await
  }

  /// # Errors
  ///
  /// Fails on I/O errors and malformed values.
  pub async fn read_list<R>(r: &mut R) -> io::Result<Vec<Self>>
  where
    R: AsyncRead + Unpin + ?Sized,
  {
    let n = read_count(r).await?;
    let mut out = Vec::with_capacity(n.min(1024));
    for _ in 0..n {
      out.push(Self::read(r).await?);
    }
    Ok(out)
  }

  /// # Errors
  ///
  /// Fails if the writer fails.
  pub async fn write_list<W>(paths: &[Self], w: &mut W) -> io::Result<()>
  where
    W: AsyncWrite + Unpin + ?Sized,
  {
    write_count(w, paths.len()).await?;
    for path in paths {
      path.write(w).await?;
    }
    Ok(())
  }
}

/// How a derivation output gets its path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputKind {
  /// The path is fixed by the derivation's inputs.
  InputAddressed,
  /// A fixed-output derivation with a known hash.
  Fixed,
  /// Content-addressed, with the path determined after building.
  Floating,
  /// An impure derivation, allowed to differ between builds.
  Impure,
  /// A deferred input-addressed output whose path is not yet known.
  Deferred,
}

/// One output of a [`BasicDerivation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivationOutput {
  /// Output name, such as `out` or `dev`.
  pub name:      String,
  /// Store path, empty for floating and deferred outputs.
  pub path:      String,
  /// Hash algorithm for fixed outputs, empty otherwise.
  pub hash_algo: String,
  /// Expected hash for fixed outputs, `impure` for impure ones.
  pub hash:      String,
}

impl DerivationOutput {
  /// Classify the output from its path and hash fields.
  #[must_use]
  pub fn kind(&self) -> OutputKind {
    if self.hash == "impure" {
      OutputKind::Impure
    } else if self.path.is_empty() {
      if self.hash_algo.is_empty() {
        OutputKind::Deferred
      } else {
        OutputKind::Floating
      }
    } else if self.hash_algo.is_empty() {
      OutputKind::InputAddressed
    } else {
      OutputKind::Fixed
    }
  }
}

/// A derivation without its input derivations, as sent with
/// `BuildDerivation`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BasicDerivation {
  /// Declared outputs of the derivation.
  pub outputs:    Vec<DerivationOutput>,
  /// Store paths given directly as inputs.
  pub input_srcs: Vec<String>,
  /// System the derivation builds for, such as `x86_64-linux`.
  pub platform:   String,
  /// Path of the builder executable.
  pub builder:    String,
  /// Arguments passed to the builder.
  pub args:       Vec<String>,
  /// Environment variables set for the build.
  pub env:        BTreeMap<String, String>,
}

impl BasicDerivation {
  /// The first output that cannot be built in normal mode: floating
  /// content-addressed, impure, or deferred.
  #[must_use]
  pub fn unsupported_output(&self) -> Option<&DerivationOutput> {
    self.outputs.iter().find(|o| {
      matches!(
        o.kind(),
        OutputKind::Floating | OutputKind::Impure | OutputKind::Deferred
      )
    })
  }

  /// # Errors
  ///
  /// Fails on I/O errors and malformed values.
  pub async fn read<R>(r: &mut R) -> io::Result<Self>
  where
    R: AsyncRead + Unpin + ?Sized,
  {
    let n = read_count(r).await?;
    let mut outputs = Vec::with_capacity(n.min(64));
    for _ in 0..n {
      outputs.push(DerivationOutput {
        name:      read_string(r).await?,
        path:      read_string(r).await?,
        hash_algo: read_string(r).await?,
        hash:      read_string(r).await?,
      });
    }
    Ok(Self {
      outputs,
      input_srcs: read_strings(r).await?,
      platform: read_string(r).await?,
      builder: read_string(r).await?,
      args: read_strings(r).await?,
      env: read_string_map(r).await?,
    })
  }

  /// # Errors
  ///
  /// Fails if the writer fails.
  pub async fn write<W>(&self, w: &mut W) -> io::Result<()>
  where
    W: AsyncWrite + Unpin + ?Sized,
  {
    write_count(w, self.outputs.len()).await?;
    for o in &self.outputs {
      write_bytes(w, &o.name).await?;
      write_bytes(w, &o.path).await?;
      write_bytes(w, &o.hash_algo).await?;
      write_bytes(w, &o.hash).await?;
    }
    write_strings(w, &self.input_srcs).await?;
    write_bytes(w, &self.platform).await?;
    write_bytes(w, &self.builder).await?;
    write_strings(w, &self.args).await?;
    write_string_map(w, &self.env).await
  }

  /// Encode to bytes, the form carried in RPC messages.
  #[must_use]
  pub fn to_bytes(&self) -> Vec<u8> {
    let mut buf = Vec::new();
    block_on(self.write(&mut buf)).ok();
    buf
  }

  /// Decode the form produced by [`Self::to_bytes`].
  ///
  /// # Errors
  ///
  /// Fails if the bytes are malformed or have trailing data.
  pub fn from_bytes(mut bytes: &[u8]) -> io::Result<Self> {
    let drv = block_on(Self::read(&mut bytes))?;
    if !bytes.is_empty() {
      return Err(invalid("trailing bytes after derivation"));
    }
    Ok(drv)
  }
}

/// Run a future that only does in-memory I/O, which never waits.
fn block_on<F: Future>(fut: F) -> F::Output {
  match pin!(fut).poll(&mut Context::from_waker(Waker::noop())) {
    Poll::Ready(out) => out,
    Poll::Pending => unreachable!("in-memory I/O never waits"),
  }
}

/// Result of building one target, protocol 1.35 layout.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BuildResult {
  /// How the build went.
  pub status:               BuildStatus,
  /// Human-readable failure message, empty on success.
  pub error_msg:            String,
  /// How many times the build ran, for check builds.
  pub times_built:          u32,
  /// Whether a check build found the output non-deterministic.
  pub is_non_deterministic: bool,
  /// When the build started, in seconds since the Unix epoch.
  pub start_time:           i64,
  /// When the build finished, in seconds since the Unix epoch.
  pub stop_time:            i64,
  /// `DrvOutput` id to realisation JSON.
  pub built_outputs:        BTreeMap<String, String>,
}

/// The `DrvOutput` hash part used for every built output. Clients only read
/// the `id` and `outPath` of a realisation.
const ZERO_HASH: &str =
  "sha256:0000000000000000000000000000000000000000000000000000000000000000";

impl BuildResult {
  /// A failed result.
  #[must_use]
  pub fn failure(status: BuildStatus, error_msg: impl Into<String>) -> Self {
    Self {
      status,
      error_msg: error_msg.into(),
      ..Self::default()
    }
  }

  /// Fill `built_outputs` from `(output name, store path)` pairs.
  #[must_use]
  pub fn with_outputs<'a>(
    mut self,
    outputs: impl IntoIterator<Item = (&'a str, &'a str)>,
  ) -> Self {
    for (name, path) in outputs {
      let id = format!("{ZERO_HASH}!{name}");
      let base = path.strip_prefix(STORE_DIR_WITH_SLASH).unwrap_or(path);
      let realisation = [
        "{\"id\":",
        &json_string(&id),
        ",\"outPath\":",
        &json_string(base),
        ",\"signatures\":[],",
        "\"dependentRealisations\":{}}",
      ]
      .concat();
      self.built_outputs.insert(id, realisation);
    }
    self
  }

  /// Store path realised for `output`, parsed from [`Self::built_outputs`].
  #[must_use]
  pub fn output_path(&self, output: &str) -> Option<String> {
    let (_, realisation) = self.built_outputs.iter().find(|(id, _)| {
      id.rsplit_once('!').is_some_and(|(_, name)| name == output)
    })?;
    let path = json_object_string_field(realisation, "outPath")?;
    if path.is_empty() {
      return None;
    }
    if path.starts_with('/') {
      Some(path)
    } else {
      Some(format!("{STORE_DIR_WITH_SLASH}{path}"))
    }
  }

  /// # Errors
  ///
  /// Fails on I/O errors and malformed values.
  pub async fn read<R>(r: &mut R) -> io::Result<Self>
  where
    R: AsyncRead + Unpin + ?Sized,
  {
    Ok(Self {
      status:               BuildStatus::try_from(read_u64(r).await?)
        .map_err(|e| invalid(e.to_string()))?,
      error_msg:            read_string(r).await?,
      times_built:          read_u32(r).await?,
      is_non_deterministic: read_bool(r).await?,
      start_time:           read_u64(r).await?.cast_signed(),
      stop_time:            read_u64(r).await?.cast_signed(),
      built_outputs:        read_string_map(r).await?,
    })
  }

  /// # Errors
  ///
  /// Fails if the writer fails.
  pub async fn write<W>(&self, w: &mut W) -> io::Result<()>
  where
    W: AsyncWrite + Unpin + ?Sized,
  {
    write_u64(w, self.status.into()).await?;
    write_bytes(w, &self.error_msg).await?;
    write_u64(w, self.times_built.into()).await?;
    write_bool(w, self.is_non_deterministic).await?;
    write_u64(w, self.start_time.cast_unsigned()).await?;
    write_u64(w, self.stop_time.cast_unsigned()).await?;
    write_string_map(w, &self.built_outputs).await
  }
}

fn json_string(s: &str) -> String {
  let mut out = String::with_capacity(s.len() + 2);
  out.push('"');
  for c in s.chars() {
    match c {
      '"' => out.push_str("\\\""),
      '\\' => out.push_str("\\\\"),
      c if u32::from(c) < 0x20 => {
        let _ = write!(out, "\\u{:04x}", u32::from(c));
      },
      c => out.push(c),
    }
  }
  out.push('"');
  out
}

const MAX_JSON_DEPTH: usize = 128;

fn skip_json_ws(input: &str) -> &str {
  input.trim_start_matches([' ', '\t', '\n', '\r'])
}

fn json_object_string_field(input: &str, target: &str) -> Option<String> {
  let mut rest = skip_json_ws(input).strip_prefix('{')?;
  rest = skip_json_ws(rest);
  if let Some(tail) = rest.strip_prefix('}') {
    return skip_json_ws(tail).is_empty().then_some(None)?;
  }
  let mut found = None;
  loop {
    let mut key = String::new();
    rest = parse_json_string_into(rest, Some(&mut key))?;
    rest = skip_json_ws(rest).strip_prefix(':')?;
    rest = skip_json_ws(rest);
    if key == target {
      let mut value = String::new();
      rest = parse_json_string_into(rest, Some(&mut value))?;
      found = Some(value);
    } else {
      rest = skip_json_value(rest)?;
    }
    rest = skip_json_ws(rest);
    if let Some(after_comma) = rest.strip_prefix(',') {
      rest = skip_json_ws(after_comma);
    } else {
      let tail = rest.strip_prefix('}')?;
      return skip_json_ws(tail).is_empty().then_some(found).flatten();
    }
  }
}

fn parse_hex4(chars: &mut CharIndices<'_>) -> Option<u16> {
  let mut code = 0_u16;
  for _ in 0..4 {
    let (_, hex) = chars.next()?;
    let digit = u16::try_from(hex.to_digit(16)?).ok()?;
    code = (code << 4) | digit;
  }
  Some(code)
}

fn parse_json_string_into<'a>(
  input: &'a str,
  mut out: Option<&mut String>,
) -> Option<&'a str> {
  let rest = input.strip_prefix('"')?;
  let mut chars = rest.char_indices();
  while let Some((index, ch)) = chars.next() {
    match ch {
      '"' => return Some(&rest[index + 1..]),
      '\\' => {
        let (_, esc) = chars.next()?;
        let decoded = match esc {
          '"' => '"',
          '\\' => '\\',
          '/' => '/',
          'b' => '\u{0008}',
          'f' => '\u{000C}',
          'n' => '\n',
          'r' => '\r',
          't' => '\t',
          'u' => {
            let unit = parse_hex4(&mut chars)?;
            match unit {
              0xD800..=0xDBFF => {
                if chars.next()?.1 != '\\' || chars.next()?.1 != 'u' {
                  return None;
                }
                let low = parse_hex4(&mut chars)?;
                if !(0xDC00..=0xDFFF).contains(&low) {
                  return None;
                }
                let cp = 0x10000
                  + ((u32::from(unit) - 0xD800) << 10)
                  + (u32::from(low) - 0xDC00);
                char::from_u32(cp)?
              },
              0xDC00..=0xDFFF => return None,
              bmp => char::from_u32(u32::from(bmp))?,
            }
          },
          _ => return None,
        };
        if let Some(buf) = out.as_deref_mut() {
          buf.push(decoded);
        }
      },
      other if u32::from(other) < 0x20 => return None,
      other => {
        if let Some(buf) = out.as_deref_mut() {
          buf.push(other);
        }
      },
    }
  }
  None
}

fn skip_json_primitive(input: &str) -> Option<&str> {
  if let Some(tail) = input
    .strip_prefix("true")
    .or_else(|| input.strip_prefix("false"))
    .or_else(|| input.strip_prefix("null"))
  {
    return Some(tail);
  }
  let bytes = input.as_bytes();
  let mut pos = usize::from(bytes.first() == Some(&b'-'));
  match bytes.get(pos).copied()? {
    b'0' => pos += 1,
    b'1'..=b'9' => {
      pos += 1;
      while bytes.get(pos).is_some_and(u8::is_ascii_digit) {
        pos += 1;
      }
    },
    _ => return None,
  }
  if bytes.get(pos) == Some(&b'.') {
    pos += 1;
    let frac_start = pos;
    while bytes.get(pos).is_some_and(u8::is_ascii_digit) {
      pos += 1;
    }
    if pos == frac_start {
      return None;
    }
  }
  if matches!(bytes.get(pos), Some(b'e' | b'E')) {
    pos += 1;
    if matches!(bytes.get(pos), Some(b'+' | b'-')) {
      pos += 1;
    }
    let exp_start = pos;
    while bytes.get(pos).is_some_and(u8::is_ascii_digit) {
      pos += 1;
    }
    if pos == exp_start {
      return None;
    }
  }
  Some(&input[pos..])
}

fn skip_json_value(input: &str) -> Option<&str> {
  enum Container {
    Object,
    Array,
  }

  let mut rest = input;
  let mut stack = Vec::new();
  loop {
    rest = skip_json_ws(rest);
    match rest.as_bytes().first().copied()? {
      b'"' => rest = parse_json_string_into(rest, None)?,
      b'{' => {
        rest = skip_json_ws(&rest[1..]);
        if let Some(tail) = rest.strip_prefix('}') {
          rest = tail;
        } else {
          if stack.len() >= MAX_JSON_DEPTH {
            return None;
          }
          stack.push(Container::Object);
          rest = parse_json_string_into(rest, None)?;
          rest = skip_json_ws(rest).strip_prefix(':')?;
          continue;
        }
      },
      b'[' => {
        rest = skip_json_ws(&rest[1..]);
        if let Some(tail) = rest.strip_prefix(']') {
          rest = tail;
        } else {
          if stack.len() >= MAX_JSON_DEPTH {
            return None;
          }
          stack.push(Container::Array);
          continue;
        }
      },
      _ => rest = skip_json_primitive(rest)?,
    }

    loop {
      rest = skip_json_ws(rest);
      match stack.last() {
        None => return Some(rest),
        Some(Container::Array) => {
          if let Some(after_comma) = rest.strip_prefix(',') {
            rest = after_comma;
            break;
          }
          rest = rest.strip_prefix(']')?;
          stack.pop();
        },
        Some(Container::Object) => {
          if let Some(after_comma) = rest.strip_prefix(',') {
            rest = skip_json_ws(after_comma);
            rest = parse_json_string_into(rest, None)?;
            rest = skip_json_ws(rest).strip_prefix(':')?;
            break;
          }
          rest = rest.strip_prefix('}')?;
          stack.pop();
        },
      }
    }
  }
}

/// A [`BuildResult`] with the target it belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyedBuildResult {
  /// The target this result is for.
  pub path:   DerivedPath,
  /// The result of building it.
  pub result: BuildResult,
}

impl KeyedBuildResult {
  /// # Errors
  ///
  /// Fails on I/O errors and malformed values.
  pub async fn read<R>(r: &mut R) -> io::Result<Self>
  where
    R: AsyncRead + Unpin + ?Sized,
  {
    Ok(Self {
      path:   DerivedPath::read(r).await?,
      result: BuildResult::read(r).await?,
    })
  }

  /// # Errors
  ///
  /// Fails if the writer fails.
  pub async fn write<W>(&self, w: &mut W) -> io::Result<()>
  where
    W: AsyncWrite + Unpin + ?Sized,
  {
    self.path.write(w).await?;
    self.result.write(w).await
  }
}

/// Client settings sent with `SetOptions`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[allow(
  clippy::struct_excessive_bools,
  reason = "mirrors the SetOptions layout"
)]
pub struct ClientSettings {
  /// Keep the build directory of failed builds.
  pub keep_failed:     bool,
  /// Keep building other targets after one fails.
  pub keep_going:      bool,
  /// Fall back to building when substitution fails.
  pub try_fallback:    bool,
  /// Logging verbosity level.
  pub verbosity:       u64,
  /// Maximum number of concurrent build jobs.
  pub max_build_jobs:  u64,
  /// Seconds a build may produce no output before being killed.
  pub max_silent_time: u64,
  /// Verbosity level for build output.
  pub verbose_build:   u64,
  /// Number of CPU cores offered to each build.
  pub build_cores:     u64,
  /// Whether substitution is allowed.
  pub use_substitutes: bool,
  /// Other settings, as `(name, value)` pairs.
  pub overrides:       Vec<(String, String)>,
}

impl ClientSettings {
  /// # Errors
  ///
  /// Fails on I/O errors and malformed values.
  pub async fn read<R>(r: &mut R) -> io::Result<Self>
  where
    R: AsyncRead + Unpin + ?Sized,
  {
    let keep_failed = read_bool(r).await?;
    let keep_going = read_bool(r).await?;
    let try_fallback = read_bool(r).await?;
    let verbosity = read_u64(r).await?;
    let max_build_jobs = read_u64(r).await?;
    let max_silent_time = read_u64(r).await?;
    read_u64(r).await?; // useBuildHook
    let verbose_build = read_u64(r).await?;
    read_u64(r).await?; // logType
    read_u64(r).await?; // printBuildTrace
    let build_cores = read_u64(r).await?;
    let use_substitutes = read_bool(r).await?;
    let n = read_count(r).await?;
    let mut overrides = Vec::with_capacity(n.min(64));
    for _ in 0..n {
      overrides.push((read_string(r).await?, read_string(r).await?));
    }
    Ok(Self {
      keep_failed,
      keep_going,
      try_fallback,
      verbosity,
      max_build_jobs,
      max_silent_time,
      verbose_build,
      build_cores,
      use_substitutes,
      overrides,
    })
  }

  /// # Errors
  ///
  /// Fails if the writer fails.
  pub async fn write<W>(&self, w: &mut W) -> io::Result<()>
  where
    W: AsyncWrite + Unpin + ?Sized,
  {
    write_bool(w, self.keep_failed).await?;
    write_bool(w, self.keep_going).await?;
    write_bool(w, self.try_fallback).await?;
    write_u64(w, self.verbosity).await?;
    write_u64(w, self.max_build_jobs).await?;
    write_u64(w, self.max_silent_time).await?;
    write_u64(w, 0).await?; // useBuildHook
    write_u64(w, self.verbose_build).await?;
    write_u64(w, 0).await?; // logType
    write_u64(w, 0).await?; // printBuildTrace
    write_u64(w, self.build_cores).await?;
    write_bool(w, self.use_substitutes).await?;
    write_string_map(
      w,
      self.overrides.iter().map(|(k, v)| (k.as_str(), v.as_str())),
    )
    .await
  }
}

/// What `CollectGarbage` does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GcAction {
  /// List the live paths.
  ReturnLive,
  /// List the dead paths.
  ReturnDead,
  /// Delete every dead path.
  DeleteDead,
  /// Delete these paths, failing if any is still live.
  DeleteSpecific(Vec<String>),
}

/// Arguments of `CollectGarbage`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcOptions {
  /// Collection mode.
  pub action:    GcAction,
  /// Byte limit before stopping deletion, or `None` for no limit.
  pub max_freed: Option<u64>,
}

/// Result of `CollectGarbage`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GcResult {
  /// Paths listed or deleted.
  pub paths:       Vec<String>,
  /// Bytes freed.
  pub bytes_freed: u64,
}

/// Parse a SHA-256 NAR hash as Nix prints it: base16 or nix32, bare or after
/// `sha256:`, or SRI.
#[must_use]
pub fn parse_nar_hash(s: &str) -> Option<[u8; 32]> {
  if let Some(b64) = s.strip_prefix("sha256-") {
    return base64_decode_32(b64);
  }
  let digest = s.strip_prefix("sha256:").unwrap_or(s);
  match digest.len() {
    64 => hex_decode(digest),
    52 => {
      let bytes = nixbase32::decode(digest.as_bytes()).ok()?;
      let out: [u8; 32] = bytes.try_into().ok()?;
      Some(out)
    },
    _ => None,
  }
}

fn hex_decode(s: &str) -> Option<[u8; 32]> {
  let nibble = |c: u8| {
    char::from(c)
      .to_digit(16)
      .and_then(|d| u8::try_from(d).ok())
  };
  let mut out = [0; 32];
  for (byte, pair) in out.iter_mut().zip(s.as_bytes().as_chunks::<2>().0) {
    *byte = (nibble(pair[0])? << 4) | nibble(pair[1])?;
  }
  Some(out)
}

/// Decode a canonical, padded SHA-256 SRI digest without allocating.
fn base64_decode_32(encoded: &str) -> Option<[u8; 32]> {
  fn value(c: u8) -> Option<u8> {
    Some(match c {
      b'A'..=b'Z' => c - b'A',
      b'a'..=b'z' => c - b'a' + 26,
      b'0'..=b'9' => c - b'0' + 52,
      b'+' => 62,
      b'/' => 63,
      _ => return None,
    })
  }

  let bytes: &[u8; 44] = encoded.as_bytes().try_into().ok()?;
  if bytes[43] != b'=' {
    return None;
  }

  let mut out = [0; 32];
  for (input, output) in bytes[..40]
    .as_chunks::<4>()
    .0
    .iter()
    .zip(out[..30].as_chunks_mut::<3>().0)
  {
    let [Some(a), Some(b), Some(c), Some(d)] = input.map(value) else {
      return None;
    };
    output.copy_from_slice(&[a << 2 | b >> 4, b << 4 | c >> 2, c << 6 | d]);
  }

  let [Some(a), Some(b), Some(c)] =
    [bytes[40], bytes[41], bytes[42]].map(value)
  else {
    return None;
  };
  if c & 0b11 != 0 {
    return None;
  }
  out[30] = a << 2 | b >> 4;
  out[31] = b << 4 | c >> 2;
  Some(out)
}

async fn read_u32<R>(r: &mut R) -> io::Result<u32>
where
  R: AsyncRead + Unpin + ?Sized,
{
  let n = read_u64(r).await?;
  u32::try_from(n).map_err(|_| invalid(format!("{n} does not fit in 32 bits")))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn derived_path_round_trip() {
    for s in [
      "/nix/store/xxx-foo",
      "/nix/store/xxx-foo.drv!*",
      "/nix/store/xxx-foo.drv!out",
      "/nix/store/xxx-foo.drv!out,dev",
    ] {
      let path: DerivedPath = s.parse().unwrap();
      assert_eq!(path.to_string(), s);
    }
  }

  #[test]
  fn derived_path_rejects_bad() {
    for s in ["!out", "a!out!dev", "a!", "a!out,"] {
      assert!(s.parse::<DerivedPath>().is_err(), "{s:?}");
    }
  }

  #[test]
  fn build_result_output_path_parses_top_level_realisation() {
    let result = BuildResult::default().with_outputs([
      ("out", "/nix/store/00bgd045z0d4icpbc2yyz4gx48ak44la-foo"),
      ("dev", "/nix/store/00bgd045z0d4icpbc2yyz4gx48ak44la-foo-dev"),
    ]);
    assert_eq!(
      result.output_path("out").as_deref(),
      Some("/nix/store/00bgd045z0d4icpbc2yyz4gx48ak44la-foo")
    );
    assert_eq!(
      result.output_path("dev").as_deref(),
      Some("/nix/store/00bgd045z0d4icpbc2yyz4gx48ak44la-foo-dev")
    );
    assert_eq!(result.output_path("doc"), None);

    let nested = BuildResult {
      built_outputs: BTreeMap::from([(
        "sha256:0000!out".to_owned(),
        r#"{"dependentRealisations":{"a":{"outPath":"wrong"}},"arr":[1,-2.5e+3,true,false,null,{}],"emoji":"\uD83D\uDE00","outPath":"00bgd045z0d4icpbc2yyz4gx48ak44la-right"}"#
          .to_owned(),
      )]),
      ..BuildResult::default()
    };
    assert_eq!(
      nested.output_path("out").as_deref(),
      Some("/nix/store/00bgd045z0d4icpbc2yyz4gx48ak44la-right")
    );

    let abs_and_dup = BuildResult {
      built_outputs: BTreeMap::from([(
        "sha256:0000!out".to_owned(),
        r#"{"outPath":"first","outPath":"\/nix\/store\/00bgd045z0d4icpbc2yyz4gx48ak44la-\u0061"}"#
          .to_owned(),
      )]),
      ..BuildResult::default()
    };
    assert_eq!(
      abs_and_dup.output_path("out").as_deref(),
      Some("/nix/store/00bgd045z0d4icpbc2yyz4gx48ak44la-a")
    );

    for bad in [
      r#"{"outPath":""}"#,
      r#"{"outPath":123}"#,
      r#"{"s":"\uD83D","outPath":"x"}"#,
      r#"{"s":"\uDC00","outPath":"x"}"#,
      "{\"s\":\"\x01\",\"outPath\":\"x\"}",
      r#"{"outPath":"x"} trailing"#,
      r#"{"a":[1,],"outPath":"x"}"#,
      &format!(
        "{{\"a\":{}{},\"outPath\":\"x\"}}",
        "[".repeat(500),
        "]".repeat(500)
      ),
    ] {
      let result = BuildResult {
        built_outputs: BTreeMap::from([(
          "sha256:0000!out".to_owned(),
          bad.to_owned(),
        )]),
        ..BuildResult::default()
      };
      assert_eq!(result.output_path("out"), None, "{bad}");
    }
  }

  #[test]
  fn nar_hash_forms_agree() {
    let digest = [
      0x9F, 0x86, 0xD0, 0x81, 0x88, 0x4C, 0x7D, 0x65, 0x9A, 0x2F, 0xEA, 0xA0,
      0xC5, 0x5A, 0xD0, 0x15, 0xA3, 0xBF, 0x4F, 0x1B, 0x2B, 0x0B, 0x82, 0x2C,
      0xD1, 0x5D, 0x6C, 0x15, 0xB0, 0xF0, 0x0A, 0x08,
    ];
    let hex = hex_encode(&digest);
    assert_eq!(parse_nar_hash(&hex), Some(digest));
    assert_eq!(parse_nar_hash(&format!("sha256:{hex}")), Some(digest));
    let nix32 = nixbase32::encode(&digest);
    assert_eq!(parse_nar_hash(&nix32), Some(digest));
    assert_eq!(parse_nar_hash(&format!("sha256:{nix32}")), Some(digest));
    assert_eq!(
      parse_nar_hash("sha256-n4bQgYhMfWWaL+qgxVrQFaO/TxsrC4Is0V1sFbDwCgg="),
      Some(digest)
    );
  }

  #[test]
  fn nar_hash_sri() {
    let sri = format!("sha256-{}=", "A".repeat(43));
    assert_eq!(parse_nar_hash(&sri), Some([0u8; 32]));
    assert_eq!(parse_nar_hash("sha256-AAAA"), None);
    assert_eq!(parse_nar_hash("not a hash"), None);
  }

  #[test]
  fn nar_hash_sri_rejects_malformed_encoding() {
    for digest in [
      "A".repeat(43),
      "A".repeat(44),
      format!("{}==", "A".repeat(42)),
      format!("AAA={}AAAA", "A".repeat(36)),
      format!("===={}====", "A".repeat(40)),
      format!("{}B=", "A".repeat(42)),
      format!("{}C=", "A".repeat(42)),
      format!("{}D=", "A".repeat(42)),
      format!("{}_=", "A".repeat(42)),
      format!("{} =", "A".repeat(42)),
    ] {
      assert_eq!(
        parse_nar_hash(&format!("sha256-{digest}")),
        None,
        "{digest}"
      );
    }
  }

  #[tokio::test]
  async fn basic_derivation_bytes_round_trip() {
    let drv = BasicDerivation {
      outputs:    vec![DerivationOutput {
        name:      "out".into(),
        path:      "/nix/store/xxx-foo".into(),
        hash_algo: String::new(),
        hash:      String::new(),
      }],
      input_srcs: vec!["/nix/store/yyy-src".into()],
      platform:   "x86_64-linux".into(),
      builder:    "/bin/sh".into(),
      args:       vec!["-c".into(), "true".into()],
      env:        BTreeMap::from([("A".into(), "1".into())]),
    };
    let back = BasicDerivation::from_bytes(&drv.to_bytes()).unwrap();
    assert_eq!(back, drv);
    assert_eq!(drv.unsupported_output(), None);
  }

  #[tokio::test]
  async fn path_info_round_trip() {
    let info = PathInfo {
      deriver:           Some("/nix/store/zzz-foo.drv".into()),
      nar_hash:          [7; 32],
      references:        vec!["/nix/store/xxx-foo".into()],
      registration_time: 42,
      nar_size:          1234,
      ultimate:          true,
      sigs:              vec!["cache.nixos.org-1:abc".into()],
      ca:                None,
    };
    let mut buf = Vec::new();
    info.write(&mut buf).await.unwrap();
    let mut input = buf.as_slice();
    assert_eq!(PathInfo::read(&mut input).await.unwrap(), info);
    assert_eq!(input, b"");
  }
}
