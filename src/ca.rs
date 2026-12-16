//! Content addressing for `AddToStore`.
//!
//! For `text` and flat `fixed` the dump is the file content and the stored
//! NAR wraps it as a single non-executable regular file. For recursive
//! `fixed` the dump is already a NAR.

use hallmark::{
  nixbase32,
  store_path::{ContentAddressed, StorePath},
};
use thiserror::Error;

/// How an `AddToStore` dump is addressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
  /// `text:sha256`
  Text,
  /// `fixed:sha256`
  Flat,
  /// `fixed:r:sha256`
  Recursive,
}

/// An invalid content-addressing method, name, or reference.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{0}")]
pub struct CaError(String);

impl Method {
  /// Parse the `camStr` argument of `AddToStore`.
  ///
  /// # Errors
  ///
  /// Fails for anything but `text:sha256`, `fixed:sha256` and
  /// `fixed:r:sha256`.
  pub fn parse(cam_str: &str) -> Result<Self, CaError> {
    match cam_str {
      "text:sha256" => Ok(Self::Text),
      "fixed:sha256" => Ok(Self::Flat),
      "fixed:r:sha256" => Ok(Self::Recursive),
      other => {
        Err(CaError(format!(
          "medium: unsupported content address method '{other}'"
        )))
      },
    }
  }

  /// Whether the dump is a NAR rather than flat file content.
  #[must_use]
  pub const fn dump_is_nar(self) -> bool {
    matches!(self, Self::Recursive)
  }

  /// The content address string, as stored in path info.
  #[must_use]
  pub fn content_address(self, digest: &[u8; 32]) -> String {
    let hash = nixbase32::encode(digest);
    match self {
      Self::Text => format!("text:sha256:{hash}"),
      Self::Flat => format!("fixed:sha256:{hash}"),
      Self::Recursive => format!("fixed:r:sha256:{hash}"),
    }
  }

  /// The store path for a dump whose SHA-256 is `digest`.
  ///
  /// # Errors
  ///
  /// Fails for invalid names or references, and for flat dumps with
  /// references.
  pub fn store_path(
    self,
    name: &str,
    digest: &[u8; 32],
    references: &[String],
  ) -> Result<String, CaError> {
    let refs = references
      .iter()
      .map(|r| {
        r.parse::<StorePath>().map_err(|e| {
          CaError(format!("medium: invalid reference '{r}': {e:?}"))
        })
      })
      .collect::<Result<Vec<StorePath>, CaError>>()?;
    let addressed = match self {
      Self::Text => {
        ContentAddressed::Text {
          sha256:     *digest,
          references: &refs,
        }
      },
      Self::Flat if !refs.is_empty() => {
        return Err(CaError(
          "medium: flat content-addressed paths cannot have references".into(),
        ));
      },
      Self::Flat => ContentAddressed::Flat { sha256: *digest },
      Self::Recursive => {
        ContentAddressed::Recursive {
          sha256:     *digest,
          references: &refs,
          self_ref:   false,
        }
      },
    };
    addressed
      .store_path(name)
      .map(|p| p.as_str().to_owned())
      .map_err(|e| {
        CaError(format!("medium: invalid store path name '{name}': {e:?}"))
      })
  }
}

/// NAR bytes that precede the content of a single regular file of `len`
/// bytes.
#[must_use]
pub fn file_nar_header(len: u64) -> Vec<u8> {
  let mut out = Vec::with_capacity(96);
  for token in ["nix-archive-1", "(", "type", "regular", "contents"] {
    push_token(&mut out, token.as_bytes());
  }
  out.extend_from_slice(&len.to_le_bytes());
  out
}

/// NAR bytes that follow the content of a single regular file of `len`
/// bytes.
#[must_use]
pub fn file_nar_trailer(len: u64) -> Vec<u8> {
  let pad = usize::try_from(len.wrapping_neg() % 8).unwrap_or(0);
  let mut out = vec![0; pad];
  push_token(&mut out, b")");
  out
}

fn push_token(out: &mut Vec<u8>, token: &[u8]) {
  out.extend_from_slice(&(token.len() as u64).to_le_bytes());
  out.extend_from_slice(token);
  out.resize(out.len() + (8 - token.len() % 8) % 8, 0);
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn file_nar_is_well_formed() {
    for content in [&b""[..], b"x", b"12345678", b"hello world\n"] {
      let len = content.len() as u64;
      let mut expected = Vec::new();
      push_token(&mut expected, b"nix-archive-1");
      push_token(&mut expected, b"(");
      push_token(&mut expected, b"type");
      push_token(&mut expected, b"regular");
      push_token(&mut expected, b"contents");
      push_token(&mut expected, content);
      push_token(&mut expected, b")");
      let nar =
        [&file_nar_header(len), content, &file_nar_trailer(len)].concat();
      assert_eq!(nar, expected);
    }
  }

  #[test]
  fn methods() {
    assert_eq!(Method::parse("text:sha256"), Ok(Method::Text));
    assert_eq!(Method::parse("fixed:sha256"), Ok(Method::Flat));
    assert_eq!(Method::parse("fixed:r:sha256"), Ok(Method::Recursive));
    for bad in ["text:sha1", "fixed:md5", "fixed:r:sha512", "nar:sha256", ""] {
      assert!(Method::parse(bad).is_err(), "{bad}");
    }
  }

  #[test]
  fn flat_with_references_rejected() {
    let refs = ["/nix/store/00000000000000000000000000000000-x".to_owned()];
    assert!(Method::Flat.store_path("x", &[0; 32], &refs).is_err());
  }

  #[test]
  fn recursive_path_includes_references() {
    let digest = nixbase32::decode(
      b"1xqkzcb3909fp07qngljr4wcdnrh1gdam1m2n29i6hhrxlmkgkv1",
    )
    .unwrap()
    .try_into()
    .unwrap();
    let references =
      ["/nix/store/dxwkwjzdaq7ka55pkk252gh32bgpmql4-foo".to_owned()];
    assert_eq!(
      Method::Recursive
        .store_path("baz", &digest, &references)
        .unwrap(),
      "/nix/store/s89y431zzhmdn3k8r96rvakryddkpv2v-baz"
    );
  }
}
