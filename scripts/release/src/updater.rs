// SPDX-License-Identifier: Apache-2.0

//! The Tauri updater's side of a release (H2 §14.1): the installer's signature and the channel's `latest.json`.
//!
//! Tauri's updater signature is a minisign signature made with the release key (§5.1), base64-encoded: the text of the
//! `.sig` file `tauri signer sign` writes. Its trusted comment is `timestamp:<unix time>\tfile:<name>\tversion:<v>`.
//! Tauri's plugin (`requireSignedVersion`, tauri-cli ≥ 2.12 [S11]) and the app's own gate
//! (`apps/desktop/src-tauri/src/update/artifact.rs`, SI-H2-15) read the `version:` field and require it to be the
//! version `latest.json` announces, because the endpoint's answer is not signed; the app also refuses a version that is
//! not above its own.

use std::io::Cursor;

use data_encoding::BASE64;
use minisign::{PublicKey, SecretKey, SignatureBox};
use semver::Version;

/// The largest signature text the desktop app reads (`MAX_SIGNATURE_TEXT` in `update/signature.rs`).
pub const MAX_SIGNATURE_TEXT: usize = 4096;

/// The untrusted comment of the signature (not covered by the signature; for people reading the `.sig` text).
const UNTRUSTED_COMMENT: &str = "signature from the p2pc release key";

/// The trusted comment of an installer's signature.
#[must_use]
pub fn trusted_comment(timestamp: i64, file_name: &str, version: &Version) -> String {
    format!("timestamp:{timestamp}\tfile:{file_name}\tversion:{version}")
}

/// A name the trusted comment can carry as one field: no separator, no path.
fn is_plain_file_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Why an installer was not signed.
#[derive(Debug, thiserror::Error)]
pub enum SignError {
    /// A name with a tab or a line break would add fields to the trusted comment.
    #[error("{0:?} is not a file name a signature can carry (letters, digits, `.`, `_` and `-` only)")]
    BadFileName(String),
    /// minisign refused to sign.
    #[error("cannot sign: {0}")]
    Minisign(String),
}

/// Signs an installer's bytes for the updater; returns the base64 signature that `latest.json` carries.
pub fn sign_artifact(
    key: &SecretKey,
    bytes: &[u8],
    file_name: &str,
    version: &Version,
    timestamp: i64,
) -> Result<String, SignError> {
    if !is_plain_file_name(file_name) {
        return Err(SignError::BadFileName(file_name.to_owned()));
    }
    let comment = trusted_comment(timestamp, file_name, version);
    let text = minisign::sign(None, key, Cursor::new(bytes), Some(&comment), Some(UNTRUSTED_COMMENT))
        .map_err(|e| SignError::Minisign(e.to_string()))?
        .into_string();
    if text.len() > MAX_SIGNATURE_TEXT {
        return Err(SignError::Minisign(format!(
            "the signature is over the {MAX_SIGNATURE_TEXT} bytes the app reads"
        )));
    }
    Ok(BASE64.encode(text.as_bytes()))
}

/// The `version:` field of a trusted comment, read as Tauri's plugin reads it: a tab-separated field, exactly.
fn signed_version(trusted_comment: &str) -> Option<&str> {
    trusted_comment
        .split('\t')
        .find_map(|field| field.strip_prefix("version:"))
}

fn parse_version(text: &str) -> Option<Version> {
    Version::parse(text.strip_prefix('v').unwrap_or(text)).ok()
}

/// Why an installer's signature was refused.
#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    /// Not base64 of a minisign signature, or too long for the app to read.
    #[error("the signature is not the base64 of a minisign signature the app reads")]
    Malformed,
    /// Another key, other bytes, or a legacy (not prehashed) signature.
    #[error("the signature does not verify: {0}")]
    BadSignature(String),
    /// No `version:` field (Tauri's `requireSignedVersion`).
    #[error("the signature carries no version")]
    NoSignedVersion,
    /// The signed version is not a semantic version.
    #[error("the signed version {0:?} is not a semantic version")]
    BadVersion(String),
    /// `latest.json` announces another version than the signature carries.
    #[error("the signature is for version {signed}, but the announced version is {announced:?}")]
    AnnouncedMismatch { signed: Version, announced: String },
}

/// Verifies an installer's bytes against its base64 signature as the updater does, and returns the signed version,
/// which must be the announced one.
pub fn verify_artifact(
    key: &PublicKey,
    bytes: &[u8],
    signature: &str,
    announced: &str,
) -> Result<Version, VerifyError> {
    if signature.len() > MAX_SIGNATURE_TEXT * 2 {
        return Err(VerifyError::Malformed);
    }
    let text = BASE64
        .decode(signature.trim().as_bytes())
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .filter(|text| text.len() <= MAX_SIGNATURE_TEXT)
        .ok_or(VerifyError::Malformed)?;
    let sig = SignatureBox::from_string(&text).map_err(|_| VerifyError::Malformed)?;
    // `allow_legacy = false`: the app accepts prehashed signatures only.
    minisign::verify(key, &sig, Cursor::new(bytes), true, false, false)
        .map_err(|e| VerifyError::BadSignature(e.to_string()))?;
    let comment = sig
        .trusted_comment()
        .map_err(|e| VerifyError::BadSignature(e.to_string()))?;
    let signed_text = signed_version(&comment).ok_or(VerifyError::NoSignedVersion)?;
    let signed = parse_version(signed_text).ok_or_else(|| VerifyError::BadVersion(signed_text.to_owned()))?;
    if parse_version(announced.trim()).as_ref() != Some(&signed) {
        return Err(VerifyError::AnnouncedMismatch {
            signed,
            announced: announced.to_owned(),
        });
    }
    Ok(signed)
}

/// The updater key as Tauri's plugin and the app take it (`P2PC_UPDATER_PUBKEY`): base64 of the minisign `.pub` text.
pub fn updater_pubkey(key: &PublicKey) -> Result<String, minisign::PError> {
    let text = key.to_box()?.into_string();
    Ok(BASE64.encode(text.as_bytes()))
}

/// The release key as the app and the hub compile it in (`P2PC_RELEASE_PUBKEY`, `P2PC_RELEASE_PUBLIC_KEY`): the
/// base64 line of a minisign public key file.
#[must_use]
pub fn release_pubkey(key: &PublicKey) -> String {
    key.to_base64()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use minisign::{KeyPair, PublicKeyBox};

    use super::*;

    const NAME: &str = "P2PC_0.2.0-beta.1_x64-setup.exe";

    fn v(text: &str) -> Version {
        Version::parse(text).unwrap()
    }

    fn signature_box(tauri_signature: &str) -> SignatureBox {
        let text = String::from_utf8(BASE64.decode(tauri_signature.as_bytes()).unwrap()).unwrap();
        SignatureBox::from_string(&text).unwrap()
    }

    #[test]
    fn the_trusted_comment_is_tauris_with_the_version() {
        assert_eq!(
            trusted_comment(1_764_900_000, NAME, &v("0.2.0-beta.1")),
            "timestamp:1764900000\tfile:P2PC_0.2.0-beta.1_x64-setup.exe\tversion:0.2.0-beta.1"
        );
    }

    #[test]
    fn a_signed_installer_verifies_with_the_key_in_tauris_encoding() {
        let pair = KeyPair::generate_unencrypted_keypair().unwrap();
        let bytes = b"an installer";
        let signature = sign_artifact(&pair.sk, bytes, NAME, &v("0.2.0-beta.1"), 1_764_900_000).unwrap();

        // As Tauri's plugin reads them: the key is base64 of the `.pub` text, the signature base64 of the `.sig` text.
        let pub_text = String::from_utf8(BASE64.decode(updater_pubkey(&pair.pk).unwrap().as_bytes()).unwrap()).unwrap();
        let key = PublicKeyBox::from_string(&pub_text).unwrap().into_public_key().unwrap();
        let sig = signature_box(&signature);
        assert!(sig.is_prehashed(), "the app refuses legacy signatures");
        minisign::verify(&key, &sig, Cursor::new(bytes), true, false, false).unwrap();
        assert_eq!(
            sig.trusted_comment().unwrap(),
            trusted_comment(1_764_900_000, NAME, &v("0.2.0-beta.1"))
        );
        assert!(BASE64.decode(signature.as_bytes()).unwrap().len() <= MAX_SIGNATURE_TEXT);

        assert_eq!(
            verify_artifact(&pair.pk, bytes, &signature, "0.2.0-beta.1").unwrap(),
            v("0.2.0-beta.1")
        );
        // The announced version may carry a `v`, as Tauri and the app accept.
        assert_eq!(
            verify_artifact(&pair.pk, bytes, &signature, "v0.2.0-beta.1").unwrap(),
            v("0.2.0-beta.1")
        );
    }

    #[test]
    fn the_release_key_is_minisigns_one_line_form() {
        let pair = KeyPair::generate_unencrypted_keypair().unwrap();
        let line = release_pubkey(&pair.pk);
        assert!(!line.contains('\n'));
        assert_eq!(PublicKey::from_base64(&line).unwrap().to_base64(), pair.pk.to_base64());
    }

    #[test]
    fn other_bytes_another_key_or_another_version_are_refused() {
        let pair = KeyPair::generate_unencrypted_keypair().unwrap();
        let other = KeyPair::generate_unencrypted_keypair().unwrap();
        let signature = sign_artifact(&pair.sk, b"one", NAME, &v("0.2.0"), 1).unwrap();

        assert!(matches!(
            verify_artifact(&pair.pk, b"two", &signature, "0.2.0"),
            Err(VerifyError::BadSignature(_))
        ));
        assert!(matches!(
            verify_artifact(&other.pk, b"one", &signature, "0.2.0"),
            Err(VerifyError::BadSignature(_))
        ));
        assert!(matches!(
            verify_artifact(&pair.pk, b"one", &signature, "0.2.1"),
            Err(VerifyError::AnnouncedMismatch { .. })
        ));
        assert!(matches!(
            verify_artifact(&pair.pk, b"one", "not base64!", "0.2.0"),
            Err(VerifyError::Malformed)
        ));
    }

    #[test]
    fn a_signature_without_a_version_is_refused() {
        let pair = KeyPair::generate_unencrypted_keypair().unwrap();
        let text = minisign::sign(None, &pair.sk, Cursor::new(b"one"), Some("timestamp:1\tfile:x"), None)
            .unwrap()
            .into_string();
        let signature = BASE64.encode(text.as_bytes());
        assert!(matches!(
            verify_artifact(&pair.pk, b"one", &signature, "0.2.0"),
            Err(VerifyError::NoSignedVersion)
        ));
    }

    #[test]
    fn a_file_name_that_would_add_fields_is_refused() {
        let pair = KeyPair::generate_unencrypted_keypair().unwrap();
        for name in ["a\tversion:9.9.9", "a\nb", "", "a b.exe", "../a.exe"] {
            assert!(
                matches!(
                    sign_artifact(&pair.sk, b"x", name, &v("0.2.0"), 1),
                    Err(SignError::BadFileName(_))
                ),
                "{name:?}"
            );
        }
    }
}
