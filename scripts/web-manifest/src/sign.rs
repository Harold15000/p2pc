// SPDX-License-Identifier: Apache-2.0

//! Signing and verifying `web-manifest.json` with the release key (minisign, H2 spec §5.1 and §9.6).
//!
//! The signature covers the exact bytes of the manifest. Its trusted comment names the manifest's two versions
//! (`p2pc-web web_version=<v> min_hub_version=<v>`), and [`verify_manifest`] requires them to be the manifest's, so a
//! signature cannot vouch for other versions than the ones the key signed. `minisign::sign` makes prehashed
//! signatures, the only kind the desktop app accepts.
//!
//! The signer does not trust its input: [`sign_build`] signs only a manifest in the bytes `write` gives it, and only
//! while the build directory beside it is exactly what it lists. No key lives in the repository: the CLI reads the
//! release manager's key file, and the tests make throwaway keys.

use std::io::Cursor;
use std::path::Path;

use data_encoding::{BASE64, BASE64_NOPAD};
use minisign::{PublicKey, PublicKeyBox, SecretKey, SecretKeyBox, SignatureBox};

use crate::manifest::{
    MANIFEST_PATH, MAX_MANIFEST_BYTES, MAX_SIGNATURE_BYTES, ManifestError, SIGNATURE_PATH, WebManifest, read_bounded,
};

/// The first line of every minisign key and signature file.
const COMMENT: &str = "untrusted comment:";
/// The largest key text read.
const MAX_KEY_TEXT: usize = 4096;

/// The trusted comment of a manifest's signature.
#[must_use]
pub fn trusted_comment(manifest: &WebManifest) -> String {
    format!(
        "p2pc-web web_version={} min_hub_version={}",
        manifest.web_version, manifest.min_hub_version
    )
}

/// Why a build was not signed.
#[derive(Debug, thiserror::Error)]
pub enum SignError {
    /// The manifest is not valid, not as `write` writes it, or not what the build directory holds.
    #[error(transparent)]
    Manifest(#[from] ManifestError),
    /// minisign refused to sign.
    #[error("cannot sign: {0}")]
    Minisign(String),
}

/// Why a build did not verify.
#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    /// The manifest or the signature could not be read, the manifest breaks a rule, or the build directory is not what
    /// it lists.
    #[error(transparent)]
    Manifest(#[from] ManifestError),
    /// The signature is malformed, legacy, another key's, or over other bytes.
    #[error("the signature does not verify: {0}")]
    BadSignature(String),
    /// A good signature whose trusted comment names other versions than the manifest has.
    #[error("the signature says {signed:?} but the manifest is {expected:?}")]
    CommentMismatch { signed: String, expected: String },
}

/// Why a key file could not be used.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// Not a minisign key, in any of the forms read.
    #[error("not a minisign {0} key")]
    NotAKey(&'static str),
    /// An encrypted secret key with no password given.
    #[error("the secret key is encrypted: pass --password-env <VAR>")]
    Encrypted,
    /// The password does not decrypt the key.
    #[error("cannot decrypt the secret key: {0}")]
    Decrypt(String),
}

/// Signs the build in `dist`: its `web-manifest.json` as `write` wrote it, and only if the directory is what it lists.
/// Returns the text of `web-manifest.json.minisig`.
pub fn sign_build(dist: &Path, secret_key: &SecretKey) -> Result<String, SignError> {
    let bytes = read_bounded(&dist.join(MANIFEST_PATH), MAX_MANIFEST_BYTES)?;
    let manifest = WebManifest::from_canonical_json(&bytes)?;
    manifest.check_build(dist)?;
    let signature = minisign::sign(
        None,
        secret_key,
        Cursor::new(&bytes),
        Some(&trusted_comment(&manifest)),
        Some("signature from the p2pc release key"),
    )
    .map_err(|e| SignError::Minisign(e.to_string()))?
    .into_string();
    if signature.len() > MAX_SIGNATURE_BYTES {
        return Err(SignError::Minisign(format!(
            "the signature is over the {MAX_SIGNATURE_BYTES} bytes the desktop app reads"
        )));
    }
    Ok(signature)
}

/// Verifies the bytes of a manifest against the text of its signature, and returns the manifest. The sizes are checked
/// first, the signature second (legacy signatures refused, as the desktop app does), and the bytes are parsed only once
/// the key has vouched for them; then the trusted comment must name the manifest's versions.
pub fn verify_manifest(
    manifest_json: &[u8],
    signature: &str,
    public_key: &PublicKey,
) -> Result<WebManifest, VerifyError> {
    if manifest_json.len() > MAX_MANIFEST_BYTES {
        return Err(ManifestError::TooLarge.into());
    }
    if signature.len() > MAX_SIGNATURE_BYTES {
        return Err(VerifyError::BadSignature(format!("over {MAX_SIGNATURE_BYTES} bytes")));
    }
    let signature = SignatureBox::from_string(signature).map_err(|e| VerifyError::BadSignature(e.to_string()))?;
    minisign::verify(public_key, &signature, Cursor::new(manifest_json), true, false, false)
        .map_err(|e| VerifyError::BadSignature(e.to_string()))?;
    let manifest = WebManifest::from_json(manifest_json)?;
    let signed = signature
        .trusted_comment()
        .map_err(|e| VerifyError::BadSignature(e.to_string()))?;
    let expected = trusted_comment(&manifest);
    if signed != expected {
        return Err(VerifyError::CommentMismatch { signed, expected });
    }
    Ok(manifest)
}

/// Verifies the build in `dist`: the signature of its manifest, the trusted comment, and every file.
pub fn verify_build(dist: &Path, public_key: &PublicKey) -> Result<WebManifest, VerifyError> {
    let bytes = read_bounded(&dist.join(MANIFEST_PATH), MAX_MANIFEST_BYTES)?;
    let signature = read_bounded(&dist.join(SIGNATURE_PATH), MAX_SIGNATURE_BYTES)?;
    let signature = String::from_utf8(signature).map_err(|_| VerifyError::BadSignature("not UTF-8".to_owned()))?;
    let manifest = verify_manifest(&bytes, &signature, public_key)?;
    manifest.check_build(dist)?;
    Ok(manifest)
}

/// `text` as the text of a minisign key file: as it is, or decoded from Tauri's base64 of it.
fn minisign_text(text: &str) -> Option<String> {
    let text = text.trim();
    if text.starts_with(COMMENT) {
        return Some(text.to_owned());
    }
    let decoded = BASE64
        .decode(text.as_bytes())
        .or_else(|_| BASE64_NOPAD.decode(text.as_bytes()))
        .ok()?;
    let inner = String::from_utf8(decoded).ok()?;
    let inner = inner.trim();
    inner.starts_with(COMMENT).then(|| inner.to_owned())
}

/// A secret key file: minisign's, or Tauri's (base64 of minisign's). `password` decrypts an encrypted key; an
/// unencrypted key needs none.
pub fn read_secret_key(text: &str, password: Option<String>) -> Result<SecretKey, KeyError> {
    let not_a_key = || KeyError::NotAKey("secret");
    if text.len() > MAX_KEY_TEXT {
        return Err(not_a_key());
    }
    let boxed = minisign_text(text).ok_or_else(not_a_key)?;
    let encoded = boxed.lines().nth(1).ok_or_else(not_a_key)?;
    let raw = BASE64.decode(encoded.trim().as_bytes()).map_err(|_| not_a_key())?;
    let encrypted = SecretKey::from_bytes(&raw).map_err(|_| not_a_key())?.is_encrypted();
    let key_box = SecretKeyBox::from_string(&boxed).map_err(|_| not_a_key())?;
    if !encrypted {
        return key_box.into_unencrypted_secret_key().map_err(|_| not_a_key());
    }
    let password = password.ok_or(KeyError::Encrypted)?;
    key_box
        .into_secret_key(Some(password))
        .map_err(|e| KeyError::Decrypt(e.to_string()))
}

/// A public key: a minisign `.pub` file, minisign's one-line base64 (as the app compiles it in), or Tauri's base64 of
/// the `.pub` file.
pub fn read_public_key(text: &str) -> Result<PublicKey, KeyError> {
    let not_a_key = || KeyError::NotAKey("public");
    let text = text.trim();
    if text.is_empty() || text.len() > MAX_KEY_TEXT {
        return Err(not_a_key());
    }
    if !text.contains('\n')
        && let Ok(key) = PublicKey::from_base64(text)
    {
        return Ok(key);
    }
    let boxed = minisign_text(text).ok_or_else(not_a_key)?;
    PublicKeyBox::from_string(&boxed)
        .and_then(PublicKeyBox::into_public_key)
        .map_err(|_| not_a_key())
}
