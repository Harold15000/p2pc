// SPDX-License-Identifier: Apache-2.0

//! The device's key (H2 §5.3 step 1, §9.3).

use std::fmt;

use iroh::SecretKey;
use p2pc_proto::pair::EndpointKey;
use zeroize::Zeroizing;

/// The device's iroh secret key: its identity towards the hub.
///
/// The device creates it from the platform CSPRNG (`crypto.getRandomValues` in a browser) and **stores it before it
/// dials the hub** (§5.3 step 1), so that a crash after the hub registered the device never leaves a registered key
/// that the device forgot. Storing it is the app's job (§9.3: encrypted in IndexedDB in the browser; the operating
/// system's key store in the desktop app): this crate touches no storage.
///
/// `Debug` prints nothing of the key, and the type has no `Display` and no `Serialize`: the only way to its bytes is
/// [`DeviceKey::expose_bytes`].
#[derive(Clone)]
pub struct DeviceKey(SecretKey);

impl DeviceKey {
    /// A new key from the platform CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        Self(SecretKey::generate())
    }

    /// The key that the app loaded from its key store.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self(SecretKey::from_bytes(bytes))
    }

    /// The 32 raw bytes, for the app's key store (and for a native endpoint built outside this crate). They are
    /// wiped when the returned value is dropped. Never log them.
    #[must_use]
    pub fn expose_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0.to_bytes())
    }

    /// The device's NodeId: the public half, which the hub registers at pairing.
    #[must_use]
    pub fn node_id(&self) -> EndpointKey {
        EndpointKey::from_bytes(*self.0.public().as_bytes())
    }
}

impl fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeviceKey(<redacted>)")
    }
}
