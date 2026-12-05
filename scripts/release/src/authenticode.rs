// SPDX-License-Identifier: Apache-2.0

//! Whether a Windows executable carries an Authenticode signature (H2 §14.4): a non-empty certificate table (the
//! PE's security directory) inside the file. This checks presence only, so that a stable release cannot ship an
//! installer the signing step skipped; whether the signature is valid is `signtool verify /pa`'s job on the Windows
//! build host, in the (disabled) signing step of the release workflow.

/// How much of the file the headers are read from.
pub const HEADER_BYTES: usize = 4096;

/// The certificate table's file offset and size, if `header` (the first bytes of a file of `file_len` bytes) is a PE
/// image with one that lies inside the file.
#[must_use]
pub fn certificate_table(header: &[u8], file_len: u64) -> Option<(u64, u64)> {
    let u16_at = |at: usize| Some(u16::from_le_bytes(header.get(at..at.checked_add(2)?)?.try_into().ok()?));
    let u32_at = |at: usize| Some(u32::from_le_bytes(header.get(at..at.checked_add(4)?)?.try_into().ok()?));
    if header.get(0..2)? != b"MZ" {
        return None;
    }
    let pe = usize::try_from(u32_at(0x3c)?).ok()?;
    if header.get(pe..pe.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    // The optional header follows the 4-byte signature and the 20-byte COFF header.
    let opt = pe.checked_add(24)?;
    let (count_at, directories) = match u16_at(opt)? {
        0x10b => (opt + 92, opt + 96),   // PE32
        0x20b => (opt + 108, opt + 112), // PE32+
        _ => return None,
    };
    // The security directory is data directory 4; its "address" is a file offset.
    const SECURITY: usize = 4;
    if usize::try_from(u32_at(count_at)?).ok()? <= SECURITY {
        return None;
    }
    let entry = directories + SECURITY * 8;
    let offset = u64::from(u32_at(entry)?);
    let size = u64::from(u32_at(entry + 4)?);
    // At least a WIN_CERTIFICATE header (8 bytes), wholly inside the file.
    (size >= 8 && offset > 0 && offset.checked_add(size)? <= file_len).then_some((offset, size))
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    /// A minimal PE32+ header whose certificate table is `(offset, size)`, padded to `len` bytes.
    pub(crate) fn pe(table: (u32, u32), len: usize) -> Vec<u8> {
        let mut bytes = vec![0u8; len.max(512)];
        bytes[0..2].copy_from_slice(b"MZ");
        let e_lfanew: u32 = 0x80;
        bytes[0x3c..0x40].copy_from_slice(&e_lfanew.to_le_bytes());
        let pe = e_lfanew as usize;
        bytes[pe..pe + 4].copy_from_slice(b"PE\0\0");
        let opt = pe + 24;
        bytes[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        // NumberOfRvaAndSizes, then the data directories (8 bytes each); the security directory is the fifth.
        bytes[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        let security = opt + 112 + 4 * 8;
        bytes[security..security + 4].copy_from_slice(&table.0.to_le_bytes());
        bytes[security + 4..security + 8].copy_from_slice(&table.1.to_le_bytes());
        bytes
    }

    #[test]
    fn a_signed_pe_has_its_certificate_table_inside_the_file() {
        let bytes = pe((1024, 256), 2048);
        assert_eq!(certificate_table(&bytes, 2048), Some((1024, 256)));
    }

    #[test]
    fn an_unsigned_pe_or_anything_else_has_none() {
        // No table.
        assert_eq!(certificate_table(&pe((0, 0), 2048), 2048), None);
        // A table past the end of the file.
        assert_eq!(certificate_table(&pe((1024, 4096), 2048), 2048), None);
        // Too small for a WIN_CERTIFICATE header.
        assert_eq!(certificate_table(&pe((1024, 4), 2048), 2048), None);
        // Not a PE at all, or cut short.
        assert_eq!(certificate_table(b"P2PC dry-run stand-in installer", 31), None);
        assert_eq!(certificate_table(&pe((1024, 256), 2048)[..0x90], 2048), None);
        let mut pe32 = pe((1024, 256), 2048);
        pe32[0x80 + 24..0x80 + 26].copy_from_slice(&0x999u16.to_le_bytes());
        assert_eq!(certificate_table(&pe32, 2048), None);
        // An e_lfanew pointing anywhere.
        let mut wild = pe((1024, 256), 2048);
        wild[0x3c..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(certificate_table(&wild, 2048), None);
    }
}
