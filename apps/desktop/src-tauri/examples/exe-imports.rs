// SPDX-License-Identifier: Apache-2.0

//! The release pipeline's check that a built Windows program needs no Visual C++ runtime (H2 §14.4).
//!
//! A clean Windows 11 has no `VCRUNTIME140.dll` (§18, E10 part 1), so a program that imports it does not start
//! there. Tauri's build script links that runtime statically by default (`build > windows > staticVCRuntime`); this
//! check fails the release build when a built `.exe` imports it anyway.
//!
//! It reads the import tables of each PE file named on the command line (the regular imports and the delay-loaded
//! ones), prints the DLLs, and exits with 1 when one of them belongs to the Visual C++ redistributable (the runtime,
//! the C++ library, MFC, OpenMP, …), and with 2 when a file cannot be read as a PE image: a file it cannot read is
//! not a file it passed.
//!
//! It uses the standard library only. The release workflow therefore builds it with plain `rustc` in a moment, and
//! it runs on the Linux build host against a cross-built `.exe` as well:
//!
//! ```sh
//! cargo run --manifest-path apps/desktop/src-tauri/Cargo.toml --example exe-imports -- <path to an .exe>…
//! ```
//!
//! Its unit tests run with the crate's (`test = true` in `Cargo.toml`).

use std::fmt;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

/// The most entries read from one import table. Programs import a few dozen DLLs.
const MAX_IMPORTS: usize = 4096;

/// The longest DLL name read.
const MAX_NAME_LEN: usize = 260;

/// Why a file's imports could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeError {
    /// No `MZ` header or no `PE\0\0` signature.
    NotPe,
    /// The file ends inside a header, a table or a name.
    Truncated,
    /// A table or a name at an address that no section of the file holds.
    Unmapped,
    /// A format this check does not read: an optional header that is neither PE32 nor PE32+, or a delay-load table
    /// of the old kind (addresses instead of RVAs).
    Unsupported,
    /// An import table with more than [`MAX_IMPORTS`] entries.
    Endless,
    /// A DLL name that is not printable ASCII, or is longer than [`MAX_NAME_LEN`].
    BadName,
}

impl fmt::Display for PeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PeError::NotPe => "not a PE image",
            PeError::Truncated => "the file ends inside a header, a table or a name",
            PeError::Unmapped => "an import table or a name lies outside the file's sections",
            PeError::Unsupported => "a PE format this check does not read",
            PeError::Endless => "an import table without an end",
            PeError::BadName => "a DLL name that is not text",
        })
    }
}

/// The bytes `at..at + len` of the image.
fn bytes(image: &[u8], at: usize, len: usize) -> Result<&[u8], PeError> {
    at.checked_add(len)
        .and_then(|end| image.get(at..end))
        .ok_or(PeError::Truncated)
}

fn u16_at(image: &[u8], at: usize) -> Result<u16, PeError> {
    let b = bytes(image, at, 2)?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(image: &[u8], at: usize) -> Result<u32, PeError> {
    let b = bytes(image, at, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// A `u32` of the file as an offset or a count.
fn index(value: u32) -> Result<usize, PeError> {
    usize::try_from(value).map_err(|_| PeError::Unsupported)
}

/// One section of the image: where it is loaded and where its bytes are in the file.
#[derive(Debug, Clone, Copy)]
struct Section {
    /// Its RVA.
    address: u32,
    /// How many of its bytes the file holds.
    size: u32,
    /// Where they start in the file.
    file_offset: u32,
}

/// The parts of a PE image this check reads.
#[derive(Debug)]
struct Pe<'a> {
    image: &'a [u8],
    sections: Vec<Section>,
    /// The import table's RVA, when the image has one.
    imports: Option<u32>,
    /// The delay-load import table's RVA, when the image has one.
    delayed: Option<u32>,
}

impl<'a> Pe<'a> {
    fn parse(image: &'a [u8]) -> Result<Self, PeError> {
        // The DOS header names the place of the PE signature.
        if image.get(..2) != Some(&b"MZ"[..]) {
            return Err(PeError::NotPe);
        }
        let pe = index(u32_at(image, 0x3c)?)?;
        if bytes(image, pe, 4)? != b"PE\0\0" {
            return Err(PeError::NotPe);
        }
        // The COFF header, then the optional header with the data directories, then the section table.
        let coff = pe + 4;
        let section_count = usize::from(u16_at(image, coff + 2)?);
        let optional_size = usize::from(u16_at(image, coff + 16)?);
        let optional = coff + 20;
        let directories = match u16_at(image, optional)? {
            0x10b => optional + 96,
            0x20b => optional + 112,
            _ => return Err(PeError::Unsupported),
        };
        let directory_count = index(u32_at(image, directories - 4)?)?;
        // Data directory `n`: its RVA, when the image has that directory and it is not empty.
        let directory = |n: usize| -> Result<Option<u32>, PeError> {
            let at = directories + 8 * n;
            if n >= directory_count || at + 8 > optional + optional_size {
                return Ok(None);
            }
            let rva = u32_at(image, at)?;
            Ok((rva != 0).then_some(rva))
        };
        let (imports, delayed) = (directory(1)?, directory(13)?);

        let table = optional + optional_size;
        let mut sections = Vec::with_capacity(section_count.min(96));
        for n in 0..section_count {
            let at = table + 40 * n;
            sections.push(Section {
                address: u32_at(image, at + 12)?,
                size: u32_at(image, at + 16)?,
                file_offset: u32_at(image, at + 20)?,
            });
        }
        Ok(Self {
            image,
            sections,
            imports,
            delayed,
        })
    }

    /// Where the byte at `rva` is in the file. Only what a section holds in the file can be read.
    fn offset(&self, rva: u32) -> Result<usize, PeError> {
        for section in &self.sections {
            if let Some(within) = rva.checked_sub(section.address)
                && within < section.size
            {
                return index(section.file_offset)?
                    .checked_add(index(within)?)
                    .ok_or(PeError::Unmapped);
            }
        }
        Err(PeError::Unmapped)
    }

    /// The DLL name at `rva`: printable ASCII up to its NUL.
    fn name(&self, rva: u32) -> Result<String, PeError> {
        let start = self.offset(rva)?;
        let rest = self.image.get(start..).ok_or(PeError::Truncated)?;
        let Some(len) = rest.iter().take(MAX_NAME_LEN + 1).position(|b| *b == 0) else {
            // No NUL: the name is too long, or the file ends inside it.
            return Err(if rest.len() > MAX_NAME_LEN {
                PeError::BadName
            } else {
                PeError::Truncated
            });
        };
        let name = &rest[..len];
        if !name.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
            return Err(PeError::BadName);
        }
        String::from_utf8(name.to_vec()).map_err(|_| PeError::BadName)
    }

    /// The names of one import table: entries of `entry_size` bytes with the name's RVA at `name_at`, up to the
    /// entry whose name is 0. `check` sees each entry before its name is read.
    fn table(
        &self,
        rva: u32,
        entry_size: usize,
        name_at: usize,
        check: impl Fn(&[u8]) -> Result<(), PeError>,
    ) -> Result<Vec<String>, PeError> {
        let start = self.offset(rva)?;
        let mut names = Vec::new();
        for n in 0..=MAX_IMPORTS {
            let at = start.checked_add(entry_size * n).ok_or(PeError::Unmapped)?;
            let entry = bytes(self.image, at, entry_size)?;
            let name = u32_at(entry, name_at)?;
            if name == 0 {
                return Ok(names);
            }
            if n == MAX_IMPORTS {
                break;
            }
            check(entry)?;
            names.push(self.name(name)?);
        }
        Err(PeError::Endless)
    }
}

/// The DLLs a PE image imports: its import table, then its delay-load import table, each in the table's order.
fn imported_dlls(image: &[u8]) -> Result<Vec<String>, PeError> {
    let pe = Pe::parse(image)?;
    let mut dlls = Vec::new();
    if let Some(rva) = pe.imports {
        // IMAGE_IMPORT_DESCRIPTOR: 20 bytes, the name's RVA at 12.
        dlls.extend(pe.table(rva, 20, 12, |_| Ok(()))?);
    }
    if let Some(rva) = pe.delayed {
        // IMAGE_DELAYLOAD_DESCRIPTOR: 32 bytes, the attributes at 0 and the name's RVA at 4. Without bit 0 of the
        // attributes the fields are addresses, not RVAs (linkers before Visual C++ 7): not read here.
        dlls.extend(pe.table(rva, 32, 4, |entry| {
            if u32_at(entry, 0)? & 1 == 1 {
                Ok(())
            } else {
                Err(PeError::Unsupported)
            }
        })?);
    }
    Ok(dlls)
}

/// The DLLs of the Visual C++ redistributable, which a clean Windows 11 lacks, by the start of their names (with
/// their debug builds): the runtime (`VCRUNTIME140.dll`, `VCRUNTIME140_1.dll`), the C++ library (`MSVCP140.dll`, …),
/// the concurrency runtime, the C++/CX library, OpenMP, C++ AMP, and MFC (with its managed and language DLLs). Also
/// `ucrtbased.dll`, the debug build of the universal C runtime, which only Visual Studio installs.
///
/// A prefix can also match a DLL of Windows itself (`msvcp_win.dll`). Such a false alarm fails the release loudly;
/// it never lets through a program that does not start.
const VC_REDISTRIBUTABLE: [&str; 9] = [
    "vcruntime",
    "msvcp",
    "concrt140",
    "vccorlib140",
    "vcomp140",
    "vcamp140",
    "mfc140",
    "mfcm140",
    "ucrtbased",
];

/// Whether a DLL belongs to the Visual C++ redistributable ([`VC_REDISTRIBUTABLE`]). DLL names are not
/// case-sensitive.
fn is_vc_runtime(dll: &str) -> bool {
    let name = dll.to_ascii_lowercase();
    VC_REDISTRIBUTABLE.iter().any(|prefix| name.starts_with(prefix))
}

/// Checks each file, writes what it imports to `out` and each problem to `err`, and returns the exit code: 0 when
/// no file needs the Visual C++ redistributable, 1 when one does, 2 when one could not be read (or none was named).
fn run(paths: &[PathBuf], out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    if paths.is_empty() {
        let _ = writeln!(err, "usage: exe-imports <file.exe>...");
        return 2;
    }
    let mut code = 0;
    for path in paths {
        let shown = path.display();
        let dlls = match std::fs::read(path) {
            Ok(image) => imported_dlls(&image).map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        };
        match dlls {
            Ok(dlls) => {
                let _ = writeln!(out, "{shown}: imports {}", dlls.join(", "));
                for dll in dlls.iter().filter(|dll| is_vc_runtime(dll)) {
                    let _ = writeln!(
                        err,
                        "error: {shown} imports {dll}: a clean Windows 11 has no Visual C++ redistributable, so it \
                         must be linked statically (H2 §14.4)"
                    );
                    code = code.max(1);
                }
            }
            Err(e) => {
                let _ = writeln!(err, "error: {shown}: {e}");
                code = 2;
            }
        }
    }
    code
}

fn main() -> ExitCode {
    let paths: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    ExitCode::from(run(&paths, &mut std::io::stdout(), &mut std::io::stderr()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The one section of a test image: its RVA and its place in the file.
    const SECTION_RVA: u32 = 0x1000;
    const SECTION_AT: usize = 0x200;

    /// How a test image is built.
    struct Image<'a> {
        /// PE32+ (64-bit) or PE32.
        pe32_plus: bool,
        imports: Vec<&'a [u8]>,
        delayed: Vec<&'a [u8]>,
        /// The attributes of the delay-load entries: bit 0 says "RVAs".
        delay_attributes: u32,
    }

    impl<'a> Image<'a> {
        fn importing(imports: &[&'a str]) -> Self {
            Self {
                pe32_plus: true,
                imports: imports.iter().map(|n| n.as_bytes()).collect(),
                delayed: Vec::new(),
                delay_attributes: 1,
            }
        }

        fn delaying(mut self, delayed: &[&'a str]) -> Self {
            self.delayed = delayed.iter().map(|n| n.as_bytes()).collect();
            self
        }

        /// The image's bytes: the headers, then one section with the import table, the delay-load table and the
        /// names. The file ends with the last name's NUL, so every shorter file misses something.
        fn build(&self) -> Vec<u8> {
            let put16 = |image: &mut Vec<u8>, at: usize, v: u16| image[at..at + 2].copy_from_slice(&v.to_le_bytes());
            let put32 = |image: &mut Vec<u8>, at: usize, v: u32| image[at..at + 4].copy_from_slice(&v.to_le_bytes());
            let rva = |at: usize| SECTION_RVA + u32::try_from(at - SECTION_AT).expect("a small image");

            // The section's layout.
            let import_table = SECTION_AT;
            let import_entries = self.imports.len() + 1;
            let delay_table = import_table + 20 * import_entries;
            let names = delay_table + 32 * (self.delayed.len() + 1);
            let mut image = vec![0u8; names];

            // The names, and each table's entry that points to its name.
            for (i, name) in self.imports.iter().enumerate() {
                let at = image.len();
                image.extend_from_slice(name);
                image.push(0);
                put32(&mut image, import_table + 20 * i + 12, rva(at));
                // The import address table, anywhere in the section: only the name is read.
                put32(&mut image, import_table + 20 * i + 16, SECTION_RVA);
            }
            for (i, name) in self.delayed.iter().enumerate() {
                let at = image.len();
                image.extend_from_slice(name);
                image.push(0);
                put32(&mut image, delay_table + 32 * i, self.delay_attributes);
                put32(&mut image, delay_table + 32 * i + 4, rva(at));
            }
            let section_size = u32::try_from(image.len() - SECTION_AT).expect("a small image");

            // The headers.
            image[..2].copy_from_slice(b"MZ");
            let pe = 0x40;
            put32(&mut image, 0x3c, 0x40);
            image[pe..pe + 4].copy_from_slice(b"PE\0\0");
            let coff = pe + 4;
            let (machine, magic, directories, optional_size) = if self.pe32_plus {
                (0x8664u16, 0x20bu16, 112usize, 240u16)
            } else {
                (0x14c, 0x10b, 96, 224)
            };
            put16(&mut image, coff, machine);
            put16(&mut image, coff + 2, 1); // one section
            put16(&mut image, coff + 16, optional_size);
            let optional = coff + 20;
            put16(&mut image, optional, magic);
            put32(&mut image, optional + directories - 4, 16); // NumberOfRvaAndSizes
            if !self.imports.is_empty() {
                put32(&mut image, optional + directories + 8, rva(import_table));
                put32(
                    &mut image,
                    optional + directories + 12,
                    20 * u32::try_from(import_entries).expect("few"),
                );
            }
            if !self.delayed.is_empty() {
                put32(&mut image, optional + directories + 8 * 13, rva(delay_table));
                put32(&mut image, optional + directories + 8 * 13 + 4, 64);
            }
            let section = optional + usize::from(optional_size);
            image[section..section + 6].copy_from_slice(b".rdata");
            put32(&mut image, section + 8, section_size); // VirtualSize
            put32(&mut image, section + 12, SECTION_RVA);
            put32(&mut image, section + 16, section_size); // SizeOfRawData
            put32(&mut image, section + 20, u32::try_from(SECTION_AT).expect("small"));
            image
        }
    }

    fn names(dlls: &[&str]) -> Vec<String> {
        dlls.iter().map(|d| (*d).to_owned()).collect()
    }

    #[test]
    fn the_imports_of_a_64_bit_and_of_a_32_bit_image_are_listed_in_order() {
        for pe32_plus in [true, false] {
            let mut image = Image::importing(&["KERNEL32.dll", "USER32.dll", "api-ms-win-crt-runtime-l1-1-0.dll"]);
            image.pe32_plus = pe32_plus;
            assert_eq!(
                imported_dlls(&image.build()),
                Ok(names(&[
                    "KERNEL32.dll",
                    "USER32.dll",
                    "api-ms-win-crt-runtime-l1-1-0.dll"
                ])),
                "PE32+: {pe32_plus}"
            );
        }
    }

    #[test]
    fn delay_loaded_dlls_are_imports_too() {
        let image = Image::importing(&["KERNEL32.dll"]).delaying(&["VCRUNTIME140.dll", "ole32.dll"]);
        assert_eq!(
            imported_dlls(&image.build()),
            Ok(names(&["KERNEL32.dll", "VCRUNTIME140.dll", "ole32.dll"]))
        );
        // A delay-load table alone.
        let image = Image::importing(&[]).delaying(&["VCRUNTIME140.dll"]);
        assert_eq!(imported_dlls(&image.build()), Ok(names(&["VCRUNTIME140.dll"])));
    }

    #[test]
    fn an_image_without_an_import_table_imports_nothing() {
        assert_eq!(imported_dlls(&Image::importing(&[]).build()), Ok(Vec::new()));
    }

    #[test]
    fn the_visual_c_runtime_is_recognised_whatever_its_case() {
        for dll in [
            "VCRUNTIME140.dll",
            "vcruntime140.dll",
            "VCRUNTIME140_1.dll",
            "VCRuntime140D.DLL",
            "MSVCP140.dll",
            "msvcp140_atomic_wait.dll",
        ] {
            assert!(is_vc_runtime(dll), "{dll}");
        }
        // What every Windows 10 and 11 has: the system libraries, the universal C runtime and the old `msvcrt.dll`.
        for dll in [
            "KERNEL32.dll",
            "api-ms-win-crt-runtime-l1-1-0.dll",
            "ucrtbase.dll",
            "msvcrt.dll",
            "bcryptprimitives.dll",
            "WS2_32.dll",
            "",
        ] {
            assert!(!is_vc_runtime(dll), "{dll}");
        }
    }

    #[test]
    fn every_dll_of_the_visual_c_redistributable_is_recognised() {
        for dll in [
            // The concurrency runtime, the C++/CX library, OpenMP and C++ AMP, with their debug builds.
            "concrt140.dll",
            "CONCRT140D.DLL",
            "vccorlib140.dll",
            "vccorlib140d.dll",
            "VCOMP140.DLL",
            "vcomp140d.dll",
            "vcamp140.dll",
            "vcamp140d.dll",
            // MFC: ANSI and Unicode, debug, managed, and the language DLLs.
            "mfc140.dll",
            "MFC140U.dll",
            "mfc140ud.dll",
            "mfcm140.dll",
            "mfcm140u.dll",
            "mfc140chs.dll",
            "MFC140DEU.DLL",
            // The debug build of the universal C runtime, which only Visual Studio installs.
            "ucrtbased.dll",
        ] {
            assert!(is_vc_runtime(dll), "{dll}");
        }
        // Names that only look alike, of DLLs that Windows itself ships: the release universal C runtime, and MFC 4.2.
        for dll in ["ucrtbase.dll", "mfc42.dll", "mfc42u.dll"] {
            assert!(!is_vc_runtime(dll), "{dll}");
        }
    }

    #[test]
    fn a_file_that_is_not_a_pe_image_is_refused() {
        for not_pe in [
            &b""[..],
            b"M",
            b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0",
            b"#!/bin/sh\nexit 0\n",
            &[0u8; 4096],
        ] {
            assert!(imported_dlls(not_pe).is_err(), "{} bytes", not_pe.len());
        }
        // `MZ` without the PE signature where the header says it is.
        let mut image = Image::importing(&["KERNEL32.dll"]).build();
        image[0x40] = b'N';
        assert_eq!(imported_dlls(&image), Err(PeError::NotPe));
        // An optional header that is neither PE32 nor PE32+.
        let mut image = Image::importing(&["KERNEL32.dll"]).build();
        image[0x58..0x5a].copy_from_slice(&0x107u16.to_le_bytes());
        assert_eq!(imported_dlls(&image), Err(PeError::Unsupported));
    }

    #[test]
    fn a_file_cut_short_anywhere_is_refused_and_never_read_as_fewer_imports() {
        let image = Image::importing(&["KERNEL32.dll", "VCRUNTIME140.dll"])
            .delaying(&["ole32.dll"])
            .build();
        assert!(imported_dlls(&image).is_ok());
        for len in 0..image.len() {
            assert!(imported_dlls(&image[..len]).is_err(), "cut at {len} of {}", image.len());
        }
    }

    #[test]
    fn a_table_or_a_name_outside_the_file_s_sections_is_refused() {
        let image = Image::importing(&["KERNEL32.dll"]).build();
        let directories = 0x40 + 4 + 20 + 112;
        // The import table at an address before the section, and after it.
        for rva in [0x10u32, 0x0fff, 0x9000, u32::MAX] {
            let mut moved = image.clone();
            moved[directories + 8..directories + 12].copy_from_slice(&rva.to_le_bytes());
            assert_eq!(imported_dlls(&moved), Err(PeError::Unmapped), "{rva:#x}");
        }
        // The name at such an address.
        let mut moved = image.clone();
        moved[SECTION_AT + 12..SECTION_AT + 16].copy_from_slice(&0x9000u32.to_le_bytes());
        assert_eq!(imported_dlls(&moved), Err(PeError::Unmapped));
    }

    #[test]
    fn an_import_table_without_an_end_is_refused() {
        let many = vec!["KERNEL32.dll"; MAX_IMPORTS + 1];
        let mut image = Image::importing(&many);
        assert_eq!(imported_dlls(&image.build()), Err(PeError::Endless));
        // As many as the limit, with the table's end: read.
        image.imports.truncate(MAX_IMPORTS);
        assert_eq!(imported_dlls(&image.build()).map(|dlls| dlls.len()), Ok(MAX_IMPORTS));
    }

    #[test]
    fn a_name_that_is_not_text_is_refused() {
        let long = "x".repeat(MAX_NAME_LEN + 1);
        for bad in [
            &b"KERNEL\x0132.dll"[..],
            b"caf\xc3\xa9.dll",
            b"\xff\xfe",
            long.as_bytes(),
        ] {
            let mut image = Image::importing(&[]);
            image.imports = vec![bad];
            assert_eq!(
                imported_dlls(&image.build()),
                Err(PeError::BadName),
                "{} bytes",
                bad.len()
            );
        }
        // The longest name that is read.
        let longest = "x".repeat(MAX_NAME_LEN);
        assert_eq!(
            imported_dlls(&Image::importing(&[&longest]).build()),
            Ok(vec![longest.clone()])
        );
    }

    #[test]
    fn a_delay_load_table_of_the_old_kind_is_refused() {
        let mut image = Image::importing(&["KERNEL32.dll"]).delaying(&["ole32.dll"]);
        image.delay_attributes = 0;
        assert_eq!(imported_dlls(&image.build()), Err(PeError::Unsupported));
    }

    /// Runs the check over files with these contents.
    fn check(files: &[(&str, Vec<u8>)]) -> (u8, String, String) {
        let dir = tempfile::tempdir().expect("a temp dir");
        let paths: Vec<PathBuf> = files
            .iter()
            .map(|(name, bytes)| {
                let path = dir.path().join(name);
                std::fs::write(&path, bytes).expect("written");
                path
            })
            .collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(&paths, &mut out, &mut err);
        (
            code,
            String::from_utf8(out).expect("text"),
            String::from_utf8(err).expect("text"),
        )
    }

    #[test]
    fn programs_that_need_no_visual_c_runtime_pass() {
        let app = Image::importing(&["KERNEL32.dll", "api-ms-win-crt-heap-l1-1-0.dll"]).build();
        let installer = Image::importing(&["KERNEL32.dll", "USER32.dll"]).build();
        let (code, out, err) = check(&[("P2PC.exe", app), ("P2PC_0.2.0_x64-setup.exe", installer)]);
        assert_eq!(code, 0, "{err}");
        assert!(err.is_empty(), "{err}");
        // What each file imports is in the log.
        assert!(out.contains("P2PC.exe"), "{out}");
        assert!(out.contains("api-ms-win-crt-heap-l1-1-0.dll"), "{out}");
        assert!(out.contains("P2PC_0.2.0_x64-setup.exe"), "{out}");
    }

    #[test]
    fn a_program_that_imports_the_visual_c_runtime_fails_the_check() {
        let good = Image::importing(&["KERNEL32.dll"]).build();
        let needs_it = Image::importing(&["KERNEL32.dll", "VCRUNTIME140.dll"]).build();
        let delays_it = Image::importing(&["KERNEL32.dll"])
            .delaying(&["vcruntime140_1.dll"])
            .build();
        let (code, _, err) = check(&[("a.exe", good.clone()), ("b.exe", needs_it), ("c.exe", delays_it)]);
        assert_eq!(code, 1);
        assert!(err.contains("b.exe") && err.contains("VCRUNTIME140.dll"), "{err}");
        assert!(err.contains("c.exe") && err.contains("vcruntime140_1.dll"), "{err}");
        assert!(!err.contains("a.exe"), "{err}");
    }

    #[test]
    fn a_file_that_cannot_be_read_fails_the_check() {
        // Not a PE image.
        let (code, _, err) = check(&[("notes.exe", b"hello".to_vec())]);
        assert_eq!(code, 2);
        assert!(err.contains("notes.exe"), "{err}");
        // A file that is not there (a pattern of the shell that matched nothing).
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let missing = PathBuf::from("target/release/*.exe");
        assert_eq!(run(&[missing], &mut out, &mut err), 2);
        assert!(String::from_utf8_lossy(&err).contains("*.exe"));
        // No file at all: nothing was checked.
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(run(&[], &mut out, &mut err), 2);
        assert!(String::from_utf8_lossy(&err).contains("usage"));
        // A file that cannot be read outweighs one that fails.
        let needs_it = Image::importing(&["VCRUNTIME140.dll"]).build();
        let (code, _, _) = check(&[("a.exe", needs_it), ("b.exe", Vec::new())]);
        assert_eq!(code, 2);
    }
}
