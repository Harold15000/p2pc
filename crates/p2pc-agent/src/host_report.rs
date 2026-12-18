// SPDX-License-Identifier: Apache-2.0

//! The host report (H2 §8.10 "WSL2"): what Windows says about its free memory and its power, for an agent that runs
//! inside the WSL VM and sees only the VM.
//!
//! The agent never uses Windows interop or the Windows filesystem (CONTRIBUTING hard rule 8, H1 §9.0). So the desktop
//! app pushes the figures in: it writes one JSON line every 5 s to the standard input of one long-lived
//! `p2pc-agent host-report`, and that process ([`serve`]) is the only writer of `<data_dir>/host-report.json`.
//!
//! - **In** ([`parse_line`]): at most 256 bytes per line, exactly the fields `v`, `total_mb`, `available_mb` and
//!   `power`, with `available_mb ≤ total_mb ≤ 16 TiB` and a known `power`. Anything else is refused, and the file
//!   keeps what it had, which then goes stale.
//! - **Stored** ([`write`]): each accepted line, stamped with the distro's `CLOCK_BOOTTIME`, replaces the file
//!   atomically, mode 0600.
//! - **Out** ([`read`]): the agent opens the file without following links, takes at most 4 KiB of a regular file
//!   owned by its own user, and uses it only while it is at most 15 s old on that clock.
//!
//! A report can only lower the offer or pause the node ([`crate::live`]): whatever it says, the offer stays within
//! the owner's cap and the VM's own figure. Nothing of it goes to the hub.

use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// The file in the data dir.
pub const FILE_NAME: &str = "host-report.json";
/// Most bytes of one input line, the newline left out.
pub const MAX_LINE_BYTES: usize = 256;
/// Most bytes the agent reads of the file.
pub const MAX_FILE_BYTES: u64 = 4096;
/// The largest `total_mb`: 16 TiB.
pub const MAX_TOTAL_MB: u64 = 16 * 1024 * 1024;
/// How long a report counts, on `CLOCK_BOOTTIME`.
pub const FRESH_FOR: Duration = Duration::from_secs(15);
/// The only version of the line.
pub const VERSION: u64 = 1;

/// Windows' power state, as the app reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostPower {
    /// On external power.
    Ac,
    /// A system battery and no external power: the only value that pauses the node.
    Battery,
    /// No system battery.
    NoBattery,
    /// Windows could not tell.
    Unknown,
}

impl HostPower {
    /// The word on the wire.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ac => "ac",
            Self::Battery => "battery",
            Self::NoBattery => "no_battery",
            Self::Unknown => "unknown",
        }
    }
}

/// One accepted line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostReport {
    /// Windows' physical memory, in MiB.
    pub total_mb: u64,
    /// What of it is available, in MiB.
    pub available_mb: u64,
    /// Windows' power state.
    pub power: HostPower,
}

/// Why a line was refused. Never carries the line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    /// More than [`MAX_LINE_BYTES`].
    #[error("the line is longer than 256 bytes")]
    TooLong,
    /// Not a JSON value.
    #[error("the line is not JSON")]
    NotJson,
    /// Not an object with exactly `v`, `total_mb`, `available_mb` and `power`, each once.
    #[error("the line must have exactly the fields v, total_mb, available_mb and power")]
    Fields,
    /// `v` is not 1.
    #[error("only v 1 is understood")]
    Version,
    /// A figure that is not a whole number from 0 to 16 TiB.
    #[error("total_mb and available_mb must be whole numbers from 0 to 16 TiB in MiB")]
    Number,
    /// `available_mb > total_mb`.
    #[error("available_mb is above total_mb")]
    AvailableAboveTotal,
    /// `power` is not one of the four words.
    #[error("power must be \"ac\", \"battery\", \"no_battery\" or \"unknown\"")]
    Power,
}

/// The line as it must be: the four fields, each once. Their values are checked one by one afterwards, so that each
/// refusal names what is wrong.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Line {
    v: serde_json::Value,
    total_mb: serde_json::Value,
    available_mb: serde_json::Value,
    power: serde_json::Value,
}

/// What the file holds: the line's fields and the stamp.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    v: u64,
    total_mb: u64,
    available_mb: u64,
    power: HostPower,
    /// `CLOCK_BOOTTIME` when the line was accepted, in milliseconds.
    boottime_ms: u64,
}

/// Checks one input line (without its newline): see the module docs.
///
/// # Errors
/// Why it is refused.
pub fn parse_line(line: &[u8]) -> Result<HostReport, Refused> {
    if line.len() > MAX_LINE_BYTES {
        return Err(Refused::TooLong);
    }
    let value: serde_json::Value = serde_json::from_slice(line).map_err(|_| Refused::NotJson)?;
    if !value.is_object() {
        return Err(Refused::Fields);
    }
    // From the bytes again, not from `value`: a field given twice is refused here, where a JSON value would have
    // kept the last one.
    let line: Line = serde_json::from_slice(line).map_err(|_| Refused::Fields)?;
    if line.v.as_u64() != Some(VERSION) {
        return Err(Refused::Version);
    }
    let figure = |v: &serde_json::Value| v.as_u64().filter(|mb| *mb <= MAX_TOTAL_MB).ok_or(Refused::Number);
    let (total_mb, available_mb) = (figure(&line.total_mb)?, figure(&line.available_mb)?);
    if available_mb > total_mb {
        return Err(Refused::AvailableAboveTotal);
    }
    let power = serde_json::from_value(line.power).map_err(|_| Refused::Power)?;
    Ok(HostReport {
        total_mb,
        available_mb,
        power,
    })
}

/// Where the report is kept under `data_dir`.
#[must_use]
pub fn path(data_dir: &Path) -> PathBuf {
    data_dir.join(FILE_NAME)
}

/// The distro's `CLOCK_BOOTTIME`: time since boot, suspend included. The stamp of every stored report, and what its
/// age is measured against: a wall clock that jumps cannot make an old report fresh.
#[must_use]
pub fn boottime() -> Duration {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
    Duration::new(
        u64::try_from(now.tv_sec).unwrap_or(0),
        u32::try_from(now.tv_nsec).unwrap_or(0),
    )
}

/// Replaces `<data_dir>/host-report.json` with `report`, stamped `boottime`: a temporary file of mode 0600 in the
/// same directory, renamed over it, so a reader sees the old report or the new one, never a part of one.
///
/// # Errors
/// The file could not be written.
pub fn write(data_dir: &Path, report: &HostReport, boottime: Duration) -> io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let stored = Stored {
        v: VERSION,
        total_mb: report.total_mb,
        available_mb: report.available_mb,
        power: report.power,
        boottime_ms: u64::try_from(boottime.as_millis()).unwrap_or(u64::MAX),
    };
    let text = serde_json::to_string(&stored).map_err(io::Error::other)?;
    let tmp = data_dir.join(format!(".{FILE_NAME}.{:016x}.tmp", rand::random::<u64>()));
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(text.as_bytes())?;
        file.write_all(b"\n")?;
        drop(file);
        std::fs::rename(&tmp, path(data_dir))
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Why the agent does not use the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unusable {
    /// There is none.
    Missing,
    /// A symbolic link, a directory, anything but a regular file.
    NotAFile,
    /// More than [`MAX_FILE_BYTES`].
    TooLarge,
    /// Owned by another user than the agent's.
    NotOwned,
    /// Not what [`write`] writes.
    Invalid,
    /// Older than [`FRESH_FOR`], or stamped after `now` (another boot).
    Stale,
    /// It could not be read.
    Unreadable,
}

/// Reads the report for an agent running as `own_uid`, at `now` on `CLOCK_BOOTTIME`: the report and its age.
///
/// The file is opened without following a link in its last component (and without blocking on a FIFO put in its
/// place), and everything is checked on the open file, so what is checked is what is read.
///
/// # Errors
/// Why there is no report to use.
pub fn read(data_dir: &Path, own_uid: u32, now: Duration) -> Result<(HostReport, Duration), Unusable> {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};

    let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::CLOEXEC;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(i32::try_from(flags.bits()).unwrap_or(0))
        .open(path(data_dir))
        .map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                Unusable::Missing
            } else if e.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) {
                // `ELOOP`: the name is a symbolic link.
                Unusable::NotAFile
            } else {
                Unusable::Unreadable
            }
        })?;
    let meta = file.metadata().map_err(|_| Unusable::Unreadable)?;
    if !meta.is_file() {
        return Err(Unusable::NotAFile);
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(Unusable::TooLarge);
    }
    if meta.uid() != own_uid {
        return Err(Unusable::NotOwned);
    }
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Unusable::Unreadable)?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(Unusable::TooLarge);
    }
    let stored: Stored = serde_json::from_slice(&bytes).map_err(|_| Unusable::Invalid)?;
    if stored.v != VERSION || stored.total_mb > MAX_TOTAL_MB || stored.available_mb > stored.total_mb {
        return Err(Unusable::Invalid);
    }
    let age = now
        .checked_sub(Duration::from_millis(stored.boottime_ms))
        .filter(|age| *age <= FRESH_FOR)
        .ok_or(Unusable::Stale)?;
    Ok((
        HostReport {
            total_mb: stored.total_mb,
            available_mb: stored.available_mb,
            power: stored.power,
        },
        age,
    ))
}

/// What [`serve`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Served {
    /// Lines stored.
    pub accepted: u64,
    /// Lines refused.
    pub refused: u64,
}

/// `p2pc-agent host-report`: reads lines from `input` until it ends, stores each one that [`parse_line`] accepts,
/// stamped with `clock()`, and hands each refusal to `on_refused`. A line is never buffered beyond
/// [`MAX_LINE_BYTES`]: the rest of a longer one is read and dropped up to its newline. What comes after the last
/// newline is not a line.
///
/// # Errors
/// `input` failed, or the file could not be written.
pub fn serve(
    mut input: impl Read,
    data_dir: &Path,
    clock: impl Fn() -> Duration,
    mut on_refused: impl FnMut(Refused),
) -> io::Result<Served> {
    let mut served = Served::default();
    let mut line: Vec<u8> = Vec::with_capacity(MAX_LINE_BYTES);
    // The line in progress is longer than a line may be: its bytes are dropped as they come.
    let mut too_long = false;
    let mut buf = [0u8; 1024];
    loop {
        let n = match input.read(&mut buf) {
            Ok(0) => return Ok(served),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        for &byte in &buf[..n] {
            if byte != b'\n' {
                if line.len() < MAX_LINE_BYTES {
                    line.push(byte);
                } else {
                    too_long = true;
                }
                continue;
            }
            let result = if too_long {
                Err(Refused::TooLong)
            } else {
                parse_line(&line)
            };
            match result {
                Ok(report) => {
                    write(data_dir, &report, clock())?;
                    served.accepted += 1;
                }
                Err(why) => {
                    served.refused += 1;
                    on_refused(why);
                }
            }
            line.clear();
            too_long = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    const GOOD: &str = r#"{"v":1,"total_mb":32768,"available_mb":9000,"power":"ac"}"#;

    fn good() -> HostReport {
        HostReport {
            total_mb: 32_768,
            available_mb: 9000,
            power: HostPower::Ac,
        }
    }

    fn own_uid() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    fn s(secs: u64) -> Duration {
        Duration::from_secs(secs)
    }

    /// SI-H2-24: `host-report` takes exactly `{"v":1,"total_mb":…,"available_mb":…,"power":…}` with sane values.
    #[test]
    fn a_line_with_exactly_the_four_fields_is_accepted() {
        assert_eq!(parse_line(GOOD.as_bytes()), Ok(good()));
        // Any order, any JSON spacing, a carriage return before the newline.
        assert_eq!(
            parse_line(b" { \"power\" : \"battery\", \"available_mb\":0,\"total_mb\":0 , \"v\":1 }\r"),
            Ok(HostReport {
                total_mb: 0,
                available_mb: 0,
                power: HostPower::Battery
            })
        );
        for (word, power) in [
            ("ac", HostPower::Ac),
            ("battery", HostPower::Battery),
            ("no_battery", HostPower::NoBattery),
            ("unknown", HostPower::Unknown),
        ] {
            let line = format!(r#"{{"v":1,"total_mb":{MAX_TOTAL_MB},"available_mb":{MAX_TOTAL_MB},"power":"{word}"}}"#);
            assert_eq!(
                parse_line(line.as_bytes()),
                Ok(HostReport {
                    total_mb: MAX_TOTAL_MB,
                    available_mb: MAX_TOTAL_MB,
                    power
                }),
                "{word}"
            );
            assert_eq!(power.as_str(), word);
        }
    }

    /// SI-H2-24: `host-report` refuses an over-long line, a line that is not JSON, an extra or missing field, a
    /// negative or oversized number, `available_mb > total_mb` and an unknown `power`.
    #[test]
    fn every_other_line_is_refused() {
        let long = format!("{}{}", GOOD, " ".repeat(MAX_LINE_BYTES + 1 - GOOD.len()));
        assert_eq!(long.len(), MAX_LINE_BYTES + 1);
        let just = &long[..MAX_LINE_BYTES];
        assert_eq!(parse_line(just.as_bytes()), Ok(good()), "256 bytes are a line");
        let cases: Vec<(String, Refused)> = [
            (long.as_str(), Refused::TooLong),
            ("", Refused::NotJson),
            ("power=ac", Refused::NotJson),
            (
                r#"{"v":1,"total_mb":32768,"available_mb":9000,"power":"ac""#,
                Refused::NotJson,
            ),
            (
                r#"{"v":1,"total_mb":32768,"available_mb":9000,"power":"ac"} x"#,
                Refused::NotJson,
            ),
            (
                r#"{"v":1,"total_mb":32768,"available_mb":9000,"power":"ac"}{}"#,
                Refused::NotJson,
            ),
            ("\u{feff}{}", Refused::NotJson),
            // Not the object.
            ("[1,32768,9000,\"ac\"]", Refused::Fields),
            ("null", Refused::Fields),
            ("1", Refused::Fields),
            ("{}", Refused::Fields),
            // A field missing, one too many, one twice, one misspelt.
            (r#"{"v":1,"total_mb":32768,"available_mb":9000}"#, Refused::Fields),
            (
                r#"{"total_mb":32768,"available_mb":9000,"power":"ac"}"#,
                Refused::Fields,
            ),
            (
                r#"{"v":1,"total_mb":32768,"available_mb":9000,"power":"ac","battery_pct":40}"#,
                Refused::Fields,
            ),
            (
                r#"{"v":1,"total_mb":32768,"available_mb":9000,"power":"ac","power":"battery"}"#,
                Refused::Fields,
            ),
            (
                r#"{"v":1,"v":1,"total_mb":32768,"available_mb":9000,"power":"ac"}"#,
                Refused::Fields,
            ),
            (
                r#"{"v":1,"Total_mb":32768,"available_mb":9000,"power":"ac"}"#,
                Refused::Fields,
            ),
            // The version.
            (
                r#"{"v":2,"total_mb":32768,"available_mb":9000,"power":"ac"}"#,
                Refused::Version,
            ),
            (
                r#"{"v":0,"total_mb":32768,"available_mb":9000,"power":"ac"}"#,
                Refused::Version,
            ),
            (
                r#"{"v":"1","total_mb":32768,"available_mb":9000,"power":"ac"}"#,
                Refused::Version,
            ),
            (
                r#"{"v":1.0,"total_mb":32768,"available_mb":9000,"power":"ac"}"#,
                Refused::Version,
            ),
            // Numbers: negative, oversized, not whole, not numbers.
            (
                r#"{"v":1,"total_mb":-1,"available_mb":0,"power":"ac"}"#,
                Refused::Number,
            ),
            (
                r#"{"v":1,"total_mb":32768,"available_mb":-9000,"power":"ac"}"#,
                Refused::Number,
            ),
            (
                r#"{"v":1,"total_mb":16777217,"available_mb":9000,"power":"ac"}"#,
                Refused::Number,
            ),
            (
                r#"{"v":1,"total_mb":18446744073709551616,"available_mb":9000,"power":"ac"}"#,
                Refused::Number,
            ),
            (
                r#"{"v":1,"total_mb":32768.5,"available_mb":9000,"power":"ac"}"#,
                Refused::Number,
            ),
            (
                r#"{"v":1,"total_mb":3e4,"available_mb":9000,"power":"ac"}"#,
                Refused::Number,
            ),
            (
                r#"{"v":1,"total_mb":"32768","available_mb":9000,"power":"ac"}"#,
                Refused::Number,
            ),
            (
                r#"{"v":1,"total_mb":32768,"available_mb":null,"power":"ac"}"#,
                Refused::Number,
            ),
            (
                r#"{"v":1,"total_mb":32768,"available_mb":[9000],"power":"ac"}"#,
                Refused::Number,
            ),
            // More available than there is.
            (
                r#"{"v":1,"total_mb":32768,"available_mb":32769,"power":"ac"}"#,
                Refused::AvailableAboveTotal,
            ),
            // The power state.
            (
                r#"{"v":1,"total_mb":32768,"available_mb":9000,"power":"AC"}"#,
                Refused::Power,
            ),
            (
                r#"{"v":1,"total_mb":32768,"available_mb":9000,"power":"usb"}"#,
                Refused::Power,
            ),
            (
                r#"{"v":1,"total_mb":32768,"available_mb":9000,"power":""}"#,
                Refused::Power,
            ),
            (
                r#"{"v":1,"total_mb":32768,"available_mb":9000,"power":true}"#,
                Refused::Power,
            ),
            (
                r#"{"v":1,"total_mb":32768,"available_mb":9000,"power":null}"#,
                Refused::Power,
            ),
        ]
        .into_iter()
        .map(|(line, why)| (line.to_string(), why))
        .collect();
        for (line, why) in cases {
            let shown: String = line.chars().take(90).collect();
            assert_eq!(parse_line(line.as_bytes()), Err(why), "{shown}");
        }
        assert_eq!(
            parse_line(&[0xff, 0xfe, b'{', b'}']),
            Err(Refused::NotJson),
            "not UTF-8"
        );
    }

    /// SI-H2-24, H2 §8.10: each accepted line replaces the file atomically, mode 0600, stamped with the boot clock.
    #[test]
    fn the_report_is_stored_atomically_with_mode_0600() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(path(dir.path()), dir.path().join("host-report.json"));
        write(dir.path(), &good(), s(100)).unwrap();
        let meta = std::fs::metadata(path(dir.path())).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(read(dir.path(), own_uid(), s(100)), Ok((good(), s(0))));
        // A second one replaces it, whatever the mode of what was there.
        std::fs::set_permissions(path(dir.path()), std::fs::Permissions::from_mode(0o644)).unwrap();
        let next = HostReport {
            available_mb: 100,
            power: HostPower::Battery,
            ..good()
        };
        write(dir.path(), &next, s(105)).unwrap();
        assert_eq!(read(dir.path(), own_uid(), s(107)), Ok((next, s(2))));
        let meta = std::fs::metadata(path(dir.path())).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let names: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names, ["host-report.json"], "no temporary file is left");
        // The file holds the line's fields and the stamp, nothing else.
        let stored: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path(dir.path())).unwrap()).unwrap();
        assert_eq!(
            stored,
            serde_json::json!({"v": 1, "total_mb": 32768, "available_mb": 100, "power": "battery", "boottime_ms": 105_000})
        );
        // A data dir that is missing is an error, not a directory made on the side.
        assert!(write(&dir.path().join("missing"), &good(), s(1)).is_err());
        assert!(!dir.path().join("missing").exists());
    }

    /// SI-H2-24: the agent ignores a report older than 15 s, a symbolic link, a file over 4 KiB and one owned by
    /// another user.
    #[test]
    fn the_agent_ignores_a_report_it_cannot_trust() {
        let dir = tempfile::tempdir().unwrap();
        let uid = own_uid();
        assert_eq!(read(dir.path(), uid, s(100)), Err(Unusable::Missing));
        write(dir.path(), &good(), s(100)).unwrap();
        // Fresh for 15 s on the boot clock; a stamp after `now` is another boot's.
        assert_eq!(read(dir.path(), uid, s(115)), Ok((good(), s(15))));
        assert_eq!(
            read(dir.path(), uid, s(115) + Duration::from_millis(1)),
            Err(Unusable::Stale)
        );
        assert_eq!(read(dir.path(), uid, s(3600)), Err(Unusable::Stale));
        assert_eq!(read(dir.path(), uid, s(99)), Err(Unusable::Stale));
        // Owned by another user.
        assert_eq!(read(dir.path(), uid + 1, s(100)), Err(Unusable::NotOwned));
        // A symbolic link, even to a good report of the agent's own.
        let real = dir.path().join("real.json");
        std::fs::rename(path(dir.path()), &real).unwrap();
        std::os::unix::fs::symlink(&real, path(dir.path())).unwrap();
        assert_eq!(read(dir.path(), uid, s(100)), Err(Unusable::NotAFile));
        std::fs::remove_file(path(dir.path())).unwrap();
        // A directory in its place.
        std::fs::create_dir(path(dir.path())).unwrap();
        assert_eq!(read(dir.path(), uid, s(100)), Err(Unusable::NotAFile));
        std::fs::remove_dir(path(dir.path())).unwrap();
        // More than 4 KiB, although it is valid JSON; exactly 4 KiB is read.
        let text = std::fs::read_to_string(&real).unwrap();
        let padded = |len: usize| format!("{}{}", text.trim_end(), " ".repeat(len - text.trim_end().len()));
        std::fs::write(path(dir.path()), padded(4097)).unwrap();
        assert_eq!(read(dir.path(), uid, s(100)), Err(Unusable::TooLarge));
        std::fs::write(path(dir.path()), padded(4096)).unwrap();
        assert_eq!(read(dir.path(), uid, s(100)), Ok((good(), s(0))));
        // Not what `write` writes: another field, a figure out of bounds, no stamp, not JSON.
        for bad in [
            r#"{"v":1,"total_mb":32768,"available_mb":9000,"power":"ac","boottime_ms":100000,"extra":1}"#,
            r#"{"v":1,"total_mb":32768,"available_mb":40000,"power":"ac","boottime_ms":100000}"#,
            r#"{"v":1,"total_mb":16777217,"available_mb":9000,"power":"ac","boottime_ms":100000}"#,
            r#"{"v":2,"total_mb":32768,"available_mb":9000,"power":"ac","boottime_ms":100000}"#,
            r#"{"v":1,"total_mb":32768,"available_mb":9000,"power":"mains","boottime_ms":100000}"#,
            r#"{"v":1,"total_mb":32768,"available_mb":9000,"power":"ac"}"#,
            "",
            "not json",
        ] {
            std::fs::write(path(dir.path()), bad).unwrap();
            assert_eq!(read(dir.path(), uid, s(100)), Err(Unusable::Invalid), "{bad}");
        }
    }

    /// SI-H2-24: `host-report` reads at most 256 bytes per line, refuses what does not fit, and keeps going: a bad line
    /// never stops the reports, and never becomes the file.
    #[test]
    fn serve_stores_good_lines_and_drops_bad_ones_without_buffering_them() {
        let dir = tempfile::tempdir().unwrap();
        let battery = r#"{"v":1,"total_mb":32768,"available_mb":8000,"power":"battery"}"#;
        let mut input = Vec::new();
        input.extend_from_slice(GOOD.as_bytes());
        input.extend_from_slice(b"\n");
        // 1 MiB without a newline, then the end of that line.
        input.extend(std::iter::repeat_n(b'x', 1024 * 1024));
        input.extend_from_slice(b"\n");
        input.extend_from_slice(b"not json\n\n");
        input.extend_from_slice(battery.as_bytes());
        input.extend_from_slice(b"\r\n");
        // The last line has no newline: the input ended inside it, so it is not a line.
        input.extend_from_slice(GOOD.as_bytes());
        let ticks = std::cell::Cell::new(0u64);
        let clock = || {
            ticks.set(ticks.get() + 5);
            s(ticks.get())
        };
        let mut refused = Vec::new();
        // A reader that hands out 7 bytes at a time: lines never arrive whole.
        struct Trickle(std::io::Cursor<Vec<u8>>);
        impl Read for Trickle {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let n = buf.len().min(7);
                self.0.read(&mut buf[..n])
            }
        }
        let served = serve(Trickle(std::io::Cursor::new(input)), dir.path(), clock, |why| {
            refused.push(why);
        })
        .unwrap();
        assert_eq!(
            served,
            Served {
                accepted: 2,
                refused: 3
            }
        );
        assert_eq!(refused, [Refused::TooLong, Refused::NotJson, Refused::NotJson]);
        let (report, _) = read(dir.path(), own_uid(), s(10)).unwrap();
        assert_eq!(report.power, HostPower::Battery, "the last accepted line is the file");
        assert_eq!(report.available_mb, 8000);
    }

    /// The boot clock runs, and never backwards.
    #[test]
    fn the_boot_clock_moves_forward() {
        let a = boottime();
        let b = boottime();
        assert!(a > Duration::ZERO);
        assert!(b >= a);
    }
}
