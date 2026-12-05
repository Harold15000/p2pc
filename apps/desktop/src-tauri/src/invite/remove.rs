// SPDX-License-Identifier: Apache-2.0

//! "Remove" on a joined PC whose cloud is gone (H2 §8.8 `hub_gone`): the app starts its uninstaller, which asks first
//! and then runs the cleanup of §8.7 (`nsis/hooks.nsh`), and quits, so that the uninstaller does not have to close it.
//!
//! The uninstaller is `uninstall.exe` next to the app's executable (the per-user NSIS install). It starts plainly, with
//! no argument: started with `_?=<install dir>` it would run in place, which `hooks.nsh` takes for an installer's
//! uninstall that keeps the node. It starts outside the install folder, which it removes.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

/// The uninstaller's file name, next to the app's executable.
pub const UNINSTALLER: &str = "uninstall.exe";

/// Why the uninstaller did not start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RemoveFailure {
    /// There is no uninstaller next to the app: a build that its installer did not install.
    #[error("no uninstaller next to the app")]
    NoUninstaller,
    /// The uninstaller is there but did not start.
    #[error("the uninstaller did not start")]
    NotStarted,
}

/// The uninstaller of the app whose executable is `exe`.
pub fn uninstaller_of(exe: &Path) -> PathBuf {
    exe.with_file_name(UNINSTALLER)
}

/// Starts the uninstaller of the app whose executable is `exe`, and returns at once with its process.
pub fn start_uninstaller(exe: &Path) -> Result<Child, RemoveFailure> {
    let uninstaller = uninstaller_of(exe);
    if !uninstaller.is_file() {
        return Err(RemoveFailure::NoUninstaller);
    }
    Command::new(&uninstaller)
        .current_dir(std::env::temp_dir())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| RemoveFailure::NotStarted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_uninstaller_is_the_one_next_to_the_app_s_executable() {
        let folder = Path::new("P2PC");
        assert_eq!(uninstaller_of(&folder.join("P2PC.exe")), folder.join("uninstall.exe"));
    }

    #[test]
    fn without_an_uninstaller_next_to_the_app_nothing_starts() {
        let install = tempfile::tempdir().expect("an install folder");
        let exe = install.path().join("P2PC.exe");
        std::fs::write(&exe, b"").expect("the app");
        assert_eq!(start_uninstaller(&exe).err(), Some(RemoveFailure::NoUninstaller));
        // A folder of that name is no uninstaller either.
        std::fs::create_dir(install.path().join(UNINSTALLER)).expect("a folder");
        assert_eq!(start_uninstaller(&exe).err(), Some(RemoveFailure::NoUninstaller));
    }
}
