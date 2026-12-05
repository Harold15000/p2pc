// SPDX-License-Identifier: Apache-2.0

//! "Remove" (H2 §8.8 `hub_gone`) starts the app's uninstaller as `nsis/hooks.nsh` needs it: plainly, with no argument
//! (started with `_?=<install dir>` it would take itself for an installer's uninstall and keep the node), and outside
//! the install folder. Unix only, where a shell script stands in for `uninstall.exe`. It is the only test of this
//! binary: a process that another test started while the script was still open for writing could keep the script from
//! running ("text file busy").

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use p2pc_desktop::invite::remove::{RemoveFailure, UNINSTALLER, start_uninstaller};

#[test]
fn remove_starts_the_uninstaller_next_to_the_app_plainly_and_outside_the_install_folder() {
    let install = tempfile::Builder::new()
        .prefix("install")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("an install folder");
    let exe = install.path().join("P2PC.exe");
    std::fs::write(&exe, b"").expect("the app");
    let report = install.path().join("ran");
    let uninstaller = install.path().join(UNINSTALLER);
    // It writes down how many arguments it got and the folder it runs in.
    let script = format!(
        "#!/bin/sh\nprintf '%s\\n%s\\n' \"$#\" \"$(pwd -P)\" > '{}'\n",
        report.display()
    );
    std::fs::write(&uninstaller, script).expect("the uninstaller");

    // One that cannot run did not start.
    assert_eq!(start_uninstaller(&exe).err(), Some(RemoveFailure::NotStarted));

    std::fs::set_permissions(&uninstaller, std::fs::Permissions::from_mode(0o755)).expect("runnable");
    let mut started = start_uninstaller(&exe).expect("started");
    assert!(started.wait().expect("it ran").success());
    let ran = std::fs::read_to_string(&report).expect("what it wrote");
    let (arguments, folder) = ran.trim_end().split_once('\n').expect("two lines");
    assert_eq!(arguments, "0", "started with no argument");
    let folder = Path::new(folder);
    assert_ne!(
        folder,
        install.path().canonicalize().unwrap(),
        "not in the install folder"
    );
    assert_eq!(folder, std::env::temp_dir().canonicalize().unwrap());
}
