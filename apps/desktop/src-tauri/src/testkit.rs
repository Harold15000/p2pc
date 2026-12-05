// SPDX-License-Identifier: Apache-2.0

//! Fakes shared by this crate's tests: a clock that moves only when a test moves it, and a command runner that starts
//! no process.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use p2pc_wsl::runner::{CommandRunner, Invocation, Output, POWERSHELL_EXE, Pause, RunError, SCHTASKS_EXE, WSL_EXE};

/// A [`Pause`] that never waits: a `sleep` moves its clock forward and is recorded. Clones share one clock, so a fake
/// of something that takes time can move the clock of the code under test.
#[derive(Debug, Default, Clone)]
pub(crate) struct FakePause {
    clock: Arc<Clock>,
}

#[derive(Debug, Default)]
struct Clock {
    now: Mutex<Duration>,
    sleeps: Mutex<Vec<Duration>>,
}

impl FakePause {
    /// Moves the clock forward without a recorded sleep (time that passed elsewhere).
    pub(crate) fn advance(&self, by: Duration) {
        *self.clock.now.lock().expect("lock") += by;
    }

    /// Every `sleep`, in order.
    pub(crate) fn sleeps(&self) -> Vec<Duration> {
        self.clock.sleeps.lock().expect("lock").clone()
    }
}

impl Pause for FakePause {
    fn sleep(&self, duration: Duration) {
        self.clock.sleeps.lock().expect("lock").push(duration);
        self.advance(duration);
    }

    fn now(&self) -> Duration {
        *self.clock.now.lock().expect("lock")
    }
}

type Matcher = Box<dyn Fn(&Invocation) -> bool + Send + Sync>;

/// Answers each invocation with the first matching rule (exit 127 without one) and records every call. A secret on a
/// command line fails the test. Clones share the rules and the record, so a test keeps one while the code under test
/// owns the other.
#[derive(Default, Clone)]
pub(crate) struct FakeRunner {
    shared: Arc<Shared>,
}

#[derive(Default)]
struct Shared {
    rules: Mutex<Vec<(Matcher, Result<Output, String>)>>,
    calls: Mutex<Vec<Invocation>>,
}

impl std::fmt::Debug for FakeRunner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeRunner").finish_non_exhaustive()
    }
}

impl FakeRunner {
    /// `reply` for every invocation `matcher` accepts (rules are tried in the order they were added).
    pub(crate) fn on(&self, matcher: impl Fn(&Invocation) -> bool + Send + Sync + 'static, reply: Output) {
        self.shared
            .rules
            .lock()
            .expect("lock")
            .push((Box::new(matcher), Ok(reply)));
    }

    /// The process cannot be started, for every invocation `matcher` accepts.
    pub(crate) fn fails(&self, matcher: impl Fn(&Invocation) -> bool + Send + Sync + 'static, why: &str) {
        self.shared
            .rules
            .lock()
            .expect("lock")
            .push((Box::new(matcher), Err(why.to_owned())));
    }

    /// Every invocation, in order.
    pub(crate) fn calls(&self) -> Vec<Invocation> {
        self.shared.calls.lock().expect("lock").clone()
    }

    /// The commands run inside the distro (what follows `--exec`), in order.
    pub(crate) fn distro_commands(&self) -> Vec<Vec<String>> {
        self.calls()
            .iter()
            .filter(|i| i.program() == WSL_EXE && i.arguments().get(4).map(String::as_str) == Some("--exec"))
            .map(|i| i.arguments()[5..].to_vec())
            .collect()
    }

    /// Every invocation as one line: the program's name and its arguments. A PowerShell script is `powershell`
    /// alone (its text is encoded).
    pub(crate) fn lines(&self) -> Vec<String> {
        self.calls()
            .iter()
            .map(|i| {
                if i.program() == POWERSHELL_EXE {
                    "powershell".to_owned()
                } else {
                    format!("{} {}", i.program(), i.arguments().join(" "))
                }
            })
            .collect()
    }
}

impl CommandRunner for FakeRunner {
    fn run(&self, inv: &Invocation) -> Result<Output, RunError> {
        assert_eq!(inv.check_no_secret(), Ok(()), "a secret on a command line: {inv:?}");
        self.shared.calls.lock().expect("lock").push(inv.clone());
        for (matcher, reply) in self.shared.rules.lock().expect("lock").iter() {
            if matcher(inv) {
                return match reply {
                    Ok(output) => Ok(output.clone()),
                    Err(why) => Err(RunError::Spawn {
                        program: inv.program().to_owned(),
                        kind: std::io::ErrorKind::NotFound,
                        message: why.clone(),
                    }),
                };
            }
        }
        Ok(Output {
            code: Some(127),
            stdout: Vec::new(),
            stderr: b"fake: no rule".to_vec(),
        })
    }
}

/// An output with this exit code and standard output.
pub(crate) fn output(code: i32, stdout: &str) -> Output {
    Output {
        code: Some(code),
        stdout: stdout.as_bytes().to_vec(),
        stderr: Vec::new(),
    }
}

fn in_the_distro(i: &Invocation) -> Option<&[String]> {
    let args = i.arguments();
    (i.program() == WSL_EXE && args.len() >= 5 && args[..5] == ["-d", "p2pc-node", "-u", "root", "--exec"])
        .then(|| &args[5..])
}

/// The distro command `cmd`, exactly.
pub(crate) fn runs(cmd: &'static [&'static str]) -> impl Fn(&Invocation) -> bool + Send + Sync {
    move |i| in_the_distro(i).is_some_and(|args| args.len() == cmd.len() && args.iter().zip(cmd).all(|(a, c)| a == c))
}

/// `wsl.exe` itself with exactly these arguments (`--terminate p2pc-node`, `--list --running --quiet`).
pub(crate) fn wsl(args: &'static [&'static str]) -> impl Fn(&Invocation) -> bool + Send + Sync {
    move |i| {
        i.program() == WSL_EXE
            && i.arguments().len() == args.len()
            && i.arguments().iter().zip(args).all(|(a, c)| a == c)
    }
}

/// `schtasks.exe` with this switch (`/DISABLE`, `/End`, `/ENABLE`, `/Run`).
pub(crate) fn schtasks(switch: &'static str) -> impl Fn(&Invocation) -> bool + Send + Sync {
    move |i| i.program() == SCHTASKS_EXE && i.arguments().iter().any(|a| a == switch)
}

/// Any PowerShell script.
pub(crate) fn powershell() -> impl Fn(&Invocation) -> bool + Send + Sync {
    |i| i.program() == POWERSHELL_EXE
}
