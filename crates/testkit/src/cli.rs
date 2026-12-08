//! Run a binary and capture its exit code, stdout and stderr.

use std::ffi::OsStr;
use std::io::Write;
use std::process::{Command, Stdio};

/// What a finished process left behind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Run {
    /// Exit code, or `None` when the process was ended by a signal.
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl Run {
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }

    /// Standard output as text; panics if it is not UTF-8.
    #[track_caller]
    pub fn stdout_text(&self) -> &str {
        std::str::from_utf8(&self.stdout).expect("stdout is not UTF-8")
    }

    /// Standard error as text; panics if it is not UTF-8.
    #[track_caller]
    pub fn stderr_text(&self) -> &str {
        std::str::from_utf8(&self.stderr).expect("stderr is not UTF-8")
    }

    /// Panics, showing stderr, unless the process exited with `code`.
    #[track_caller]
    pub fn expect_code(&self, code: i32) -> &Self {
        assert_eq!(
            self.code,
            Some(code),
            "unexpected exit status; stderr: {}",
            String::from_utf8_lossy(&self.stderr)
        );
        self
    }

    /// Panics, showing stderr, unless the process exited with status 0.
    #[track_caller]
    pub fn expect_success(&self) -> &Self {
        self.expect_code(0)
    }

    /// Panics unless the process exited with `exit` and wrote one error line
    /// to stderr, `{"error":{"code":CODE,"offset":...,"field":...,"detail":...}}`,
    /// the shape every tool shares. Tools exit 2 for a usage error, 3 for
    /// input they cannot read or output they cannot publish, and 4 for input
    /// they read and rejected.
    #[track_caller]
    pub fn expect_error(&self, exit: i32, code: &str) -> &Self {
        self.expect_code(exit);
        let text = self.stderr_text();
        let line = text.strip_suffix('\n').unwrap_or(text);
        assert!(
            !line.is_empty() && !line.contains('\n'),
            "one error line expected: {text}"
        );
        let error = crate::json::document(line);
        assert_eq!(
            error.get("error.code").and_then(|v| v.as_str()),
            Some(code),
            "{text}"
        );
        for member in ["error.offset", "error.field", "error.detail"] {
            assert!(
                error.get(member).and_then(|v| v.as_str()).is_some(),
                "{member}: {text}"
            );
        }
        self
    }
}

/// Runs `binary` with `arguments` and an empty standard input, and waits for it to exit.
/// The environment and working directory are inherited; pass absolute paths.
#[track_caller]
pub fn run<I, S>(binary: impl AsRef<OsStr>, arguments: I) -> Run
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    run_with_input(binary, arguments, b"")
}

/// Like [`run`], but writes `input` to the process's standard input and then closes it.
#[track_caller]
pub fn run_with_input<I, S>(binary: impl AsRef<OsStr>, arguments: I, input: &[u8]) -> Run
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let binary = binary.as_ref();
    let name = binary.to_string_lossy();
    let mut child = Command::new(binary)
        .args(arguments)
        .stdin(if input.is_empty() {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| panic!("cannot run {name}: {error}"));
    let stdin = child.stdin.take();
    // Feed stdin from another thread so a child that fills its output pipe first cannot
    // deadlock against this one. A child that exits without reading is not an error.
    let output = std::thread::scope(|scope| {
        if let Some(mut pipe) = stdin {
            scope.spawn(move || {
                let _ = pipe.write_all(input);
            });
        }
        child.wait_with_output()
    })
    .unwrap_or_else(|error| panic!("cannot wait for {name}: {error}"));
    Run {
        code: output.status.code(),
        stdout: output.stdout,
        stderr: output.stderr,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_test_harness_itself_reports_success_and_failure() {
        // The only binary guaranteed to exist on every platform is this test executable.
        let this = std::env::current_exe().unwrap();
        let listed = run(&this, ["--list", "--exact", "cli::tests::no_such_test"]);
        assert!(listed.success());
        listed.expect_success().expect_code(0);
        assert!(listed.stdout_text().contains("0 tests"));
        let rejected = run(&this, ["--no-such-harness-option"]);
        assert!(!rejected.success());
        assert!(rejected.stderr_text().contains("no-such-harness-option"));
        assert!(rejected.stdout.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn exit_code_and_both_streams_are_captured_separately() {
        let done = run_with_input(
            "/bin/sh",
            ["-c", "cat; printf 'problem\\n' >&2; exit 7"],
            b"from stdin",
        );
        assert_eq!(done.code, Some(7));
        assert_eq!(done.stdout_text(), "from stdin");
        assert_eq!(done.stderr_text(), "problem\n");
        let quiet = run("/bin/sh", ["-c", "cat"]);
        assert_eq!((quiet.code, quiet.stdout.len()), (Some(0), 0));
    }

    #[cfg(unix)]
    #[test]
    fn large_input_and_output_do_not_deadlock() {
        let input = vec![b'x'; 1 << 20];
        let done = run_with_input("/bin/sh", ["-c", "cat; exit 0"], &input);
        assert_eq!(done.stdout.len(), input.len());
        let ignored = run_with_input("/bin/sh", ["-c", "exit 3"], &input);
        assert_eq!(ignored.code, Some(3));
    }

    #[cfg(unix)]
    #[test]
    #[should_panic(expected = "unexpected exit status; stderr: why")]
    fn expect_code_shows_stderr() {
        run("/bin/sh", ["-c", "printf why >&2; exit 2"]).expect_success();
    }
}
