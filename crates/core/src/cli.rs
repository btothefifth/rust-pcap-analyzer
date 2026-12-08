//! Shared command-line plumbing: one argument cursor, one exit-code table and
//! the one-line JSON error written to standard error.
//!
//! Every tool exits 0 when it completes, 2 for a usage or label error, 3 when
//! it cannot read its input or publish its output, and 4 when it read the
//! input and rejected it (malformed, unsupported, over a budget, or a failed
//! `--require-clean`).
//!
//! Arguments come from `args_os`. A path that is not UTF-8 is still a usable
//! path, and an option or number that is not UTF-8 is a usage error rather than
//! a panic.
use crate::{json::Json, Error, ErrorCode, Result};
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::process::ExitCode;
use std::str::FromStr;

/// Process exit status shared by every tool.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Exit {
    Success,
    /// The command line or a label file was wrong.
    Usage,
    /// The input could not be read or the output could not be published.
    Io,
    /// The input was read and rejected.
    Rejected,
}

impl Exit {
    pub fn code(self) -> u8 {
        match self {
            Self::Success => 0,
            Self::Usage => 2,
            Self::Io => 3,
            Self::Rejected => 4,
        }
    }

    /// The status for a failed run.
    pub fn of(error: &Error) -> Self {
        match error.code {
            ErrorCode::Usage | ErrorCode::InvalidLabel => Self::Usage,
            ErrorCode::Io | ErrorCode::OutputExists => Self::Io,
            _ => Self::Rejected,
        }
    }
}

impl From<Exit> for ExitCode {
    fn from(exit: Exit) -> Self {
        Self::from(exit.code())
    }
}

/// Writes `error` to standard error as its [`error_line`] and returns the
/// status a tool exits with.
pub fn fail(error: &Error) -> ExitCode {
    eprintln!("{}", error_line(error));
    Exit::of(error).into()
}

/// The process arguments after the program name, as text. An argument that
/// is not UTF-8 is a usage error.
pub fn text_args() -> Result<Vec<String>> {
    std::env::args_os()
        .skip(1)
        .map(|item| {
            item.into_string()
                .map_err(|_| usage("command arguments must be UTF-8".to_owned()))
        })
        .collect()
}

/// The error as one JSON object, without a trailing newline:
/// `{"error":{"code":...,"offset":"...","field":...,"detail":...}}`. The offset is a
/// decimal string so a 64-bit value survives a JavaScript consumer.
pub fn error_line(error: &Error) -> String {
    Json::object([(
        "error",
        Json::object([
            ("code", error.code.as_str().into()),
            ("offset", error.offset.to_string().into()),
            ("field", error.field.into()),
            ("detail", error.detail.as_str().into()),
        ]),
    )])
    .encode()
}

/// A usage error about the command line.
pub fn usage(detail: impl Into<String>) -> Error {
    Error::new(ErrorCode::Usage, 0, "arguments", detail)
}

/// A forward-only cursor over the command line.
///
/// `what` names the expected argument in error text, for example `"capture
/// path"` or `"value for --frame"`.
pub struct ArgCursor {
    items: Vec<OsString>,
    at: usize,
}

impl ArgCursor {
    /// The process arguments after the program name.
    pub fn from_env() -> Self {
        Self::new(std::env::args_os().skip(1))
    }

    pub fn new<I>(items: I) -> Self
    where
        I: IntoIterator,
        I::Item: Into<OsString>,
    {
        Self {
            items: items.into_iter().map(Into::into).collect(),
            at: 0,
        }
    }

    /// Arguments not yet consumed.
    pub fn remaining(&self) -> usize {
        self.items.len() - self.at
    }

    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// The next argument, without consuming it.
    pub fn peek(&self) -> Option<&OsStr> {
        self.items.get(self.at).map(OsString::as_os_str)
    }

    /// Consume the next argument uninterpreted.
    pub fn next_os(&mut self) -> Option<OsString> {
        let item = self.items.get_mut(self.at).map(std::mem::take)?;
        self.at += 1;
        Some(item)
    }

    /// Consume the next argument as text, if there is one. Used for the option
    /// loop: `while let Some(flag) = cursor.next_text("option")? { ... }`.
    pub fn next_text(&mut self, what: &str) -> Result<Option<String>> {
        self.next_os()
            .map(|item| {
                item.into_string()
                    .map_err(|_| usage(format!("{what} must be UTF-8")))
            })
            .transpose()
    }

    /// Consume a required text argument.
    pub fn text(&mut self, what: &str) -> Result<String> {
        self.next_text(what)?
            .ok_or_else(|| usage(format!("missing {what}")))
    }

    /// Consume a required path. Any byte sequence the platform accepts is kept.
    pub fn path(&mut self, what: &str) -> Result<PathBuf> {
        self.next_os()
            .map(PathBuf::from)
            .ok_or_else(|| usage(format!("missing {what}")))
    }

    /// Consume a required argument and parse it.
    pub fn parse<T: FromStr>(&mut self, what: &str) -> Result<T> {
        self.text(what)?
            .parse()
            .map_err(|_| usage(format!("invalid {what}")))
    }

    /// Require that every argument was consumed.
    pub fn finish(self) -> Result<()> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(usage("unexpected argument".to_owned()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_are_zero_two_three_and_four() {
        assert_eq!(
            [Exit::Success, Exit::Usage, Exit::Io, Exit::Rejected].map(Exit::code),
            [0, 2, 3, 4]
        );
    }

    #[test]
    fn errors_map_to_usage_io_or_rejected_input() {
        let exit = |code| Exit::of(&Error::new(code, 0, "field", "detail"));
        for code in [ErrorCode::Usage, ErrorCode::InvalidLabel] {
            assert_eq!(exit(code), Exit::Usage, "{code:?}");
        }
        for code in [ErrorCode::Io, ErrorCode::OutputExists] {
            assert_eq!(exit(code), Exit::Io, "{code:?}");
        }
        for code in [
            ErrorCode::BadMagic,
            ErrorCode::Truncated,
            ErrorCode::LimitExceeded,
            ErrorCode::ProtocolFraming,
            ErrorCode::SourceMismatch,
            ErrorCode::Invariant,
        ] {
            assert_eq!(exit(code), Exit::Rejected, "{code:?}");
        }
    }

    #[test]
    fn error_line_is_one_escaped_json_object() {
        let error = Error::new(ErrorCode::Truncated, u64::MAX, "pcap_record", "a \"b\"\n");
        assert_eq!(
            error_line(&error),
            concat!(
                r#"{"error":{"code":"truncated","offset":"18446744073709551615","#,
                r#""field":"pcap_record","detail":"a \"b\"\n"}}"#
            )
        );
    }

    #[test]
    fn cursor_reads_positionals_options_and_values_in_order() {
        let mut cursor = ArgCursor::new(["analyze", "in.pcap", "--frame", "7", "--evidence"]);
        assert_eq!(cursor.remaining(), 5);
        assert_eq!(cursor.text("command").unwrap(), "analyze");
        assert_eq!(cursor.peek(), Some(OsStr::new("in.pcap")));
        assert_eq!(
            cursor.path("capture path").unwrap(),
            PathBuf::from("in.pcap")
        );
        let mut frame = None;
        let mut evidence = false;
        while let Some(flag) = cursor.next_text("option").unwrap() {
            match flag.as_str() {
                "--frame" => frame = Some(cursor.parse::<u64>("value for --frame").unwrap()),
                "--evidence" => evidence = true,
                other => panic!("unexpected {other}"),
            }
        }
        assert_eq!((frame, evidence), (Some(7), true));
        assert!(cursor.is_empty() && cursor.peek().is_none());
        cursor.finish().unwrap();
    }

    #[test]
    fn missing_invalid_and_trailing_arguments_are_usage_errors() {
        let detail = |error: Error| {
            assert_eq!(
                (error.code, error.offset, error.field),
                (ErrorCode::Usage, 0, "arguments")
            );
            error.detail
        };
        let mut cursor = ArgCursor::new(["--frame", "-1", "extra"]);
        cursor.text("option").unwrap();
        assert_eq!(
            detail(cursor.parse::<u64>("value for --frame").unwrap_err()),
            "invalid value for --frame"
        );
        assert_eq!(detail(cursor.finish().unwrap_err()), "unexpected argument");

        let mut empty = ArgCursor::new(Vec::<OsString>::new());
        assert_eq!(empty.next_text("option").unwrap(), None);
        assert_eq!(
            detail(empty.text("command").unwrap_err()),
            "missing command"
        );
        assert_eq!(
            detail(empty.path("capture path").unwrap_err()),
            "missing capture path"
        );
        assert_eq!(
            detail(empty.parse::<u8>("value for --depth").unwrap_err()),
            "missing value for --depth"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_non_utf8_argument_is_a_valid_path_but_not_valid_text() {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        let raw = || OsString::from_vec(vec![b'a', 0xff]);
        let mut cursor = ArgCursor::new([raw(), raw(), raw()]);
        assert_eq!(
            cursor.path("capture path").unwrap().as_os_str().as_bytes(),
            [b'a', 0xff]
        );
        let error = cursor.text("command").unwrap_err();
        assert_eq!(
            (error.code, error.detail.as_str()),
            (ErrorCode::Usage, "command must be UTF-8")
        );
        assert_eq!(
            cursor.parse::<u8>("frame").unwrap_err().detail,
            "frame must be UTF-8"
        );
        assert!(cursor.is_empty());
    }
}
