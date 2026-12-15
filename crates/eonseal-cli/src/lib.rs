//! The `eonseal` command-line tool (INTENT.md §5).
//!
//! All cryptography is in `eonseal-core` (INTENT.md K6). This crate parses arguments, asks for passphrases
//! through [`PassphrasePrompt`], and maps errors to the exit codes of INTENT.md §5. [`run`] does everything, so
//! tests drive the same code as the binary with an injected prompt and in-memory stdio.

#![forbid(unsafe_code)]

mod cli;
mod commands;
pub mod paths;
pub mod prompt;

use std::ffi::OsString;
use std::fmt;
use std::io::{self, Read, Write};
use std::path::PathBuf;

use clap::Parser;

pub use prompt::{PassphrasePrompt, TtyPrompt};

/// Exit codes (INTENT.md §5, D-4).
pub mod exit {
    /// Success.
    pub const SUCCESS: u8 = 0;
    /// I/O or internal error.
    pub const IO: u8 = 1;
    /// Usage error.
    pub const USAGE: u8 = 2;
    /// No matching key.
    pub const NO_MATCHING_KEY: u8 = 3;
    /// The file is corrupted or modified, including the K2 resource limits.
    pub const CORRUPTED: u8 = 4;
    /// Key file error: invalid identity or public key file, failed checks, wrong passphrase, permissions.
    pub const KEY_FILE: u8 = 5;
    /// Policy error: recipient mixing, foreign or legacy stanzas without opt-in, recipient count.
    pub const POLICY: u8 = 6;
}

/// The outside world of one CLI run.
pub struct Env<'a> {
    /// Where passphrases come from.
    pub prompt: &'a mut dyn PassphrasePrompt,
    /// Standard input (data only, never passphrases).
    pub stdin: &'a mut dyn Read,
    /// Standard output.
    pub stdout: &'a mut dyn Write,
    /// Standard error: messages and warnings.
    pub stderr: &'a mut dyn Write,
    /// Whether stdout is a terminal (binary output to a terminal is refused).
    pub stdout_is_terminal: bool,
}

impl fmt::Debug for Env<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Env { .. }")
    }
}

/// An error of one CLI run, with its exit code.
#[derive(Debug)]
pub(crate) enum CliError {
    Core(eonseal_core::Error),
    Usage(String),
    PassphraseMismatch,
    Exists(PathBuf),
    Io(io::Error),
}

impl From<eonseal_core::Error> for CliError {
    fn from(e: eonseal_core::Error) -> Self {
        CliError::Core(e)
    }
}

impl CliError {
    fn exit_code(&self) -> u8 {
        use eonseal_core::Error;
        match self {
            CliError::Core(Error::NoMatchingKey) => exit::NO_MATCHING_KEY,
            CliError::Core(Error::Corrupted(_)) => exit::CORRUPTED,
            CliError::Core(Error::KeyFile(_)) | CliError::PassphraseMismatch => exit::KEY_FILE,
            CliError::Core(Error::Policy(_)) => exit::POLICY,
            CliError::Usage(_) => exit::USAGE,
            CliError::Core(_) | CliError::Exists(_) | CliError::Io(_) => exit::IO,
        }
    }

    fn report(&self, verbose: bool, stderr: &mut dyn Write) -> io::Result<()> {
        match self {
            CliError::Core(e) => {
                write!(stderr, "eonseal: error: {e}")?;
                if let eonseal_core::Error::Io(io) = e
                    && io.kind() == io::ErrorKind::AlreadyExists
                {
                    write!(stderr, " (use --force to overwrite it)")?;
                }
                writeln!(stderr)?;
                if verbose && let Some(detail) = e.detail() {
                    writeln!(stderr, "eonseal: detail: {detail}")?;
                }
            }
            CliError::Usage(msg) => writeln!(stderr, "eonseal: usage error: {msg}")?,
            CliError::PassphraseMismatch => {
                writeln!(stderr, "eonseal: error: the passphrases do not match")?;
            }
            CliError::Exists(path) => writeln!(
                stderr,
                "eonseal: error: {} already exists (use --force to overwrite it)",
                path.display()
            )?,
            CliError::Io(e) => writeln!(stderr, "eonseal: error: {e}")?,
        }
        stderr.flush()
    }
}

/// Runs the CLI with `args` (including the program name) and returns the exit code.
pub fn run<I, T>(args: I, env: &mut Env<'_>) -> u8
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = match cli::Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(e) => {
            // Help and version go to stdout with code 0; usage errors to stderr with code 2.
            let (out, code): (&mut dyn Write, u8) = if e.use_stderr() {
                (&mut *env.stderr, exit::USAGE)
            } else {
                (&mut *env.stdout, exit::SUCCESS)
            };
            let _ = write!(out, "{}", e.render());
            let _ = out.flush();
            return code;
        }
    };
    let result =
        commands::execute(cli.command, env).and_then(|()| env.stdout.flush().map_err(CliError::Io));
    match result {
        Ok(()) => exit::SUCCESS,
        Err(e) => {
            let _ = e.report(cli.verbose, env.stderr);
            e.exit_code()
        }
    }
}
