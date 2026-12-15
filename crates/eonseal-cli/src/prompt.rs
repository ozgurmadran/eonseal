//! Passphrase input (INTENT.md K5, PLAN.md §3.6).
//!
//! Passphrases come only from an interactive prompt. There is deliberately no flag, environment variable, file
//! or descriptor for them; automation uses the library API. Tests inject their own [`PassphrasePrompt`].

use std::fmt;
use std::io;

use secrecy::SecretString;
use secrecy::zeroize::Zeroize;

/// Asks the user for a passphrase.
pub trait PassphrasePrompt {
    /// Shows `prompt` and reads one passphrase without echo.
    fn passphrase(&mut self, prompt: &str) -> io::Result<SecretString>;
}

/// Reads passphrases from the terminal (Unix: `/dev/tty`; Windows: the console), never from stdin.
#[derive(Default)]
pub struct TtyPrompt;

impl PassphrasePrompt for TtyPrompt {
    fn passphrase(&mut self, prompt: &str) -> io::Result<SecretString> {
        let mut typed = rpassword::prompt_password(prompt)?;
        let secret = SecretString::from(typed.as_str());
        typed.zeroize();
        Ok(secret)
    }
}

impl fmt::Debug for TtyPrompt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TtyPrompt")
    }
}
