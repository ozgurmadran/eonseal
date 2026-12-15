//! `eonseal rekey -i id.eonseal -r new.pub [-r ...] file.age`: re-encrypts a file in place, atomically, to new
//! recipients under a fresh file key (INTENT.md K6, K7).

use std::path::{Path, PathBuf};

use eonseal_core::consts::MAX_RECIPIENTS;
use eonseal_core::{Error, PolicyError, Recipient, rekey_file_with};

use super::{keys, with_path};
use crate::cli::KeyArgs;
use crate::{CliError, Env};

pub(super) fn run(
    key_args: &KeyArgs,
    recipients: &[PathBuf],
    file: &Path,
    env: &mut Env<'_>,
) -> Result<(), CliError> {
    keys::check(key_args)?;
    let recipients = recipients
        .iter()
        .map(|path| with_path(path, Recipient::load(path)))
        .collect::<Result<Vec<_>, _>>()?;
    // Checked here as well, so that no passphrase is asked for a command that cannot succeed.
    if recipients.is_empty() {
        return Err(CliError::Core(Error::Policy(PolicyError::NoRecipients)));
    }
    if recipients.len() > MAX_RECIPIENTS {
        return Err(CliError::Core(Error::Policy(
            PolicyError::TooManyRecipients,
        )));
    }
    if let Err(e) = std::fs::metadata(file) {
        return with_path(file, Err(Error::Io(e)));
    }
    let keys = keys::load(key_args, env)?;
    with_path(
        file,
        rekey_file_with(file, &keys.identities, &recipients, &keys.options()),
    )
}
