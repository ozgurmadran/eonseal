//! `eonseal fingerprint id.pub`

use std::path::Path;

use eonseal_core::Recipient;

use super::with_path;
use crate::{CliError, Env};

pub(super) fn run(public_key: &Path, env: &mut Env<'_>) -> Result<(), CliError> {
    let recipient = with_path(public_key, Recipient::load(public_key))?;
    writeln!(env.stdout, "{}", recipient.fingerprint()).map_err(CliError::Io)
}
