//! `eonseal pubkey -i id.eonseal`: prints the public key file (which carries the fingerprint).

use std::path::PathBuf;

use super::{identity_path, load_identity};
use crate::{CliError, Env};

pub(super) fn run(identity: Option<PathBuf>, env: &mut Env<'_>) -> Result<(), CliError> {
    let path = identity_path(identity, "-i")?;
    let identity = load_identity(&path, env)?;
    env.stdout
        .write_all(identity.to_recipient().to_armored().as_bytes())
        .map_err(CliError::Io)
}
