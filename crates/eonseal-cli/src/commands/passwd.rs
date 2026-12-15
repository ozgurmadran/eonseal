//! `eonseal passwd -i id.eonseal`: loads the identity with the old passphrase (all K5 checks), asks twice for
//! the new one and replaces the file atomically (INTENT.md §5, K5, K7). The key is never written in plaintext.

use std::path::PathBuf;

use eonseal_core::Identity;

use super::{ask, ask_new_passphrase, identity_path, with_path};
use crate::{CliError, Env};

pub(super) fn run(identity: Option<PathBuf>, env: &mut Env<'_>) -> Result<(), CliError> {
    let path = identity_path(identity, "-i")?;
    let old = ask(env, &format!("Old passphrase for {}: ", path.display()))?;
    let identity = with_path(&path, Identity::load(&path, old))?;
    let new = ask_new_passphrase(env, "New passphrase: ", "Repeat the new passphrase: ")?;
    with_path(&path, identity.save(&path, new))?;
    writeln!(env.stderr, "Passphrase changed: {}", path.display()).map_err(CliError::Io)
}
