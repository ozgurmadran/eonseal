//! `eonseal keygen -o id.eonseal [--pub id.pub] [--force]`

use std::path::PathBuf;

use eonseal_core::{Identity, Overwrite};

use super::{ask_new_passphrase, identity_path, refuse_existing, with_path};
use crate::{CliError, Env};

pub(super) fn run(
    output: Option<PathBuf>,
    public: Option<PathBuf>,
    force: bool,
    env: &mut Env<'_>,
) -> Result<(), CliError> {
    let id_path = identity_path(output, "-o")?;
    let pub_path = public.unwrap_or_else(|| id_path.with_extension("pub"));
    if pub_path == id_path {
        return Err(CliError::Usage(
            "the public key file must differ from the identity file".to_owned(),
        ));
    }
    // Refuse before asking for a passphrase and before the slow key generation.
    refuse_existing(&id_path, force)?;
    refuse_existing(&pub_path, force)?;
    let passphrase = ask_new_passphrase(
        env,
        "Passphrase for the new identity: ",
        "Repeat the passphrase: ",
    )?;
    let identity = Identity::generate()?;
    with_path(&id_path, identity.save(&id_path, passphrase))?;
    let recipient = identity.to_recipient();
    let overwrite = if force {
        Overwrite::Replace
    } else {
        Overwrite::Refuse
    };
    with_path(&pub_path, recipient.save(&pub_path, overwrite))?;
    writeln!(env.stderr, "Identity:    {}", id_path.display()).map_err(CliError::Io)?;
    writeln!(env.stderr, "Public key:  {}", pub_path.display()).map_err(CliError::Io)?;
    writeln!(env.stderr, "Fingerprint: {}", recipient.fingerprint()).map_err(CliError::Io)?;
    Ok(())
}
