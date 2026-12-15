//! The keys that open a file, shared by `decrypt` and `rekey` (INTENT.md §5, FR-9).

use eonseal_core::{DecryptOptions, DecryptPolicy, ForeignIdentity, Identity};

use super::{identity_path, load_identity, with_path};
use crate::cli::KeyArgs;
use crate::{CliError, Env};

pub(super) struct Keys {
    pub(super) identities: Vec<Identity>,
    foreign: Vec<ForeignIdentity>,
    policy: DecryptPolicy,
}

impl Keys {
    pub(super) fn options(&self) -> DecryptOptions<'_> {
        DecryptOptions {
            foreign: &self.foreign,
            policy: self.policy,
        }
    }
}

/// Checks the flags before any file is read or any passphrase is asked.
pub(super) fn check(args: &KeyArgs) -> Result<(), CliError> {
    if !args.age_identities.is_empty() && !args.allow_foreign_decrypt && !args.allow_legacy_decrypt
    {
        return Err(CliError::Usage(
            "--age-identity needs --allow-foreign-decrypt or --allow-legacy-decrypt".to_owned(),
        ));
    }
    Ok(())
}

/// Prints the opt-in warnings (INTENT.md K2) and loads every identity, asking for the passphrases.
pub(super) fn load(args: &KeyArgs, env: &mut Env<'_>) -> Result<Keys, CliError> {
    check(args)?;
    if args.allow_foreign_decrypt {
        warn(
            env,
            "--allow-foreign-decrypt: accepting age post-quantum stanzas; such files are not protected by \
             FrodoKEM or ML-KEM-1024",
        )?;
    }
    if args.allow_legacy_decrypt {
        warn(
            env,
            "--allow-legacy-decrypt: accepting age X25519 stanzas; such files are not protected against \
             quantum computers",
        )?;
    }

    // Without -i, the default identity is used, unless only age identities were given.
    let id_paths = if args.identities.is_empty() && args.age_identities.is_empty() {
        vec![identity_path(None, "-i")?]
    } else {
        args.identities.clone()
    };
    let mut identities = Vec::with_capacity(id_paths.len());
    for path in &id_paths {
        identities.push(load_identity(path, env)?);
    }
    let foreign = args
        .age_identities
        .iter()
        .map(|path| with_path(path, ForeignIdentity::load(path)))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Keys {
        identities,
        foreign,
        policy: DecryptPolicy::from_flags(args.allow_foreign_decrypt, args.allow_legacy_decrypt),
    })
}

pub(super) fn warn(env: &mut Env<'_>, msg: &str) -> Result<(), CliError> {
    writeln!(env.stderr, "eonseal: warning: {msg}").map_err(CliError::Io)
}
