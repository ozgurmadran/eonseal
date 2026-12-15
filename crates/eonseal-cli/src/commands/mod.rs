//! One module per command; shared helpers here.

mod decrypt;
mod encrypt;
mod fingerprint;
mod inspect;
mod keygen;
mod keys;
mod passwd;
mod pubkey;
mod rekey;

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use eonseal_core::{Identity, SecretString};
use secrecy::ExposeSecret;

use crate::cli::Command;
use crate::{CliError, Env, paths};

pub(crate) fn execute(command: Command, env: &mut Env<'_>) -> Result<(), CliError> {
    match command {
        Command::Keygen {
            output,
            public,
            force,
        } => keygen::run(output, public, force, env),
        Command::Pubkey { identity } => pubkey::run(identity, env),
        Command::Fingerprint { public_key } => fingerprint::run(&public_key, env),
        Command::Passwd { identity } => passwd::run(identity, env),
        Command::Encrypt {
            recipients,
            armor,
            output,
            force,
            input,
        } => encrypt::run(
            &encrypt::Args {
                recipients,
                armor,
                output,
                force,
                input,
            },
            env,
        ),
        Command::Decrypt {
            keys,
            output,
            force,
            input,
        } => decrypt::run(
            &decrypt::Args {
                keys,
                output,
                force,
                input,
            },
            env,
        ),
        Command::Inspect { input } => inspect::run(input.as_ref(), env),
        Command::Rekey {
            keys,
            recipients,
            file,
        } => rekey::run(&keys, &recipients, &file, env),
    }
}

/// The given identity path, or the default one.
fn identity_path(given: Option<PathBuf>, flag: &str) -> Result<PathBuf, CliError> {
    match given {
        Some(path) => Ok(path),
        None => paths::default_identity_path().ok_or_else(|| {
            CliError::Usage(format!(
                "cannot determine the default identity location; give the identity file with {flag}"
            ))
        }),
    }
}

/// `None` or `-`: standard input or output.
fn is_stdio(path: Option<&PathBuf>) -> bool {
    path.is_none_or(|p| p.as_os_str() == "-")
}

/// Adds the path to I/O errors from `eonseal-core`, so messages say which file failed.
fn with_path<T>(path: &Path, result: Result<T, eonseal_core::Error>) -> Result<T, CliError> {
    result.map_err(|e| match e {
        eonseal_core::Error::Io(io) => CliError::Core(eonseal_core::Error::Io(io::Error::new(
            io.kind(),
            format!("{}: {io}", path.display()),
        ))),
        other => CliError::Core(other),
    })
}

fn open_input(path: &Path) -> Result<File, CliError> {
    File::open(path)
        .map_err(|e| CliError::Io(io::Error::new(e.kind(), format!("{}: {e}", path.display()))))
}

fn refuse_existing(path: &Path, force: bool) -> Result<(), CliError> {
    if !force && std::fs::symlink_metadata(path).is_ok() {
        return Err(CliError::Exists(path.to_path_buf()));
    }
    Ok(())
}

fn ask(env: &mut Env<'_>, prompt: &str) -> Result<SecretString, CliError> {
    env.prompt.passphrase(prompt).map_err(|e| {
        CliError::Io(io::Error::new(
            e.kind(),
            format!("cannot read the passphrase from the terminal: {e}"),
        ))
    })
}

/// Asks twice for a new passphrase. The rules (NFC, at least 12 characters) are checked by `Identity::save`.
fn ask_new_passphrase(
    env: &mut Env<'_>,
    first: &str,
    second: &str,
) -> Result<SecretString, CliError> {
    let a = ask(env, first)?;
    let b = ask(env, second)?;
    if a.expose_secret() != b.expose_secret() {
        return Err(CliError::PassphraseMismatch);
    }
    Ok(a)
}

fn load_identity(path: &Path, env: &mut Env<'_>) -> Result<Identity, CliError> {
    let passphrase = ask(env, &format!("Passphrase for {}: ", path.display()))?;
    with_path(path, Identity::load(path, passphrase))
}
