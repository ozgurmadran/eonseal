//! `eonseal decrypt -i id.eonseal [-o output] [input]`, with the FR-9 opt-in flags.

use std::fs::File;
use std::io::Read;
use std::path::PathBuf;

use eonseal_core::{Overwrite, decrypt_to_file, decrypt_to_writer};

use super::{is_stdio, keys, open_input, refuse_existing, with_path};
use crate::cli::KeyArgs;
use crate::{CliError, Env};

pub(super) struct Args {
    pub(super) keys: KeyArgs,
    pub(super) output: Option<PathBuf>,
    pub(super) force: bool,
    pub(super) input: Option<PathBuf>,
}

pub(super) fn run(args: &Args, env: &mut Env<'_>) -> Result<(), CliError> {
    keys::check(&args.keys)?;
    let to_stdout = is_stdio(args.output.as_ref());
    let output = args.output.as_ref().filter(|_| !to_stdout);
    if let Some(path) = output {
        // Refuse before asking for a passphrase.
        refuse_existing(path, args.force)?;
    }
    let keys = keys::load(&args.keys, env)?;
    let options = keys.options();

    let mut file: File;
    let input: &mut dyn Read = match args
        .input
        .as_ref()
        .filter(|_| !is_stdio(args.input.as_ref()))
    {
        Some(path) => {
            file = open_input(path)?;
            &mut file
        }
        None => &mut *env.stdin,
    };
    match output {
        Some(path) => {
            let overwrite = if args.force {
                Overwrite::Replace
            } else {
                Overwrite::Refuse
            };
            with_path(
                path,
                decrypt_to_file(input, path, &keys.identities, &options, overwrite),
            )
        }
        None => {
            // INTENT.md K7: stdout cannot be made atomic. (`input` may borrow `env.stdin`, so the warning is
            // written to the `stderr` field directly.)
            writeln!(
                env.stderr,
                "eonseal: warning: output written to stdout is not verified until eonseal exits with status 0"
            )
            .map_err(CliError::Io)?;
            decrypt_to_writer(input, &mut *env.stdout, &keys.identities, &options)?;
            Ok(())
        }
    }
}
