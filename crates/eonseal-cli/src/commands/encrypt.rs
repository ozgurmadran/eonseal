//! `eonseal encrypt -r id.pub [-r ...] [-a] [-o output] [input]`

use std::fs::File;
use std::io::Read;
use std::path::PathBuf;

use eonseal_core::{OutputFormat, Overwrite, Recipient, encrypt_to_file, encrypt_to_writer};

use super::{is_stdio, open_input, refuse_existing, with_path};
use crate::{CliError, Env};

pub(super) struct Args {
    pub(super) recipients: Vec<PathBuf>,
    pub(super) armor: bool,
    pub(super) output: Option<PathBuf>,
    pub(super) force: bool,
    pub(super) input: Option<PathBuf>,
}

pub(super) fn run(args: &Args, env: &mut Env<'_>) -> Result<(), CliError> {
    let recipients = args
        .recipients
        .iter()
        .map(|path| with_path(path, Recipient::load(path)))
        .collect::<Result<Vec<_>, _>>()?;
    let format = if args.armor {
        OutputFormat::Armored
    } else {
        OutputFormat::Binary
    };
    let to_stdout = is_stdio(args.output.as_ref());
    if to_stdout && !args.armor && env.stdout_is_terminal {
        return Err(CliError::Usage(
            "refusing to write binary output to a terminal; use --armor or -o FILE".to_owned(),
        ));
    }
    let output = args.output.as_ref().filter(|_| !to_stdout);
    if let Some(path) = output {
        refuse_existing(path, args.force)?;
    }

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
                encrypt_to_file(input, path, &recipients, format, overwrite),
            )
        }
        None => {
            encrypt_to_writer(input, &mut *env.stdout, &recipients, format)?;
            Ok(())
        }
    }
}
