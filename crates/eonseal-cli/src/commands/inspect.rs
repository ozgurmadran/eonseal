//! `eonseal inspect [file]`: the format version and the known recipient types (INTENT.md K6). Needs no key and
//! shows nothing secret.

use std::fs::File;
use std::io::Read;
use std::path::PathBuf;

use eonseal_core::consts::STANZA_TAG;
use eonseal_core::inspect;

use super::{is_stdio, open_input, with_path};
use crate::{CliError, Env};

pub(super) fn run(input: Option<&PathBuf>, env: &mut Env<'_>) -> Result<(), CliError> {
    let mut file: File;
    let (reader, path): (&mut dyn Read, Option<&PathBuf>) = match input.filter(|_| !is_stdio(input))
    {
        Some(path) => {
            file = open_input(path)?;
            (&mut file, Some(path))
        }
        None => (&mut *env.stdin, None),
    };
    let report = match path {
        Some(path) => with_path(path, inspect(reader))?,
        None => inspect(reader)?,
    };

    let mut text = format!(
        "format: {}\nrecipient types (known types only; the stanza count and unknown types are not shown):\n",
        report.format
    );
    if report.tags.is_empty() {
        text.push_str("  none of the known types\n");
    }
    for tag in &report.tags {
        text.push_str(&format!("  {tag:<19} {}\n", describe(tag)));
    }
    env.stdout.write_all(text.as_bytes()).map_err(CliError::Io)
}

fn describe(tag: &str) -> &'static str {
    match tag {
        STANZA_TAG => "eonseal: X25519 + ML-KEM-1024 + FrodoKEM-1344",
        "mlkem768x25519" => "age post-quantum: decrypt needs --allow-foreign-decrypt",
        "X25519" => "age X25519, not quantum-resistant: decrypt needs --allow-legacy-decrypt",
        "scrypt" => "age passphrase: not supported by eonseal",
        "ssh-ed25519" | "ssh-rsa" => "age SSH key: not supported by eonseal",
        "mlkem768p256tagv2" => "age hardware key (plugin): not supported by eonseal",
        _ => "",
    }
}
