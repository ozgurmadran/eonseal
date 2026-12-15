//! Atomic file encryption and decryption (INTENT.md K7, PLAN.md §5.7).
//!
//! The output is written to a `.eonseal-tmp-*` file beside the target and renamed over it only when the whole
//! operation succeeded: for decryption, only when every chunk verified. On any error the temporary file is
//! deleted and the target is untouched. `rekey_file` replaces a file in place the same way (INTENT.md K6).

use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::consts::ARMOR_BEGIN;
use crate::error::Error;
use crate::foreign::{DecryptPolicy, ForeignIdentity};
use crate::fsutil::{self, Overwrite};
use crate::identity::Identity;
use crate::recipient::Recipient;
use crate::stream::{self, DecryptOptions, OutputFormat};

/// Encrypts the file `input` to `rs` and writes `output` atomically (binary form). Refuses to overwrite an
/// existing `output`.
pub fn encrypt_file(input: &Path, output: &Path, rs: &[Recipient]) -> Result<(), Error> {
    let reader = File::open(input)?;
    encrypt_to_file(reader, output, rs, OutputFormat::Binary, Overwrite::Refuse)
}

/// Encrypts everything `input` yields to `rs` and writes `output` atomically.
pub fn encrypt_to_file<R: Read>(
    input: R,
    output: &Path,
    rs: &[Recipient],
    format: OutputFormat,
    overwrite: Overwrite,
) -> Result<(), Error> {
    fsutil::write_atomic(output, overwrite, move |file| {
        stream::encrypt_to_writer(input, file, rs, format)?;
        Ok(())
    })
}

/// Decrypts the file `input` (binary or armored) with eonseal identities and writes `output` atomically: the
/// output appears only if the whole file verified. Refuses to overwrite an existing `output`.
pub fn decrypt_file(input: &Path, output: &Path, ids: &[Identity]) -> Result<(), Error> {
    decrypt_file_with_policy(input, output, ids, &[], DecryptPolicy::EonsealOnly)
}

/// Like [`decrypt_file`], with foreign or legacy age identities and the policy that allows them (FR-9).
pub fn decrypt_file_with_policy(
    input: &Path,
    output: &Path,
    ids: &[Identity],
    foreign: &[ForeignIdentity],
    policy: DecryptPolicy,
) -> Result<(), Error> {
    let reader = File::open(input)?;
    let options = DecryptOptions { foreign, policy };
    decrypt_to_file(reader, output, ids, &options, Overwrite::Refuse)
}

/// Decrypts everything `input` yields and writes `output` atomically: the output appears only if the whole
/// stream verified (INTENT.md K7).
pub fn decrypt_to_file<R: Read>(
    input: R,
    output: &Path,
    ids: &[Identity],
    options: &DecryptOptions<'_>,
    overwrite: Overwrite,
) -> Result<(), Error> {
    fsutil::write_atomic(output, overwrite, move |file| {
        let reader = stream::open_reader(input, ids, options)?;
        stream::copy_plaintext(reader, file)
    })
}

/// Re-encrypts the file at `path` in place to the recipients `rs`, under a fresh file key (INTENT.md K6). The
/// output keeps the input's form (binary or armored). The file is replaced atomically and only if the whole input
/// decrypted and verified; on any error it is unchanged.
pub fn rekey_file(path: &Path, ids: &[Identity], rs: &[Recipient]) -> Result<(), Error> {
    rekey_file_with(path, ids, rs, &DecryptOptions::default())
}

/// Like [`rekey_file`], with foreign or legacy identities and the policy that allows them (FR-9).
pub fn rekey_file_with(
    path: &Path,
    ids: &[Identity],
    rs: &[Recipient],
    options: &DecryptOptions<'_>,
) -> Result<(), Error> {
    stream::check_recipient_count(rs)?;
    let format = form_of(path)?;
    let input = File::open(path)?;
    // The input handle is dropped when the closure returns, before the rename (Windows cannot replace an open
    // file).
    fsutil::write_atomic(path, Overwrite::Replace, move |file| {
        let reader = stream::open_reader(input, ids, options)?;
        let mut writer = stream::encrypt_stream_as(file, rs, format)?;
        stream::copy_plaintext(reader, &mut writer)?;
        writer.finish()?;
        Ok(())
    })
}

/// Binary or armored, decided the way age's armored reader decides: by the exact `ARMOR_BEGIN` prefix.
fn form_of(path: &Path) -> Result<OutputFormat, Error> {
    let mut prefix = Vec::with_capacity(ARMOR_BEGIN.len());
    File::open(path)?
        .take(u64::try_from(ARMOR_BEGIN.len()).unwrap_or(u64::MAX))
        .read_to_end(&mut prefix)?;
    Ok(if prefix == ARMOR_BEGIN.as_bytes() {
        OutputFormat::Armored
    } else {
        OutputFormat::Binary
    })
}
