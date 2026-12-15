//! Stream encryption and decryption (INTENT.md §5, K2, K3, K7).

use std::fmt;
use std::io::{self, BufReader, Read, Write};
use std::sync::atomic::Ordering;

use age::armor::{ArmoredReader, ArmoredWriter, Format};
use age::stream::{StreamReader, StreamWriter};
use age::{Decryptor, Encryptor};
use zeroize::Zeroizing;

use crate::consts::{FOREIGN_TAGS, LEGACY_TAGS, MAX_RECIPIENTS, SCRYPT_TAG, SSH_TAGS};
use crate::errmap;
use crate::error::{Error, PolicyError};
use crate::foreign::{DecryptPolicy, ForeignIdentity};
use crate::identity::Identity;
use crate::limits::HeaderLimit;
use crate::recipient::Recipient;

/// Size of the copy buffer; it holds plaintext, so it is wiped after use.
const COPY_BUFFER: usize = 64 * 1024;

/// The form of an encrypted file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutputFormat {
    /// Binary age v1 (the default).
    #[default]
    Binary,
    /// ASCII-armored age v1 (`-----BEGIN AGE ENCRYPTED FILE-----`).
    Armored,
}

/// Options for decryption beyond the eonseal identities: foreign and legacy identities and the policy that
/// allows them (FR-9). The default accepts only `eonseal-h3-v1` stanzas.
#[derive(Debug, Clone, Copy, Default)]
pub struct DecryptOptions<'a> {
    /// age identities for foreign or legacy stanzas. Used only if the policy allows such stanzas.
    pub foreign: &'a [ForeignIdentity],
    /// Which non-eonseal stanzas are accepted.
    pub policy: DecryptPolicy,
}

/// An encrypting writer. Write the plaintext, then call [`EncryptWriter::finish`].
///
/// Dropping it without `finish()` leaves a truncated file that will fail to decrypt (INTENT.md K7).
#[must_use = "an encrypted file is complete only after finish() returned Ok"]
pub struct EncryptWriter<W: Write> {
    inner: StreamWriter<ArmoredWriter<W>>,
}

impl<W: Write> EncryptWriter<W> {
    /// Writes the last chunk (and the armor footer) and returns the inner writer. MUST be called, and its error
    /// checked, before the output counts as complete.
    pub fn finish(self) -> Result<W, Error> {
        let armored = self.inner.finish()?;
        Ok(armored.finish()?)
    }
}

impl<W: Write> Write for EncryptWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl<W: Write> fmt::Debug for EncryptWriter<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EncryptWriter { .. }")
    }
}

/// Starts encrypting to `rs` (binary output). At least 1 and at most 255 recipients (INTENT.md K2).
pub fn encrypt_stream<W: Write>(w: W, rs: &[Recipient]) -> Result<EncryptWriter<W>, Error> {
    encrypt_stream_as(w, rs, OutputFormat::Binary)
}

/// Starts encrypting to `rs` in the given form. At least 1 and at most 255 recipients (INTENT.md K2).
pub fn encrypt_stream_as<W: Write>(
    w: W,
    rs: &[Recipient],
    format: OutputFormat,
) -> Result<EncryptWriter<W>, Error> {
    check_recipient_count(rs)?;
    let encryptor = Encryptor::with_recipients(rs.iter().map(|r| r as &dyn age::Recipient))
        .map_err(errmap::encrypt_error)?;
    let armor = ArmoredWriter::wrap_output(
        w,
        match format {
            OutputFormat::Binary => Format::Binary,
            OutputFormat::Armored => Format::AsciiArmor,
        },
    )?;
    let inner = encryptor.wrap_output(armor)?;
    Ok(EncryptWriter { inner })
}

/// At least 1 and at most 255 recipients (INTENT.md K2).
pub(crate) fn check_recipient_count(rs: &[Recipient]) -> Result<(), Error> {
    if rs.is_empty() {
        return Err(PolicyError::NoRecipients.into());
    }
    if rs.len() > MAX_RECIPIENTS {
        return Err(PolicyError::TooManyRecipients.into());
    }
    Ok(())
}

/// Encrypts everything `input` yields to `rs`, writes the file to `output`, finishes it and returns `output`.
///
/// Read errors from `input` and write errors are I/O errors. On error the output is incomplete.
pub fn encrypt_to_writer<R: Read, W: Write>(
    mut input: R,
    output: W,
    rs: &[Recipient],
    format: OutputFormat,
) -> Result<W, Error> {
    let mut writer = encrypt_stream_as(output, rs, format)?;
    let mut buf = Zeroizing::new(vec![0u8; COPY_BUFFER]);
    loop {
        let n = match input.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Error::Io(e)),
        };
        writer.write_all(chunk(&buf, n)?)?;
    }
    writer.finish()
}

/// Starts decrypting an age file (binary or armored) with eonseal identities only.
///
/// # Unverified output (INTENT.md K7)
///
/// The reader yields plaintext **before** the end of the stream has been verified: each 64 KiB chunk is checked
/// on its own, and truncation or a modified later chunk shows up only as an error from a later `read`. A caller
/// MUST discard everything it has read if any read returns an error. An error of kind `InvalidData` or
/// `UnexpectedEof` means the file is corrupted or modified. To write a file that never holds unverified
/// plaintext, use [`decrypt_file`](crate::decrypt_file) or [`decrypt_to_file`](crate::decrypt_to_file).
pub fn decrypt_stream<R: Read>(r: R, ids: &[Identity]) -> Result<impl Read + use<R>, Error> {
    open(r, ids, &DecryptOptions::default())
}

/// Like [`decrypt_stream`], with foreign or legacy identities and a decryption policy (FR-9). The same K7
/// warning applies.
pub fn decrypt_stream_with<R: Read>(
    r: R,
    ids: &[Identity],
    options: &DecryptOptions<'_>,
) -> Result<impl Read + use<R>, Error> {
    open(r, ids, options)
}

/// Decrypts `input` into `output` as a stream and returns `output`.
///
/// `output` receives plaintext before the whole file is verified (INTENT.md K7): if this returns an error, the
/// caller MUST treat everything written so far as invalid. The CLI uses it for stdout only.
pub fn decrypt_to_writer<R: Read, W: Write>(
    input: R,
    mut output: W,
    ids: &[Identity],
    options: &DecryptOptions<'_>,
) -> Result<W, Error> {
    let reader = open(input, ids, options)?;
    copy_plaintext(reader, &mut output)?;
    output.flush()?;
    Ok(output)
}

type Pipeline<R> = StreamReader<HeaderLimit<ArmoredReader<BufReader<R>>>>;

/// Reads the header under the 9 MiB limit, applies the policy and unwraps the file key (INTENT.md K2).
fn open<R: Read>(
    r: R,
    ids: &[Identity],
    options: &DecryptOptions<'_>,
) -> Result<Pipeline<R>, Error> {
    let (limited, lifted) = HeaderLimit::new(ArmoredReader::new(r));
    let decryptor = Decryptor::new_buffered(limited).map_err(errmap::decrypt_error)?;
    // The header and nonce have been read; the payload is not limited.
    lifted.store(true, Ordering::Release);
    check_policy(&decryptor, options.policy)?;
    let identities = ids
        .iter()
        .map(|id| id as &dyn age::Identity)
        .chain(options.foreign.iter().map(|id| id as &dyn age::Identity));
    decryptor.decrypt(identities).map_err(errmap::decrypt_error)
}

/// PLAN.md §5.9: refuse stanza types that the policy does not allow, before any decapsulation.
fn check_policy<R>(decryptor: &Decryptor<R>, policy: DecryptPolicy) -> Result<(), Error> {
    let has = |tag: &str| decryptor.has_recipient_stanza_tag(tag) == Some(true);
    if decryptor.is_scrypt() || has(SCRYPT_TAG) {
        return Err(PolicyError::ScryptStanza.into());
    }
    if SSH_TAGS.iter().any(|tag| has(tag)) {
        return Err(PolicyError::SshStanza.into());
    }
    if !policy.allows_foreign() && FOREIGN_TAGS.iter().any(|tag| has(tag)) {
        return Err(PolicyError::ForeignStanza.into());
    }
    if !policy.allows_legacy() && LEGACY_TAGS.iter().any(|tag| has(tag)) {
        return Err(PolicyError::LegacyStanza.into());
    }
    Ok(())
}

/// Copies decrypted plaintext. Read errors are classified (corrupted versus I/O); write errors are I/O.
pub(crate) fn copy_plaintext<R: Read, W: Write>(
    mut reader: R,
    output: &mut W,
) -> Result<(), Error> {
    let mut buf = Zeroizing::new(vec![0u8; COPY_BUFFER]);
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(errmap::read_error(e)),
        };
        output.write_all(chunk(&buf, n)?)?;
    }
}

fn chunk(buf: &[u8], n: usize) -> Result<&[u8], Error> {
    buf.get(..n)
        .ok_or_else(|| Error::internal("a reader returned more bytes than requested"))
}

/// Opens a decrypting reader for `file.rs`.
pub(crate) fn open_reader<R: Read>(
    r: R,
    ids: &[Identity],
    options: &DecryptOptions<'_>,
) -> Result<impl Read + use<R>, Error> {
    open(r, ids, options)
}
