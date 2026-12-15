//! `inspect` (INTENT.md K6, PLAN.md §5.8): the format version and which known recipient types a file contains.
//!
//! age 0.13 has no API that lists or counts stanzas, so the report checks a fixed list of known tags with
//! `Decryptor::has_recipient_stanza_tag`. Unknown types and the stanza count are not shown. eonseal never parses
//! the header itself. The report contains no secret information.

use std::io::Read;

use age::Decryptor;
use age::armor::ArmoredReader;

use crate::consts::{AGE_FORMAT, KNOWN_TAGS};
use crate::errmap;
use crate::error::Error;
use crate::limits::HeaderLimit;

/// What `inspect` reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectReport {
    /// The format version, `age-encryption.org/v1`.
    pub format: &'static str,
    /// The known recipient stanza tags present in the header, in the order of [`KNOWN_TAGS`].
    pub tags: Vec<&'static str>,
}

/// Reads the header of an age file (binary or armored) and reports its known recipient types. The header is
/// read under the same 9 MiB limit as for decryption (INTENT.md K2).
pub fn inspect<R: Read>(r: R) -> Result<InspectReport, Error> {
    let (limited, _lifted) = HeaderLimit::new(ArmoredReader::new(r));
    let decryptor = Decryptor::new_buffered(limited).map_err(errmap::decrypt_error)?;
    let tags = KNOWN_TAGS
        .iter()
        .copied()
        .filter(|tag| decryptor.has_recipient_stanza_tag(tag) == Some(true))
        .collect();
    Ok(InspectReport {
        format: AGE_FORMAT,
        tags,
    })
}
