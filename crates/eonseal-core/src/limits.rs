//! The header read limit (INTENT.md K2, PLAN.md §5.10).
//!
//! While age parses the header, the input (after armor decoding) passes through [`HeaderLimit`], which fails
//! once more than 9 MiB have been consumed. After the header is parsed the caller lifts the limit through the
//! shared flag, because age keeps the reader for the payload. The reader counts bytes; it never looks at them.

use std::io::{self, BufRead, Read};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::consts::MAX_HEADER_BYTES;

/// The header limit was exceeded. Carried through age as an I/O error and mapped to `Error::Corrupted`.
#[derive(Debug, thiserror::Error)]
#[error("the header is larger than 9 MiB")]
pub(crate) struct HeaderTooLarge;

/// A reader that fails once more than [`MAX_HEADER_BYTES`] bytes have been consumed, until it is lifted.
pub(crate) struct HeaderLimit<R> {
    inner: R,
    consumed: u64,
    lifted: Arc<AtomicBool>,
}

impl<R> HeaderLimit<R> {
    /// Wraps `inner`. Store `true` in the returned flag once the header has been parsed.
    pub(crate) fn new(inner: R) -> (Self, Arc<AtomicBool>) {
        let lifted = Arc::new(AtomicBool::new(false));
        let reader = Self {
            inner,
            consumed: 0,
            lifted: Arc::clone(&lifted),
        };
        (reader, lifted)
    }

    fn check(&self) -> io::Result<()> {
        if self.consumed > MAX_HEADER_BYTES && !self.lifted.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, HeaderTooLarge));
        }
        Ok(())
    }

    fn count(&mut self, n: usize) {
        let n = u64::try_from(n).unwrap_or(u64::MAX);
        self.consumed = self.consumed.saturating_add(n);
    }
}

impl<R: Read> Read for HeaderLimit<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.check()?;
        let buf = if self.lifted.load(Ordering::Acquire) {
            buf
        } else {
            // Read at most one byte past the limit, so the next call fails.
            let room = MAX_HEADER_BYTES
                .saturating_sub(self.consumed)
                .saturating_add(1);
            let room = usize::try_from(room).unwrap_or(usize::MAX);
            let len = buf.len().min(room);
            buf.get_mut(..len).unwrap_or_default()
        };
        let n = self.inner.read(buf)?;
        self.count(n);
        Ok(n)
    }
}

impl<R: BufRead> BufRead for HeaderLimit<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.check()?;
        self.inner.fill_buf()
    }

    fn consume(&mut self, amt: usize) {
        self.count(amt);
        self.inner.consume(amt);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn k2_header_limit_counts_and_lifts() {
        let data = vec![b'a'; 10 * 1024 * 1024];
        let (mut reader, lifted) = HeaderLimit::new(&data[..]);
        let mut sink = Vec::new();
        let err = reader.read_to_end(&mut sink).unwrap_err();
        assert!(err.get_ref().unwrap().is::<HeaderTooLarge>());
        assert_eq!(sink.len() as u64, MAX_HEADER_BYTES + 1);
        lifted.store(true, Ordering::Release);
        reader.read_to_end(&mut sink).unwrap();
        assert_eq!(sink.len(), data.len());
    }

    #[test]
    fn k2_header_limit_bufread_counts_consumed_bytes() {
        let data = vec![b'a'; 10 * 1024 * 1024];
        let (mut reader, _lifted) = HeaderLimit::new(io::BufReader::new(&data[..]));
        let mut line = Vec::new();
        // One long line, as a crafted header might have: read_until fails at the limit instead of buffering it all.
        let err = reader.read_until(b'\n', &mut line).unwrap_err();
        assert!(err.get_ref().unwrap().is::<HeaderTooLarge>());
        assert!(line.len() as u64 > MAX_HEADER_BYTES);
    }
}
