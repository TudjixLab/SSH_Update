//! Length-delimited message framing.
//!
//! A frame is a `u64` length prefix (big-endian, unsigned) followed by exactly
//! that many payload bytes. This lets a streaming sender and a receiving
//! coroutine agree on message boundaries without a delimiter character that a
//! payload could contain. The reader rejects any declared length that exceeds an
//! explicit cap so a hostile peer cannot trigger an unbounded allocation, and it
//! consumes the rest of a too-long message so the stream stays resynchronised.
//!
//! Framing is transport-agnostic: it is generic over any `Read`/`Write` and
//! carries no SSH, SFTP or filesystem details.

use std::io::{self, Cursor, Read, Write};

/// Default upper bound for a single frame length, 1 MiB. A caller may lower it
/// per channel; it must never be raised past this constant without a separate
/// budget review.
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// A reader that yields complete frames from any byte source.
pub struct FrameReader<R> {
    source: R,
    /// Bound the declared frame length to this many bytes.
    max_len: usize,
    /// Bytes of the current frame still to be read, once the length is known.
    remaining: Option<usize>,
    drain_oversized: bool,
}

impl<R: Read> FrameReader<R> {
    /// Create a reader that reads lengths up to `max_len` bytes.
    pub fn new(source: R, max_len: usize) -> Self {
        let max_len = max_len.clamp(1, MAX_FRAME_BYTES);
        Self {
            source,
            max_len,
            remaining: None,
            drain_oversized: true,
        }
    }

    pub fn new_strict(source: R, max_len: usize) -> Self {
        let mut r = Self::new(source, max_len);
        r.drain_oversized = false;
        r
    }
    /// Read one complete frame: its length prefix (validated) and its payload.
    pub fn read_frame(&mut self) -> io::Result<(usize, Vec<u8>)> {
        let len = self.read_length()?;
        self.remaining = Some(len);
        let mut payload = vec![0u8; len];
        self.source.read_exact(&mut payload)?;
        Ok((len, payload))
    }

    fn read_length(&mut self) -> io::Result<usize> {
        let mut head = [0u8; 8];
        self.source.read_exact(&mut head)?;
        let declared = usize::from_be_bytes(head);
        if declared > self.max_len {
            if !self.drain_oversized {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "oversized frame",
                ));
            }
            // Drain the declared bytes so the stream can resynchronise on the
            // next call instead of being desynchronised by an overflow.
            let mut sink = [0u8; 4096];
            let mut left = declared;
            while left > 0 {
                let n = self.source.read(&mut sink)?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "stream ended mid-frame",
                    ));
                }
                left = left.saturating_sub(n);
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "frame length exceeds allowed maximum",
            ));
        }
        Ok(declared)
    }
}

/// A writer that emits a length-delimited frame for any byte sink.
pub struct FrameWriter<W> {
    sink: W,
    max_len: usize,
}

impl<W: Write> FrameWriter<W> {
    /// Create a writer bound to `max_len` bytes per frame.
    pub fn new(sink: W, max_len: usize) -> Self {
        let max_len = max_len.clamp(1, MAX_FRAME_BYTES);
        Self { sink, max_len }
    }

    /// Write one frame. The payload length is validated against `max_len`.
    pub fn write_frame(&mut self, payload: &[u8]) -> io::Result<()> {
        if payload.len() > self.max_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "frame length exceeds allowed maximum",
            ));
        }
        self.sink.write_all(&payload.len().to_be_bytes())?;
        self.sink.write_all(payload)?;
        self.sink.flush()?;
        Ok(())
    }
}

/// A reader over a fully buffered in-memory buffer of frames. Useful for tests
/// and for the local file copy where both ends live in one process.
impl FrameReader<Cursor<Vec<u8>>> {
    /// Build a reader already positioned at the start of the buffer.
    pub fn from_buffer(buf: Vec<u8>, max_len: usize) -> Self {
        Self {
            source: Cursor::new(buf),
            max_len,
            remaining: None,
            drain_oversized: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(length: usize) -> Vec<u8> {
        let mut out = length.to_be_bytes().to_vec();
        out.extend_from_slice(&vec![0xAB; length]);
        out
    }

    #[test]
    fn read_and_write_roundtrip() {
        let payload = b"hello frame";
        let mut buf = Vec::new();
        {
            let mut w = FrameWriter::new(&mut buf, MAX_FRAME_BYTES);
            w.write_frame(payload).unwrap();
        }
        let mut r = FrameReader::from_buffer(buf, MAX_FRAME_BYTES);
        let (len, bytes) = r.read_frame().unwrap();
        assert_eq!(len, payload.len());
        assert_eq!(bytes, payload);
    }

    #[test]
    fn multiple_frames_in_one_buffer() {
        let mut buf = Vec::new();
        {
            let mut w = FrameWriter::new(&mut buf, MAX_FRAME_BYTES);
            w.write_frame(b"one").unwrap();
            w.write_frame(&frame(4096)).unwrap();
            w.write_frame(b"three").unwrap();
        }
        let mut r = FrameReader::from_buffer(buf, MAX_FRAME_BYTES);
        assert_eq!(r.read_frame().unwrap().1, b"one");
        assert_eq!(r.read_frame().unwrap().1, frame(4096));
        assert_eq!(r.read_frame().unwrap().1, b"three");
    }

    #[test]
    fn oversized_frame_is_rejected_and_drained() {
        let bad = frame(8 + MAX_FRAME_BYTES + 1);
        let bad_len = bad.len();
        let mut r = FrameReader::from_buffer(bad, MAX_FRAME_BYTES);
        let err = r.read_frame().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        // The stream is fully drained to resynchronise: the cursor is at the end.
        assert_eq!(
            r.source.position(),
            bad_len as u64,
            "overflow declared length must be fully drained"
        );
    }

    #[test]
    fn custom_lower_bound_enforces_cap() {
        let mut buf = Vec::new();
        {
            let mut w = FrameWriter::new(&mut buf, MAX_FRAME_BYTES);
            w.write_frame(b"small").unwrap();
        }
        // A frame within the reader cap is accepted regardless of the writer cap.
        let mut r = FrameReader::from_buffer(buf.clone(), 4096);
        assert_eq!(r.read_frame().unwrap().1, b"small");
        // A reader capped below the frame length cannot be tricked into reading it.
        let mut r = FrameReader::from_buffer(buf, 4);
        assert!(r.read_frame().is_err());
    }

    #[test]
    fn writer_caps_payload() {
        let mut buf = Vec::new();
        let mut w = FrameWriter::new(&mut buf, 8);
        assert!(w.write_frame(&[0u8; 9]).is_err());
        assert!(w.write_frame(&[0u8; 8]).is_ok());
        assert_eq!(buf.len(), 8 + 8);
    }
}
