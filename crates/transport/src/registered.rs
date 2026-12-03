//! Live registered uploads over the already defined BEGIN/CHUNK/DONE framing.
//! A server must reserve identity and metadata via BeginUpload first; each
//! callback is responsible for the existing Store's authentication/lease.
use crate::upload::{
    CMD_BEGIN, CMD_BEGIN_ERR, CMD_BEGIN_OK, CMD_CHUNK, CMD_CHUNK_ERR, CMD_CHUNK_OK, CMD_DONE,
    CMD_DONE_ERR, CMD_DONE_OK,
};
use crate::{CHUNK_LIMIT_BYTES, FrameReader, FrameWriter, MAX_FRAME_BYTES, ProtocolError};
use std::io::{Read, Write};

pub trait RegisteredUpload {
    fn begin(&mut self, id: &str, size: u64, sha256: &str) -> Result<u64, ProtocolError>;
    fn chunk(&mut self, id: &str, offset: u64, data: &[u8]) -> Result<u64, ProtocolError>;
    fn finish(&mut self, id: &str) -> Result<u64, ProtocolError>;
}
fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
}
fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v))
}
pub fn serve_registered_upload<R: Read, W: Write>(
    input: R,
    output: W,
    backend: &mut impl RegisteredUpload,
) -> Result<(), ProtocolError> {
    let mut reader = FrameReader::new_strict(input, MAX_FRAME_BYTES);
    let mut writer = FrameWriter::new(output, MAX_FRAME_BYTES);
    let (_, command) = reader.read_frame()?;
    if command.len() > 512 {
        return Err(ProtocolError::UnsupportedCommand);
    }
    let command = std::str::from_utf8(&command).map_err(|_| ProtocolError::UnsupportedCommand)?;
    let parts: Vec<_> = command.split('|').collect();
    if parts.len() != 4 || parts[0] != CMD_BEGIN || !identifier(parts[1]) || !digest(parts[3]) {
        return Err(ProtocolError::UnsupportedCommand);
    }
    let id = parts[1].to_owned();
    let size = parts[2]
        .parse::<u64>()
        .map_err(|_| ProtocolError::SizeMismatch)?;
    if size == 0 || size > uliup_protocol::MAX_UPLOAD_BYTES {
        return Err(ProtocolError::SizeMismatch);
    }
    let mut offset = match backend.begin(&id, size, parts[3]) {
        Ok(v) if v <= size => v,
        Ok(_) => return Err(ProtocolError::SizeMismatch),
        Err(e) => {
            writer.write_frame(format!("{CMD_BEGIN_ERR}|{}", e.code()).as_bytes())?;
            return Err(e);
        }
    };
    writer.write_frame(format!("{CMD_BEGIN_OK}|{id}|{offset}").as_bytes())?;
    loop {
        let (_, command) = reader.read_frame()?;
        if command.len() > 512 {
            return Err(ProtocolError::UnsupportedCommand);
        }
        let line = std::str::from_utf8(&command).map_err(|_| ProtocolError::UnsupportedCommand)?;
        let parts: Vec<_> = line.split('|').collect();
        if parts.len() != 2 {
            return Err(ProtocolError::UnsupportedCommand);
        }
        match parts[0] {
            CMD_CHUNK => {
                let from = parts[1]
                    .parse::<u64>()
                    .map_err(|_| ProtocolError::OffsetConflict)?;
                if from != offset {
                    return Err(ProtocolError::OffsetConflict);
                }
                let (_, bytes) = reader.read_frame()?;
                if bytes.is_empty()
                    || bytes.len() > CHUNK_LIMIT_BYTES
                    || from
                        .checked_add(bytes.len() as u64)
                        .is_none_or(|v| v > size)
                {
                    return Err(ProtocolError::SizeMismatch);
                }
                match backend.chunk(&id, from, &bytes) {
                    Ok(v) if v == from + bytes.len() as u64 => {
                        offset = v;
                        writer.write_frame(format!("{CMD_CHUNK_OK}|{v}").as_bytes())?;
                    }
                    Ok(_) => return Err(ProtocolError::OffsetConflict),
                    Err(e) => {
                        writer.write_frame(format!("{CMD_CHUNK_ERR}|{}", e.code()).as_bytes())?;
                        return Err(e);
                    }
                }
            }
            CMD_DONE => {
                if parts[1] != id || offset != size {
                    return Err(ProtocolError::SizeMismatch);
                }
                match backend.finish(&id) {
                    Ok(v) if v == size => {
                        writer.write_frame(format!("{CMD_DONE_OK}|{v}").as_bytes())?;
                        return Ok(());
                    }
                    Ok(_) => return Err(ProtocolError::SizeMismatch),
                    Err(e) => {
                        writer.write_frame(format!("{CMD_DONE_ERR}|{}", e.code()).as_bytes())?;
                        return Err(e);
                    }
                }
            }
            _ => return Err(ProtocolError::UnsupportedCommand),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    struct Backend {
        committed: u64,
    }
    impl RegisteredUpload for Backend {
        fn begin(&mut self, id: &str, size: u64, sha: &str) -> Result<u64, ProtocolError> {
            if id != "registered" || size != 3 || sha != "ab".repeat(32) {
                return Err(ProtocolError::SizeMismatch);
            }
            Ok(self.committed)
        }
        fn chunk(&mut self, _: &str, offset: u64, data: &[u8]) -> Result<u64, ProtocolError> {
            if offset != self.committed {
                return Err(ProtocolError::OffsetConflict);
            }
            self.committed += data.len() as u64;
            Ok(self.committed)
        }
        fn finish(&mut self, _: &str) -> Result<u64, ProtocolError> {
            Ok(self.committed)
        }
    }
    fn frames(parts: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut writer = FrameWriter::new(&mut out, MAX_FRAME_BYTES);
        for part in parts {
            writer.write_frame(part).unwrap();
        }
        out
    }
    #[test]
    fn registered_id_and_exact_offset_required() {
        let begin = format!("BEGIN|registered|3|{}", "ab".repeat(32));
        let bytes = frames(&[begin.as_bytes(), b"CHUNK|1", b"bc", b"DONE|registered"]);
        let mut result = Vec::new();
        let mut backend = Backend { committed: 1 };
        serve_registered_upload(Cursor::new(bytes), &mut result, &mut backend).unwrap();
        assert_eq!(backend.committed, 3);
        let mut reader = FrameReader::new(Cursor::new(result), MAX_FRAME_BYTES);
        assert_eq!(reader.read_frame().unwrap().1, b"BEGIN_OK|registered|1");
        assert_eq!(reader.read_frame().unwrap().1, b"CHUNK_OK|3");
        assert_eq!(reader.read_frame().unwrap().1, b"DONE_OK|3");
        let bad = frames(&[begin.as_bytes(), b"CHUNK|0", b"abc"]);
        assert!(
            serve_registered_upload(Cursor::new(bad), Vec::new(), &mut Backend { committed: 1 })
                .is_err()
        );
    }
    #[test]
    fn oversize_frame_is_closed_without_drain() {
        let data = u64::MAX.to_be_bytes();
        let mut reader = FrameReader::new_strict(Cursor::new(data), 1024);
        assert_eq!(
            reader.read_frame().unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
    }
}
