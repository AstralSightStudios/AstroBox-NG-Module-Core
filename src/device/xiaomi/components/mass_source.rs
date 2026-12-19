//! Sequential MASS encoding. A sender can supply a seekable source without materializing
//! a second, CRC-framed copy. The receiver's resume offset refers only to the body.
use super::super::packet::mass::MassDataType;
use anyhow::{Result, ensure};
use crc::{CRC_32_ISO_HDLC, Crc};
use md5::{Digest, Md5};
use std::io::{Cursor, Read, Seek, SeekFrom};

pub trait Reader: Read + Seek + Send {}
impl<T: Read + Seek + Send> Reader for T {}

pub struct MassSource {
    reader: Box<dyn Reader>,
    pub(super) len: usize,
    pub(super) md5: Vec<u8>,
}

impl MassSource {
    pub fn new(mut reader: impl Reader + 'static) -> Result<Self> {
        let len = usize::try_from(reader.seek(SeekFrom::End(0))?)?;
        ensure!(len > 0 && len <= u32::MAX as usize, "invalid transfer size");
        reader.rewind()?;
        let mut hash = Md5::new();
        let mut buf = zeroize::Zeroizing::new(vec![0; 65536]);
        let mut left = len;
        while left > 0 {
            let n = left.min(buf.len());
            reader.read_exact(&mut buf[..n])?;
            hash.update(&buf[..n]);
            left -= n;
        }
        reader.rewind()?;
        Ok(Self {
            reader: Box::new(reader),
            len,
            md5: hash.finalize().to_vec(),
        })
    }

    pub(super) fn bytes(data: Vec<u8>) -> Self {
        Self {
            len: data.len(),
            md5: crate::tools::calc_md5(&data),
            reader: Box::new(Cursor::new(data)),
        }
    }

    pub(super) fn framed(mut self, kind: MassDataType, offset: usize) -> Result<Frame> {
        let offset = offset.min(self.len);
        let remaining = self.len - offset;
        self.reader.seek(SeekFrom::Start(offset as u64))?;
        let mut header = vec![0, kind as u8];
        header.extend_from_slice(&self.md5);
        header.extend_from_slice(&(remaining as u32).to_le_bytes());
        Ok(Frame {
            source: Cursor::new(header).chain(self.reader.take(remaining as u64)),
            remaining: remaining + 22,
            crc: CRC.digest(),
            trailer: None,
        })
    }
}

const CRC: Crc<u32> = Crc::<u32>::new(&CRC_32_ISO_HDLC);
pub(super) struct Frame {
    source: std::io::Chain<Cursor<Vec<u8>>, std::io::Take<Box<dyn Reader>>>,
    remaining: usize,
    crc: crc::Digest<'static, u32>,
    trailer: Option<Cursor<[u8; 4]>>,
}
impl Frame {
    pub fn append(&mut self, dst: &mut Vec<u8>, count: usize) -> Result<()> {
        let body = count.min(self.remaining);
        let pos = dst.len();
        dst.resize(pos + count, 0);
        self.source.read_exact(&mut dst[pos..pos + body])?;
        self.crc.update(&dst[pos..pos + body]);
        self.remaining -= body;
        if count > body {
            let crc = &self.crc;
            self.trailer
                .get_or_insert_with(|| Cursor::new(crc.clone().finalize().to_le_bytes()))
                .read_exact(&mut dst[pos + body..])?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::xiaomi::packet::mass::MassPacket;
    #[test]
    fn wire_matches_legacy_at_resume_and_crc_boundaries() {
        let bytes: Vec<u8> = (0..=255).cycle().take(70001).collect();
        for offset in [0, 1, 65491, 70000, 70001] {
            let kind = MassDataType::ThirdPartyApp;
            let expected = MassPacket::build(bytes.clone(), kind)
                .unwrap()
                .encode_with_crc32_from(offset);
            for part in [1, 17, 256, 65536] {
                let mut frame = MassSource::new(Cursor::new(bytes.clone()))
                    .unwrap()
                    .framed(kind, offset)
                    .unwrap();
                let mut out = Vec::new();
                while out.len() < expected.len() {
                    let n = part.min(expected.len() - out.len());
                    frame.append(&mut out, n).unwrap();
                }
                assert_eq!(out, expected);
            }
        }
    }
}
