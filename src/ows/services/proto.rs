//! 设备设置中的固件扩展字段保留原始编码。
use anyhow::{Context, Result, ensure};
use prost::encoding::{
    DecodeContext, WireType, decode_key, decode_varint, encode_key, encode_varint, skip_field,
};

pub(super) fn number(tag: u32, value: u64) -> Vec<u8> {
    let mut buf = Vec::new();
    encode_key(tag, WireType::Varint, &mut buf);
    encode_varint(value, &mut buf);
    buf
}

pub(super) fn bytes(tag: u32, value: impl AsRef<[u8]>) -> Vec<u8> {
    let value = value.as_ref();
    let mut buf = Vec::with_capacity(value.len() + 8);
    encode_key(tag, WireType::LengthDelimited, &mut buf);
    encode_varint(value.len() as u64, &mut buf);
    buf.extend_from_slice(value);
    buf
}

#[derive(Debug)]
struct Field<'a> {
    tag: u32,
    wire: WireType,
    encoded: &'a [u8],
    data: &'a [u8],
}

#[derive(Debug)]
pub(super) struct Fields<'a>(Vec<Field<'a>>);

impl<'a> Fields<'a> {
    pub(super) fn parse(mut rest: &'a [u8]) -> Result<Self> {
        let mut fields = Vec::new();
        while !rest.is_empty() {
            ensure!(fields.len() < 8192, "OWS 消息字段过多");
            let start = rest;
            let (tag, wire) = decode_key(&mut rest)?;
            let value = rest;
            skip_field(wire, tag, &mut rest, DecodeContext::default())?;
            let mut data = &value[..value.len() - rest.len()];
            if wire == WireType::LengthDelimited {
                decode_varint(&mut data)?;
            }
            fields.push(Field {
                tag,
                wire,
                data,
                encoded: &start[..start.len() - rest.len()],
            });
        }
        Ok(Self(fields))
    }
    fn get(&self, tag: u32, wire: WireType) -> Result<Option<&'a [u8]>> {
        let mut values = self.0.iter().filter(|field| field.tag == tag);
        let Some(field) = values.next() else {
            return Ok(None);
        };
        ensure!(
            field.wire == wire && values.next().is_none(),
            "OWS 字段 {tag} 重复或类型错误"
        );
        Ok(Some(field.data))
    }
    pub(super) fn num(&self, tag: u32) -> Result<Option<u64>> {
        self.get(tag, WireType::Varint)?
            .map(|mut data| decode_varint(&mut data).map_err(Into::into))
            .transpose()
    }
    pub(super) fn int(&self, tag: u32) -> Result<u64> {
        Ok(self.num(tag)?.unwrap_or_default())
    }
    pub(super) fn text(&self, tag: u32) -> Result<&'a str> {
        Ok(std::str::from_utf8(
            self.get(tag, WireType::LengthDelimited)?
                .unwrap_or_default(),
        )?)
    }
    pub(super) fn nested(&self, tag: u32) -> Result<Self> {
        Self::parse(
            self.get(tag, WireType::LengthDelimited)?
                .with_context(|| format!("OWS 缺少字段 {tag}"))?,
        )
    }
    pub(super) fn repeated(&self, tag: u32) -> impl Iterator<Item = Result<Self>> + '_ {
        self.0
            .iter()
            .filter(move |field| field.tag == tag)
            .map(|f| {
                ensure!(f.wire == WireType::LengthDelimited, "OWS 列表格式有误");
                Self::parse(f.data)
            })
    }
    pub(super) fn replace(&self, tag: u32, replacement: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut inserted = false;
        for field in &self.0 {
            if field.tag != tag {
                buf.extend_from_slice(field.encoded);
            } else if !inserted {
                inserted = true;
                buf.extend_from_slice(replacement);
            }
        }
        if !inserted {
            buf.extend_from_slice(replacement)
        }
        buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_invalid_or_duplicated_scalars() {
        assert!(Fields::parse(&[10, 2, 1]).is_err());
        assert!(Fields::parse(&[8, 0, 8, 0]).unwrap().int(1).is_err());
        assert!(Fields::parse(&[10, 0]).unwrap().int(1).is_err());
        assert_eq!(
            Fields::parse(&number(14, u64::MAX))
                .unwrap()
                .int(14)
                .unwrap(),
            u64::MAX
        );
    }
}
