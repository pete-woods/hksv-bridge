//! TLV8, HAP's type-length-value encoding: one byte of type, one of length, then the value.
//! Values over 255 bytes are split into consecutive items of the same type.

#[derive(Debug, thiserror::Error, PartialEq)]
#[error("truncated TLV8 item of type {0}")]
pub struct Error(u8);

/// Builds a TLV8 payload.
#[derive(Debug, Default, Clone)]
pub struct Writer(Vec<u8>);

impl Writer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn bytes(mut self, kind: u8, value: &[u8]) -> Self {
        if value.is_empty() {
            self.0.extend([kind, 0]);
        }
        for chunk in value.chunks(255) {
            self.0.push(kind);
            self.0.push(chunk.len() as u8);
            self.0.extend_from_slice(chunk);
        }
        self
    }

    pub fn u8(self, kind: u8, v: u8) -> Self {
        self.bytes(kind, &[v])
    }

    pub fn u16(self, kind: u8, v: u16) -> Self {
        self.bytes(kind, &v.to_le_bytes())
    }

    pub fn u32(self, kind: u8, v: u32) -> Self {
        self.bytes(kind, &v.to_le_bytes())
    }

    pub fn u64(self, kind: u8, v: u64) -> Self {
        self.bytes(kind, &v.to_le_bytes())
    }

    /// A nested TLV8 value.
    pub fn tlv(self, kind: u8, inner: Writer) -> Self {
        self.bytes(kind, &inner.0)
    }

    /// The zero-length item that separates entries of a list.
    pub fn separator(mut self) -> Self {
        self.0.extend([0xff, 0]);
        self
    }

    /// `values` as the entries of a list of `kind`, with separators between them: Apple reads
    /// consecutive items of one type as a single value split into pieces.
    pub fn list(mut self, kind: u8, values: impl IntoIterator<Item = Vec<u8>>) -> Self {
        for (i, value) in values.into_iter().enumerate() {
            if i > 0 {
                self = self.separator();
            }
            self = self.bytes(kind, &value);
        }
        self
    }

    pub fn finish(self) -> Vec<u8> {
        self.0
    }
}

/// A parsed TLV8 payload, items in order, with fragments joined.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Items(pub Vec<(u8, Vec<u8>)>);

impl Items {
    pub fn parse(mut data: &[u8]) -> Result<Self, Error> {
        let mut items: Vec<(u8, Vec<u8>)> = Vec::new();
        // Whether the previous item was a full 255-byte fragment, which the next item of the
        // same type continues.
        let mut continues = false;
        while let [kind, len, rest @ ..] = data {
            let len = usize::from(*len);
            let value = rest.get(..len).ok_or(Error(*kind))?;
            match items.last_mut() {
                Some((k, v)) if continues && k == kind => v.extend_from_slice(value),
                _ => items.push((*kind, value.to_vec())),
            }
            continues = len == 255;
            data = &rest[len..];
        }
        if let [kind] = data {
            return Err(Error(*kind));
        }
        Ok(Self(items))
    }

    pub fn get(&self, kind: u8) -> Option<&[u8]> {
        self.0
            .iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, v)| v.as_slice())
    }

    pub fn u8(&self, kind: u8) -> Option<u8> {
        self.get(kind).and_then(|v| v.first().copied())
    }

    /// An unsigned little-endian integer of 1 to 8 bytes.
    pub fn uint(&self, kind: u8) -> Option<u64> {
        let v = self.get(kind)?;
        if v.is_empty() || v.len() > 8 {
            return None;
        }
        let mut b = [0u8; 8];
        b[..v.len()].copy_from_slice(v);
        Some(u64::from_le_bytes(b))
    }

    /// A nested TLV8 value.
    pub fn tlv(&self, kind: u8) -> Option<Items> {
        self.get(kind).and_then(|v| Items::parse(v).ok())
    }

    /// Every item of `kind`, e.g. the repeated entries of a list.
    pub fn all(&self, kind: u8) -> impl Iterator<Item = &[u8]> {
        self.0
            .iter()
            .filter(move |(k, _)| *k == kind)
            .map(|(_, v)| v.as_slice())
    }
}

#[cfg(test)]
mod tests {
    use googletest::prelude::*;

    use super::*;

    #[gtest]
    fn round_trips_fragmented_values() -> Result<()> {
        let long: Vec<u8> = (0..600u32).map(|i| i as u8).collect();
        let bytes = Writer::new()
            .u8(6, 2)
            .bytes(3, &long)
            .bytes(2, b"salt")
            .finish();

        expect_that!(bytes.len(), eq(3 + (600 + 3 * 2) + 6));
        let items = Items::parse(&bytes).or_fail()?;
        expect_that!(items.u8(6), some(eq(2)));
        expect_that!(items.get(3), some(eq(&long[..])));
        expect_that!(items.get(2), some(eq(&b"salt"[..])));
        Ok(())
    }

    #[gtest]
    fn keeps_list_entries_apart() -> Result<()> {
        let bytes = Writer::new()
            .bytes(1, b"a")
            .separator()
            .bytes(1, b"b")
            .finish();
        let items = Items::parse(&bytes).or_fail()?;
        expect_that!(
            items.all(1).collect::<Vec<_>>(),
            elements_are![eq(&b"a"[..]), eq(&b"b"[..])]
        );
        Ok(())
    }

    #[gtest]
    fn rejects_truncated_items() {
        expect_that!(Items::parse(&[6, 2, 1]), err(eq(&Error(6))));
        expect_that!(Items::parse(&[6]), err(eq(&Error(6))));
    }
}
