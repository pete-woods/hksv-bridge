//! OPACK, the compact binary format of HomeKit Data Stream messages: like JSON, with a one-byte
//! tag before each value that often holds the value or its length too.
//!
//! The encoder writes the shortest form of each value and never back-references; the decoder
//! reads every form a controller may send, back-references included.

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum Error {
    #[error("OPACK value ends early")]
    Truncated,
    #[error("unknown OPACK tag 0x{0:02x}")]
    Tag(u8),
    #[error("OPACK back-reference {0} names no earlier value")]
    Reference(usize),
    #[error("OPACK text is not UTF-8")]
    Utf8,
    #[error("OPACK dictionary key is not text")]
    Key,
    #[error("OPACK value has {0} bytes left over")]
    Trailing(usize),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Data(Vec<u8>),
    Array(Vec<Value>),
    /// Entries in order, as they were sent.
    Dict(Vec<(String, Value)>),
}

impl Value {
    pub fn dict<const N: usize>(entries: [(&str, Value); N]) -> Value {
        Value::Dict(
            entries
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
        )
    }

    pub fn text(s: &str) -> Value {
        Value::String(s.to_string())
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Dict(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_int(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Value::Null => out.push(0x04),
            Value::Bool(true) => out.push(0x01),
            Value::Bool(false) => out.push(0x02),
            Value::Int(i) => write_int(*i, out),
            Value::Float(f) => {
                out.push(0x36);
                out.extend(f.to_le_bytes());
            }
            Value::String(s) => {
                write_len(0x40, 0x61, s.len(), out);
                out.extend(s.as_bytes());
            }
            Value::Data(d) => {
                write_len(0x70, 0x91, d.len(), out);
                out.extend(d);
            }
            Value::Array(items) => {
                write_count(0xd0, items.len(), out);
                items.iter().for_each(|v| v.write(out));
                if items.len() >= 15 {
                    out.push(TERMINATOR);
                }
            }
            Value::Dict(entries) => {
                write_count(0xe0, entries.len(), out);
                for (k, v) in entries {
                    write_len(0x40, 0x61, k.len(), out);
                    out.extend(k.as_bytes());
                    v.write(out);
                }
                if entries.len() >= 15 {
                    out.push(TERMINATOR);
                }
            }
        }
    }

    /// Decodes one value that fills `bytes`.
    pub fn decode(bytes: &[u8]) -> Result<Value, Error> {
        let mut r = Reader {
            bytes,
            at: 0,
            seen: Vec::new(),
        };
        let v = r.value()?.ok_or(Error::Tag(TERMINATOR))?;
        match bytes.len() - r.at {
            0 => Ok(v),
            n => Err(Error::Trailing(n)),
        }
    }
}

const TERMINATOR: u8 = 0x03;

fn write_int(i: i64, out: &mut Vec<u8>) {
    match i {
        -1 => out.push(0x07),
        0..=39 => out.push(0x08 + i as u8),
        _ => {
            if let Ok(v) = i8::try_from(i) {
                out.push(0x30);
                out.extend(v.to_le_bytes());
            } else if let Ok(v) = i16::try_from(i) {
                out.push(0x31);
                out.extend(v.to_le_bytes());
            } else if let Ok(v) = i32::try_from(i) {
                out.push(0x32);
                out.extend(v.to_le_bytes());
            } else {
                out.push(0x33);
                out.extend(i.to_le_bytes());
            }
        }
    }
}

/// A length: in the tag itself up to 32, else a tag for its width and the length.
fn write_len(short: u8, long: u8, len: usize, out: &mut Vec<u8>) {
    if len <= 32 {
        out.push(short + len as u8);
    } else if let Ok(n) = u8::try_from(len) {
        out.extend([long, n]);
    } else if let Ok(n) = u16::try_from(len) {
        out.push(long + 1);
        out.extend(n.to_le_bytes());
    } else if let Ok(n) = u32::try_from(len) {
        out.push(long + 2);
        out.extend(n.to_le_bytes());
    } else {
        out.push(long + 3);
        out.extend((len as u64).to_le_bytes());
    }
}

/// A count of entries: in the tag up to 14, else open-ended and terminated.
fn write_count(base: u8, n: usize, out: &mut Vec<u8>) {
    out.push(if n < 15 { base + n as u8 } else { base + 15 });
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
    /// Values a back-reference can name: those that took more than their tag byte.
    seen: Vec<Value>,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], Error> {
        let end = self.at.checked_add(n).ok_or(Error::Truncated)?;
        let s = self.bytes.get(self.at..end).ok_or(Error::Truncated)?;
        self.at = end;
        Ok(s)
    }

    fn le(&mut self, n: usize) -> Result<u64, Error> {
        let mut b = [0u8; 8];
        b[..n].copy_from_slice(self.take(n)?);
        Ok(u64::from_le_bytes(b))
    }

    fn remember(&mut self, v: Value) -> Value {
        self.seen.push(v.clone());
        v
    }

    fn string(&mut self, len: usize) -> Result<Value, Error> {
        let s = std::str::from_utf8(self.take(len)?).map_err(|_| Error::Utf8)?;
        Ok(Value::String(s.to_string()))
    }

    /// The next value, or `None` at a terminator.
    fn value(&mut self) -> Result<Option<Value>, Error> {
        let tag = self.take(1)?[0];
        let v = match tag {
            TERMINATOR => return Ok(None),
            0x01 => Value::Bool(true),
            0x02 => Value::Bool(false),
            0x04 => Value::Null,
            // A UUID, as data.
            0x05 => {
                let d = self.take(16)?.to_vec();
                self.remember(Value::Data(d))
            }
            // A date, as seconds since 2001.
            0x06 => {
                let f = f64::from_bits(self.le(8)?);
                self.remember(Value::Float(f))
            }
            0x07 => Value::Int(-1),
            0x08..=0x2f => Value::Int(i64::from(tag - 0x08)),
            0x30 => {
                let v = self.le(1)? as u8 as i8;
                self.remember(Value::Int(v.into()))
            }
            0x31 => {
                let v = self.le(2)? as u16 as i16;
                self.remember(Value::Int(v.into()))
            }
            0x32 => {
                let v = self.le(4)? as u32 as i32;
                self.remember(Value::Int(v.into()))
            }
            0x33 => {
                let v = self.le(8)? as i64;
                self.remember(Value::Int(v))
            }
            0x35 => {
                let v = f32::from_bits(self.le(4)? as u32);
                self.remember(Value::Float(v.into()))
            }
            0x36 => {
                let v = f64::from_bits(self.le(8)?);
                self.remember(Value::Float(v))
            }
            0x40 => Value::String(String::new()),
            0x41..=0x60 => {
                let s = self.string(usize::from(tag - 0x40))?;
                self.remember(s)
            }
            0x61..=0x64 => {
                let len = self.le(1 << (tag - 0x61))? as usize;
                let s = self.string(len)?;
                self.remember(s)
            }
            0x6f => {
                let rest = &self.bytes[self.at..];
                let len = rest.iter().position(|&b| b == 0).ok_or(Error::Truncated)?;
                let s = self.string(len)?;
                self.at += 1;
                self.remember(s)
            }
            0x70 => Value::Data(Vec::new()),
            0x71..=0x90 => {
                let d = self.take(usize::from(tag - 0x70))?.to_vec();
                self.remember(Value::Data(d))
            }
            0x91..=0x94 => {
                let len = self.le(1 << (tag - 0x91))? as usize;
                let d = self.take(len)?.to_vec();
                self.remember(Value::Data(d))
            }
            0xa0..=0xcf => {
                let i = usize::from(tag - 0xa0);
                self.seen.get(i).cloned().ok_or(Error::Reference(i))?
            }
            0xd0..=0xdf => {
                let mut items = Vec::new();
                if tag == 0xdf {
                    while let Some(v) = self.value()? {
                        items.push(v);
                    }
                } else {
                    for _ in 0..tag - 0xd0 {
                        items.push(self.value()?.ok_or(Error::Tag(TERMINATOR))?);
                    }
                }
                Value::Array(items)
            }
            0xe0..=0xef => {
                let mut entries = Vec::new();
                let mut left = (tag != 0xef).then(|| tag - 0xe0);
                loop {
                    if left == Some(0) {
                        break;
                    }
                    let key = match self.value()? {
                        None if left.is_none() => break,
                        Some(Value::String(k)) => k,
                        None => return Err(Error::Tag(TERMINATOR)),
                        Some(_) => return Err(Error::Key),
                    };
                    let v = self.value()?.ok_or(Error::Tag(TERMINATOR))?;
                    entries.push((key, v));
                    left = left.map(|n| n - 1);
                }
                Value::Dict(entries)
            }
            t => return Err(Error::Tag(t)),
        };
        Ok(Some(v))
    }
}

#[cfg(test)]
mod tests {
    use googletest::prelude::*;

    use super::*;

    #[gtest]
    fn encodes_values_in_their_shortest_form() {
        expect_that!(Value::Int(0).encode(), eq(&[0x08]));
        expect_that!(Value::Int(39).encode(), eq(&[0x2f]));
        expect_that!(Value::Int(-1).encode(), eq(&[0x07]));
        expect_that!(Value::Int(40).encode(), eq(&[0x30, 40]));
        expect_that!(Value::Int(1000).encode(), eq(&[0x31, 0xe8, 0x03]));
        expect_that!(Value::text("hi").encode(), eq(&[0x42, b'h', b'i']));
        expect_that!(
            Value::dict([("id", Value::Int(1))]).encode(),
            eq(&[0xe1, 0x42, b'i', b'd', 0x09])
        );
        let long = Value::Data(vec![7; 300]).encode();
        expect_that!(long[..3], eq(&[0x92, 0x2c, 0x01]));
    }

    #[gtest]
    fn round_trips_messages() -> Result<()> {
        let many: Vec<Value> = (0..20).map(Value::Int).collect();
        let v = Value::dict([
            ("protocol", Value::text("dataSend")),
            ("streamId", Value::Int(1)),
            ("big", Value::Int(1 << 40)),
            ("negative", Value::Int(-300)),
            ("ratio", Value::Float(0.5)),
            ("ok", Value::Bool(true)),
            ("none", Value::Null),
            ("data", Value::Data(vec![1; 70_000])),
            ("long text", Value::text(&"x".repeat(40))),
            ("many", Value::Array(many)),
        ]);
        expect_that!(Value::decode(&v.encode()).or_fail()?, eq(&v));
        Ok(())
    }

    #[gtest]
    fn decodes_back_references_and_terminated_forms() -> Result<()> {
        // {"type": "abc", "again": <the second remembered value, "abc">}, open-ended.
        let bytes = [
            0xef, 0x44, b't', b'y', b'p', b'e', 0x43, b'a', b'b', b'c', 0x45, b'a', b'g', b'a',
            b'i', b'n', 0xa1, 0x03,
        ];
        expect_that!(
            Value::decode(&bytes).or_fail()?,
            eq(&Value::dict([
                ("type", Value::text("abc")),
                ("again", Value::text("abc"))
            ]))
        );
        expect_that!(
            Value::decode(&[0x6f, b'h', b'i', 0]),
            ok(eq(&Value::text("hi")))
        );
        Ok(())
    }

    #[gtest]
    fn rejects_bad_input() {
        expect_that!(Value::decode(&[0x43, b'a']), err(eq(&Error::Truncated)));
        expect_that!(Value::decode(&[0xa0]), err(eq(&Error::Reference(0))));
        expect_that!(Value::decode(&[0xe1, 0x08, 0x08]), err(eq(&Error::Key)));
        expect_that!(Value::decode(&[0x08, 0x08]), err(eq(&Error::Trailing(1))));
        expect_that!(Value::decode(&[0xfa]), err(eq(&Error::Tag(0xfa))));
    }
}
