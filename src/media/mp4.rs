//! Fragmented MP4, as ffmpeg writes it to a pipe: an initialization segment (`ftyp` and `moov`)
//! followed by fragments (`moof` and `mdat`), cut apart by their top-level boxes.

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum Error {
    #[error("MP4 box `{0}` has an impossible size")]
    Size(String),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Segment {
    /// `ftyp` and `moov`: what a player needs before any fragment.
    Init(Vec<u8>),
    /// `moof` and `mdat`, with anything between the previous fragment and this one.
    Fragment(Vec<u8>),
}

/// Cuts a stream of fragmented MP4 into segments, however its bytes arrive.
#[derive(Default)]
pub struct Splitter {
    buf: Vec<u8>,
    /// Whole boxes of the segment being gathered.
    segment: Vec<u8>,
}

impl Splitter {
    /// Adds `bytes`, returning the segments they complete.
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<Segment>, Error> {
        self.buf.extend_from_slice(bytes);
        let mut out = Vec::new();
        let mut at = 0;
        while let Some((kind, size)) = box_at(&self.buf[at..])? {
            if self.buf.len() - at < size {
                break;
            }
            self.segment.extend_from_slice(&self.buf[at..at + size]);
            at += size;
            match &kind {
                b"moov" => out.push(Segment::Init(std::mem::take(&mut self.segment))),
                b"mdat" => out.push(Segment::Fragment(std::mem::take(&mut self.segment))),
                _ => {}
            }
        }
        self.buf.drain(..at);
        Ok(out)
    }
}

/// Whether an H.264 fragment holds an IDR picture, which starts a sequence a decoder can begin
/// at. `mdat` holds NAL units, each after its four-byte length, as ffmpeg writes them.
pub fn is_keyframe(fragment: &[u8]) -> bool {
    let mut at = 0;
    while let Ok(Some((kind, size))) = box_at(&fragment[at..]) {
        let Some(b) = fragment.get(at..at + size) else {
            return false;
        };
        if &kind == b"mdat" {
            let mut nals = &b[8..];
            while let [a, b, c, d, rest @ ..] = nals {
                let len = u32::from_be_bytes([*a, *b, *c, *d]) as usize;
                let Some(unit) = rest.get(..len) else {
                    return false;
                };
                if unit.first().is_some_and(|h| h & 0x1f == 5) {
                    return true;
                }
                nals = &rest[len..];
            }
            return false;
        }
        at += size;
    }
    false
}

/// The type and size of the box at the start of `b`, once its header has arrived.
fn box_at(b: &[u8]) -> Result<Option<([u8; 4], usize)>, Error> {
    let Some(header) = b.get(..8) else {
        return Ok(None);
    };
    let kind: [u8; 4] = [header[4], header[5], header[6], header[7]];
    let size = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
    let (size, header_len) = match size {
        1 => {
            let Some(large) = b.get(8..16) else {
                return Ok(None);
            };
            let mut n = [0u8; 8];
            n.copy_from_slice(large);
            (u64::from_be_bytes(n), 16)
        }
        n => (u64::from(n), 8),
    };
    // Size 0 means "to the end of the file", which a stream never reaches.
    if size < header_len {
        return Err(Error::Size(String::from_utf8_lossy(&kind).into_owned()));
    }
    let size = usize::try_from(size)
        .map_err(|_| Error::Size(String::from_utf8_lossy(&kind).into_owned()))?;
    Ok(Some((kind, size)))
}

#[cfg(test)]
mod tests {
    use googletest::prelude::*;

    use super::*;

    fn mp4_box(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut b = ((payload.len() + 8) as u32).to_be_bytes().to_vec();
        b.extend(kind);
        b.extend(payload);
        b
    }

    #[gtest]
    fn cuts_init_and_fragments_however_bytes_arrive() -> Result<()> {
        let init = [mp4_box(b"ftyp", b"isom"), mp4_box(b"moov", &[1; 40])].concat();
        let first = [mp4_box(b"moof", &[2; 30]), mp4_box(b"mdat", &[3; 500])].concat();
        let second = [mp4_box(b"moof", &[4; 30]), mp4_box(b"mdat", &[5; 9])].concat();
        let stream = [init.clone(), first.clone(), second.clone()].concat();

        for chunk in [1, 7, 64, stream.len()] {
            let mut splitter = Splitter::default();
            let mut segments = Vec::new();
            for piece in stream.chunks(chunk) {
                segments.extend(splitter.push(piece).or_fail()?);
            }
            expect_that!(
                segments,
                elements_are![
                    eq(&Segment::Init(init.clone())),
                    eq(&Segment::Fragment(first.clone())),
                    eq(&Segment::Fragment(second.clone()))
                ],
                "in chunks of {chunk}"
            );
        }
        Ok(())
    }

    #[gtest]
    fn finds_keyframes() {
        let nal = |kind: u8| {
            let mut n = 3u32.to_be_bytes().to_vec();
            n.extend([kind, 0xaa, 0xbb]);
            n
        };
        let fragment = |nals: &[u8]| {
            let mdat: Vec<u8> = nals.iter().flat_map(|k| nal(*k)).collect();
            [mp4_box(b"moof", &[0; 16]), mp4_box(b"mdat", &mdat)].concat()
        };
        // An access unit delimiter and SEI, then the IDR slice.
        expect_true!(is_keyframe(&fragment(&[0x09, 0x06, 0x65])));
        expect_false!(is_keyframe(&fragment(&[0x09, 0x41])), "a P slice");
        expect_false!(is_keyframe(&[0, 0, 0, 9]), "truncated");
    }

    #[gtest]
    fn reads_large_sizes_and_rejects_impossible_ones() -> Result<()> {
        let mut large = 1u32.to_be_bytes().to_vec();
        large.extend(b"mdat");
        large.extend(20u64.to_be_bytes());
        large.extend([9; 4]);
        let mut splitter = Splitter::default();
        let moof = mp4_box(b"moof", &[]);
        let segments = splitter
            .push(&[moof.clone(), large.clone()].concat())
            .or_fail()?;
        expect_that!(
            segments,
            elements_are![eq(&Segment::Fragment([moof, large].concat()))]
        );

        let mut splitter = Splitter::default();
        expect_that!(
            splitter.push(&[0, 0, 0, 3, b'f', b'r', b'e', b'e']),
            err(eq(&Error::Size("free".into())))
        );
        Ok(())
    }
}
