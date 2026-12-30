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

/// Whether a fragment starts with a sync sample (a keyframe), which a decoder can begin at.
///
/// The fragment's headers say so, whatever the codec: the first sample's flags come from the
/// `trun` box, else the `tfhd` box's defaults, and keyframes lack the "non-sync sample" flag.
/// A fragment without flags is taken as no keyframe.
pub fn is_keyframe(fragment: &[u8]) -> bool {
    first_sample_flags(fragment).is_some_and(|f| f & NON_SYNC_SAMPLE == 0)
}

/// `sample_is_non_sync_sample` in ISO/IEC 14496-12's sample flags.
const NON_SYNC_SAMPLE: u32 = 0x0001_0000;

fn first_sample_flags(fragment: &[u8]) -> Option<u32> {
    let moof = child(fragment, b"moof")?;
    let traf = child(moof, b"traf")?;
    let trun = full_box(child(traf, b"trun")?)?;
    let (flags, body) = trun;
    // sample_count, then the data offset if present.
    let mut at = 4 + if flags & 0x1 != 0 { 4 } else { 0 };
    if flags & 0x4 != 0 {
        return u32_at(body, at);
    }
    if flags & 0x400 != 0 {
        // The first sample's duration and size come before its flags, if present.
        at += if flags & 0x100 != 0 { 4 } else { 0 };
        at += if flags & 0x200 != 0 { 4 } else { 0 };
        return u32_at(body, at);
    }
    let (flags, body) = full_box(child(traf, b"tfhd")?)?;
    if flags & 0x20 == 0 {
        return None;
    }
    // track_ID, then the optional fields before default_sample_flags.
    let mut at = 4;
    for (bit, len) in [(0x1, 8), (0x2, 4), (0x8, 4), (0x10, 4)] {
        if flags & bit != 0 {
            at += len;
        }
    }
    u32_at(body, at)
}

/// The payload of the first `kind` box among the boxes in `b`.
fn child<'a>(mut b: &'a [u8], kind: &[u8; 4]) -> Option<&'a [u8]> {
    while let Ok(Some((k, size))) = box_at(b) {
        let whole = b.get(..size)?;
        if &k == kind {
            let header = if u32_at(whole, 0) == Some(1) { 16 } else { 8 };
            return whole.get(header..);
        }
        b = &b[size..];
    }
    None
}

/// A full box's flags and the payload after its version and flags.
fn full_box(payload: &[u8]) -> Option<(u32, &[u8])> {
    Some((u32_at(payload, 0)? & 0x00ff_ffff, payload.get(4..)?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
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
        let full = |kind: &[u8; 4], flags: u32, body: &[u8]| {
            let mut payload = flags.to_be_bytes().to_vec();
            payload.extend(body);
            mp4_box(kind, &payload)
        };
        let fragment = |tfhd: Vec<u8>, trun: Vec<u8>| {
            let traf = mp4_box(b"traf", &[tfhd, trun].concat());
            let moof = mp4_box(b"moof", &[mp4_box(b"mfhd", &[0; 8]), traf].concat());
            [moof, mp4_box(b"mdat", &[0xaa; 9])].concat()
        };
        // As ffmpeg writes them: the track's defaults say "not a keyframe" (base data offset
        // absent, default duration, size and flags present)...
        let tfhd = full(
            b"tfhd",
            0x02_0038,
            &[0, 0, 0, 1, 0, 0, 0x0e, 0x10, 0, 0, 0, 9, 1, 1, 0, 0],
        );
        let trun = |flags: u32, rest: &[u8]| {
            let mut body = 1u32.to_be_bytes().to_vec();
            body.extend(rest);
            full(b"trun", flags, &body)
        };
        // ...and a keyframe's run gives its own first-sample flags, after the data offset.
        let key = trun(0x5, &[0, 0, 0, 0x70, 0x02, 0, 0, 0]);
        let delta = trun(0x1, &[0, 0, 0, 0x70]);
        expect_true!(is_keyframe(&fragment(tfhd.clone(), key)));
        expect_false!(
            is_keyframe(&fragment(tfhd.clone(), delta.clone())),
            "a delta frame"
        );

        let per_sample = trun(
            0x701,
            &[0, 0, 0, 0x70, 0, 0, 0x0e, 0x10, 0, 0, 0, 9, 0x02, 0, 0, 0],
        );
        expect_true!(
            is_keyframe(&fragment(tfhd.clone(), per_sample)),
            "flags given per sample"
        );
        let no_defaults = full(b"tfhd", 0x02_0000, &[0, 0, 0, 1]);
        expect_false!(
            is_keyframe(&fragment(no_defaults, delta)),
            "no flags at all"
        );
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
