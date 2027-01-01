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

/// The tracks an init segment declares, by their ids.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tracks {
    pub video: Option<u32>,
    pub audio: Option<u32>,
}

/// The video and audio tracks of an init segment: each `trak`'s id from its `tkhd`, and its
/// kind from its `hdlr` (`vide` or `soun`).
pub fn tracks(init: &[u8]) -> Tracks {
    let mut tracks = Tracks::default();
    let Some(moov) = child(init, b"moov") else {
        return tracks;
    };
    for trak in children(moov, b"trak") {
        let id = child(trak, b"tkhd")
            .and_then(full_box)
            .and_then(|(_, body)| {
                // Creation and modification times come first: 32 bits each in version 0, 64 in 1.
                let at = if trak_version(trak) == Some(1) { 16 } else { 8 };
                u32_at(body, at)
            });
        let handler = child(trak, b"mdia")
            .and_then(|m| child(m, b"hdlr"))
            .and_then(|h| h.get(8..12));
        match (id, handler) {
            (Some(id), Some(b"vide")) if tracks.video.is_none() => tracks.video = Some(id),
            (Some(id), Some(b"soun")) if tracks.audio.is_none() => tracks.audio = Some(id),
            _ => {}
        }
    }
    tracks
}

fn trak_version(trak: &[u8]) -> Option<u8> {
    child(trak, b"tkhd").and_then(|t| t.first().copied())
}

/// Whether a fragment starts `track` with a sync sample (a keyframe), which a decoder can begin
/// at. A fragment with nothing of `track`, such as one of audio, is not a keyframe.
///
/// The fragment's headers say so, whatever the codec: the first sample's flags come from the
/// `trun` box, else the `tfhd` box's defaults, and keyframes lack the "non-sync sample" flag.
/// A fragment without flags is taken as no keyframe.
pub fn is_keyframe(fragment: &[u8], track: u32) -> bool {
    first_sample_flags(fragment, track).is_some_and(|f| f & NON_SYNC_SAMPLE == 0)
}

/// `sample_is_non_sync_sample` in ISO/IEC 14496-12's sample flags.
const NON_SYNC_SAMPLE: u32 = 0x0001_0000;

fn first_sample_flags(fragment: &[u8], track: u32) -> Option<u32> {
    let moof = child(fragment, b"moof")?;
    let traf = children(moof, b"traf").into_iter().find(|traf| {
        child(traf, b"tfhd")
            .and_then(full_box)
            .and_then(|(_, body)| u32_at(body, 0))
            == Some(track)
    })?;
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

/// What an init segment says about its tracks: enough to read their samples.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Init {
    pub tracks: Vec<Track>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Track {
    pub id: u32,
    /// `vide` or `soun`.
    pub handler: [u8; 4],
    /// Ticks per second of the track's times.
    pub timescale: u32,
    pub codec: Codec,
    /// `trex`'s defaults, for fragments that give none of their own.
    defaults: Defaults,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Codec {
    H264(Avc),
    Opus,
    Other([u8; 4]),
}

/// An H.264 track's decoder configuration (`avcC`).
#[derive(Debug, Clone, PartialEq)]
pub struct Avc {
    /// The bytes before each NAL unit in a sample, giving its length.
    pub nal_length: usize,
    pub sps: Vec<Vec<u8>>,
    pub pps: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
struct Defaults {
    duration: Option<u32>,
    size: Option<u32>,
    flags: Option<u32>,
}

impl Init {
    pub fn parse(init: &[u8]) -> Self {
        let Some(moov) = child(init, b"moov") else {
            return Self::default();
        };
        let trex: Vec<(u32, Defaults)> = child(moov, b"mvex")
            .map(|mvex| children(mvex, b"trex"))
            .unwrap_or_default()
            .into_iter()
            .filter_map(|t| {
                let (_, body) = full_box(t)?;
                // track_ID, default_sample_description_index, then the defaults.
                Some((
                    u32_at(body, 0)?,
                    Defaults {
                        duration: u32_at(body, 8),
                        size: u32_at(body, 12),
                        flags: u32_at(body, 16),
                    },
                ))
            })
            .collect();
        let tracks = children(moov, b"trak")
            .into_iter()
            .filter_map(|trak| {
                let tkhd = child(trak, b"tkhd")?;
                let times = if tkhd.first() == Some(&1) { 16 } else { 8 };
                let id = u32_at(full_box(tkhd)?.1, times)?;
                let mdia = child(trak, b"mdia")?;
                let handler: [u8; 4] = child(mdia, b"hdlr")?.get(8..12)?.try_into().ok()?;
                let mdhd = child(mdia, b"mdhd")?;
                let at = if mdhd.first() == Some(&1) { 16 } else { 8 };
                let timescale = u32_at(full_box(mdhd)?.1, at)?;
                let stsd = child(mdia, b"minf")
                    .and_then(|m| child(m, b"stbl"))
                    .and_then(|s| child(s, b"stsd"))?;
                // Version and flags, then the entry count, then the sample entries.
                let entries = stsd.get(8..)?;
                let (kind, _) = box_at(entries).ok()??;
                let entry = children(entries, &kind).into_iter().next()?;
                let codec = match &kind {
                    b"avc1" | b"avc3" => Codec::H264(avc(entry)?),
                    b"Opus" => Codec::Opus,
                    other => Codec::Other(*other),
                };
                let defaults = trex
                    .iter()
                    .find(|(t, _)| *t == id)
                    .map(|(_, d)| *d)
                    .unwrap_or_default();
                Some(Track {
                    id,
                    handler,
                    timescale,
                    codec,
                    defaults,
                })
            })
            .collect();
        Self { tracks }
    }

    pub fn track(&self, id: u32) -> Option<&Track> {
        self.tracks.iter().find(|t| t.id == id)
    }

    pub fn video(&self) -> Option<&Track> {
        self.tracks.iter().find(|t| &t.handler == b"vide")
    }

    pub fn audio(&self) -> Option<&Track> {
        self.tracks.iter().find(|t| &t.handler == b"soun")
    }
}

/// `avcC`, inside an `avc1` sample entry: after the entry's 8 bytes and the visual entry's 70.
fn avc(entry: &[u8]) -> Option<Avc> {
    let config = child(entry.get(78..)?, b"avcC")?;
    let nal_length = usize::from(config.get(4)? & 0x03) + 1;
    let mut at = 5;
    let mut sets = |count_mask: u8| -> Option<Vec<Vec<u8>>> {
        let count = config.get(at)? & count_mask;
        at += 1;
        let mut out = Vec::new();
        for _ in 0..count {
            let len = usize::from(u16::from_be_bytes(config.get(at..at + 2)?.try_into().ok()?));
            out.push(config.get(at + 2..at + 2 + len)?.to_vec());
            at += 2 + len;
        }
        Some(out)
    };
    let sps = sets(0x1f)?;
    let pps = sets(0xff)?;
    Some(Avc {
        nal_length,
        sps,
        pps,
    })
}

/// One sample of a fragment: a video frame, or a packet of audio.
#[derive(Debug, Clone, PartialEq)]
pub struct Sample<'a> {
    pub track: u32,
    /// In the track's timescale, from the start of the stream.
    pub decode_time: u64,
    /// Presentation time less decode time.
    pub composition_offset: i64,
    pub duration: u32,
    pub keyframe: bool,
    pub data: &'a [u8],
}

impl Sample<'_> {
    pub fn presentation_time(&self) -> u64 {
        self.decode_time
            .saturating_add_signed(self.composition_offset)
    }
}

/// The samples of a fragment, in the order they are stored. Samples whose data lies outside the
/// fragment are left out.
pub fn samples<'a>(fragment: &'a [u8], init: &Init) -> Vec<Sample<'a>> {
    let mut out = Vec::new();
    let Some((moof_at, moof)) = top_level(fragment, b"moof") else {
        return out;
    };
    // Without `default-base-is-moof`, each track's data follows the one before.
    let mut next_base = moof_at;
    for traf in children(moof, b"traf") {
        let Some((tf_flags, tfhd)) = child(traf, b"tfhd").and_then(full_box) else {
            continue;
        };
        let Some(track) = u32_at(tfhd, 0) else {
            continue;
        };
        let trex = init.track(track).map(|t| t.defaults).unwrap_or_default();
        let mut at = 4;
        let mut field = |bit: u32, len: usize| {
            let here = at;
            if tf_flags & bit != 0 {
                at += len;
                Some(here)
            } else {
                None
            }
        };
        let explicit_base = field(0x1, 8);
        let _description = field(0x2, 4);
        let duration = field(0x8, 4)
            .and_then(|a| u32_at(tfhd, a))
            .or(trex.duration);
        let size = field(0x10, 4).and_then(|a| u32_at(tfhd, a)).or(trex.size);
        let flags = field(0x20, 4).and_then(|a| u32_at(tfhd, a)).or(trex.flags);
        // A stream has no file offsets to count from, so an explicit base counts from the moof.
        let base = if explicit_base.is_some() || tf_flags & 0x2_0000 != 0 {
            moof_at
        } else {
            next_base
        };
        let mut time = child(traf, b"tfdt")
            .and_then(|t| {
                let (version, body) = (t.first()?, full_box(t)?.1);
                if *version == 1 {
                    Some(u64::from(u32_at(body, 0)?) << 32 | u64::from(u32_at(body, 4)?))
                } else {
                    u32_at(body, 0).map(u64::from)
                }
            })
            .unwrap_or(0);
        let mut data_at = base;
        for trun in children(traf, b"trun") {
            let version = trun.first().copied().unwrap_or(0);
            let Some((r_flags, body)) = full_box(trun) else {
                continue;
            };
            let Some(count) = u32_at(body, 0) else {
                continue;
            };
            let mut at = 4;
            if r_flags & 0x1 != 0 {
                let offset = u32_at(body, at).unwrap_or(0) as i32;
                data_at = base.saturating_add_signed(offset as isize);
                at += 4;
            }
            let first_flags = if r_flags & 0x4 != 0 {
                at += 4;
                u32_at(body, at - 4)
            } else {
                None
            };
            for i in 0..count {
                let mut take = |bit: u32| {
                    if r_flags & bit != 0 {
                        at += 4;
                        u32_at(body, at - 4)
                    } else {
                        None
                    }
                };
                let s_duration = take(0x100).or(duration).unwrap_or(0);
                let s_size = take(0x200).or(size).unwrap_or(0) as usize;
                let s_flags = take(0x400);
                let offset = take(0x800).map_or(0, |o| {
                    if version == 0 {
                        i64::from(o)
                    } else {
                        i64::from(o as i32)
                    }
                });
                let s_flags = if i == 0 {
                    first_flags.or(s_flags)
                } else {
                    s_flags
                }
                .or(flags);
                if let Some(data) = fragment.get(data_at..data_at + s_size) {
                    out.push(Sample {
                        track,
                        decode_time: time,
                        composition_offset: offset,
                        duration: s_duration,
                        // Audio says nothing of sync samples: every one is.
                        keyframe: s_flags.is_none_or(|f| f & NON_SYNC_SAMPLE == 0),
                        data,
                    });
                }
                data_at += s_size;
                time += u64::from(s_duration);
            }
        }
        next_base = data_at;
    }
    out
}

/// The offset and payload of the first top-level `kind` box in `b`.
fn top_level<'a>(b: &'a [u8], kind: &[u8; 4]) -> Option<(usize, &'a [u8])> {
    let mut at = 0;
    while let Ok(Some((k, size))) = box_at(&b[at..]) {
        let whole = b.get(at..at + size)?;
        if &k == kind {
            let header = if u32_at(whole, 0) == Some(1) { 16 } else { 8 };
            return Some((at, whole.get(header..)?));
        }
        at += size;
    }
    None
}

/// The payload of the first `kind` box among the boxes in `b`.
fn child<'a>(b: &'a [u8], kind: &[u8; 4]) -> Option<&'a [u8]> {
    children(b, kind).into_iter().next()
}

/// The payloads of every `kind` box among the boxes in `b`.
fn children<'a>(mut b: &'a [u8], kind: &[u8; 4]) -> Vec<&'a [u8]> {
    let mut found = Vec::new();
    while let Ok(Some((k, size))) = box_at(b) {
        let Some(whole) = b.get(..size) else {
            break;
        };
        if &k == kind {
            let header = if u32_at(whole, 0) == Some(1) { 16 } else { 8 };
            if let Some(payload) = whole.get(header..) {
                found.push(payload);
            }
        }
        b = &b[size..];
    }
    found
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
        expect_true!(is_keyframe(&fragment(tfhd.clone(), key.clone()), 1));
        expect_false!(
            is_keyframe(&fragment(tfhd.clone(), delta.clone()), 1),
            "a delta frame"
        );

        let per_sample = trun(
            0x701,
            &[0, 0, 0, 0x70, 0, 0, 0x0e, 0x10, 0, 0, 0, 9, 0x02, 0, 0, 0],
        );
        expect_true!(
            is_keyframe(&fragment(tfhd.clone(), per_sample), 1),
            "flags given per sample"
        );
        let no_defaults = full(b"tfhd", 0x02_0000, &[0, 0, 0, 1]);
        expect_false!(
            is_keyframe(&fragment(no_defaults, delta), 1),
            "no flags at all"
        );
        expect_false!(is_keyframe(&[0, 0, 0, 9], 1), "truncated");
        expect_false!(
            is_keyframe(&fragment(tfhd.clone(), key), 2),
            "nothing of track 2: an audio fragment, say"
        );
    }

    #[gtest]
    fn finds_the_video_and_audio_tracks() {
        let full = |kind: &[u8; 4], version: u8, body: &[u8]| {
            let mut payload = vec![version, 0, 0, 0];
            payload.extend(body);
            mp4_box(kind, &payload)
        };
        let trak = |id: u32, version: u8, handler: &[u8; 4]| {
            let times = if version == 1 { 16 } else { 8 };
            let mut tkhd = vec![0u8; times];
            tkhd.extend(id.to_be_bytes());
            tkhd.extend([0u8; 60]);
            let mut hdlr = vec![0u8; 4];
            hdlr.extend(handler);
            hdlr.extend([0u8; 13]);
            let mdia = mp4_box(b"mdia", &full(b"hdlr", 0, &hdlr));
            mp4_box(b"trak", &[full(b"tkhd", version, &tkhd), mdia].concat())
        };
        let moov = mp4_box(
            b"moov",
            &[
                mp4_box(b"mvhd", &[0; 100]),
                trak(1, 0, b"vide"),
                trak(2, 1, b"soun"),
            ]
            .concat(),
        );
        let init = [mp4_box(b"ftyp", b"isom"), moov].concat();
        expect_that!(
            tracks(&init),
            eq(Tracks {
                video: Some(1),
                audio: Some(2)
            })
        );
        expect_that!(tracks(b"nonsense"), eq(Tracks::default()));
    }

    /// One second of 10fps H.264 and 20ms Opus packets, as the live transcoder writes them
    /// (`-frag_duration 20000`): ffprobe counts 10 frames of 3805 bytes, 2 of them keyframes,
    /// and 51 packets of audio of 2156 bytes.
    const H264_OPUS: &[u8] = include_bytes!("testdata/h264_opus.mp4");

    #[gtest]
    fn reads_the_tracks_of_an_init_segment() -> Result<()> {
        let mut splitter = Splitter::default();
        let segments = splitter.push(H264_OPUS).or_fail()?;
        let init = match segments.first() {
            Some(Segment::Init(init)) => Some(Init::parse(init)),
            _ => None,
        }
        .or_fail()?;
        let video = init.video().or_fail()?;
        expect_that!(video.id, eq(1));
        let avc = match &video.codec {
            Codec::H264(avc) => Some(avc),
            _ => None,
        }
        .or_fail()?;
        expect_that!(avc.nal_length, eq(4));
        expect_that!(
            avc.sps,
            elements_are![predicate(|s: &Vec<u8>| s.first() == Some(&0x67))]
        );
        expect_that!(
            avc.pps,
            elements_are![predicate(|s: &Vec<u8>| s.first() == Some(&0x68))]
        );
        let audio = init.audio().or_fail()?;
        expect_that!(audio.id, eq(2));
        expect_that!(audio.codec, eq(&Codec::Opus));
        expect_that!(
            audio.timescale,
            eq(16_000),
            "ffmpeg keeps the input's sample rate"
        );
        Ok(())
    }

    #[gtest]
    fn reads_every_sample_of_the_fragments() -> Result<()> {
        let mut splitter = Splitter::default();
        let mut segments = splitter.push(H264_OPUS).or_fail()?.into_iter();
        let init = match segments.next() {
            Some(Segment::Init(init)) => Some(Init::parse(&init)),
            _ => None,
        }
        .or_fail()?;
        let fragments: Vec<Vec<u8>> = segments
            .filter_map(|s| match s {
                Segment::Fragment(f) => Some(f),
                Segment::Init(_) => None,
            })
            .collect();
        let all: Vec<Sample> = fragments.iter().flat_map(|f| samples(f, &init)).collect();
        let video: Vec<&Sample> = all.iter().filter(|s| s.track == 1).collect();
        let audio: Vec<&Sample> = all.iter().filter(|s| s.track == 2).collect();

        expect_that!(video.len(), eq(10));
        expect_that!(video.iter().map(|s| s.data.len()).sum::<usize>(), eq(3805));
        expect_that!(video.iter().filter(|s| s.keyframe).count(), eq(2));
        expect_true!(video[0].keyframe, "the video starts with a keyframe");
        let timescale = u64::from(init.video().or_fail()?.timescale);
        expect_that!(
            video
                .iter()
                .map(|s| s.decode_time * 10 / timescale)
                .collect::<Vec<_>>(),
            eq(&(0..10).collect::<Vec<u64>>()),
            "a frame every 100ms"
        );
        for s in &video {
            // Each sample is NAL units, each behind a 4-byte length.
            let first = u32::from_be_bytes(s.data[..4].try_into().unwrap_or_default()) as usize;
            expect_that!(
                first + 4,
                le(s.data.len()),
                "a NAL unit at {}",
                s.decode_time
            );
        }

        expect_that!(audio.len(), eq(51));
        expect_that!(audio.iter().map(|s| s.data.len()).sum::<usize>(), eq(2156));
        expect_that!(
            audio
                .windows(2)
                .all(|w| w[1].decode_time == w[0].decode_time + u64::from(w[0].duration)),
            eq(true),
            "the audio's times follow on"
        );
        expect_that!(audio[1].duration, eq(320), "20ms at 16 kHz");
        Ok(())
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
