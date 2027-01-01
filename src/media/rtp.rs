//! RTP for live view: H.264 (RFC 6184) and Opus (RFC 7587) in packets protected with SRTP, and
//! the RTCP sender reports that tie their clocks to the wall clock.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::SystemTime;

use tokio::net::UdpSocket;
use tokio::time::Instant;

use super::mp4::{self, Avc, Codec, Init};
use super::srtp::{self, MasterKey};

/// H.264's RTP clock.
pub const VIDEO_CLOCK: u32 = 90_000;
/// Opus's RTP clock, whatever its sample rate (RFC 7587).
pub const OPUS_CLOCK: u32 = 48_000;

const HEADER_LEN: usize = 12;
const FU_A: u8 = 28;
const NAL_SPS: u8 = 7;
const NAL_AUD: u8 = 9;

/// Where one RTP stream goes, and how.
#[derive(Debug, Clone)]
pub struct Output {
    pub target: SocketAddr,
    pub payload_type: u8,
    pub ssrc: u32,
    pub key: MasterKey,
    /// The largest packet, SRTP's tag included.
    pub mtu: u16,
}

/// Cuts payloads into RTP packets, numbering them.
pub struct Packetizer {
    payload_type: u8,
    ssrc: u32,
    seq: u16,
    max_payload: usize,
}

impl Packetizer {
    pub fn new(payload_type: u8, ssrc: u32, mtu: u16) -> Self {
        Self {
            payload_type: payload_type & 0x7f,
            ssrc,
            seq: u16::from_be_bytes(crate::random::bytes::<2>()),
            // Room for the header and SRTP's tag, and never so little that nothing fits.
            max_payload: usize::from(mtu)
                .saturating_sub(HEADER_LEN + srtp::TAG_LEN)
                .max(64),
        }
    }

    /// One access unit's NAL units: each in a packet of its own, or in fragments (FU-A) when
    /// too big. The last packet carries the marker.
    pub fn h264(&mut self, nals: &[&[u8]], timestamp: u32) -> Vec<Vec<u8>> {
        let mut packets = Vec::new();
        for (i, nal) in nals.iter().enumerate() {
            let last_nal = i + 1 == nals.len();
            let Some((&header, body)) = nal.split_first() else {
                continue;
            };
            if nal.len() <= self.max_payload {
                packets.push(self.packet(nal, timestamp, last_nal));
                continue;
            }
            let indicator = (header & 0xe0) | FU_A;
            let chunks: Vec<&[u8]> = body.chunks(self.max_payload - 2).collect();
            for (j, chunk) in chunks.iter().enumerate() {
                let (start, end) = (j == 0, j + 1 == chunks.len());
                let fu_header = (u8::from(start) << 7) | (u8::from(end) << 6) | (header & 0x1f);
                let mut payload = Vec::with_capacity(chunk.len() + 2);
                payload.extend_from_slice(&[indicator, fu_header]);
                payload.extend_from_slice(chunk);
                packets.push(self.packet(&payload, timestamp, last_nal && end));
            }
        }
        packets
    }

    /// A packet holding `payload` whole, as an Opus frame goes.
    pub fn packet(&mut self, payload: &[u8], timestamp: u32, marker: bool) -> Vec<u8> {
        let mut p = Vec::with_capacity(HEADER_LEN + payload.len());
        p.push(0x80);
        p.push((u8::from(marker) << 7) | self.payload_type);
        p.extend_from_slice(&self.seq.to_be_bytes());
        p.extend_from_slice(&timestamp.to_be_bytes());
        p.extend_from_slice(&self.ssrc.to_be_bytes());
        p.extend_from_slice(payload);
        self.seq = self.seq.wrapping_add(1);
        p
    }
}

/// A sample's NAL units, without their length prefixes. A keyframe without its parameter sets
/// gets them from the track's configuration, so a viewer can start there; access unit
/// delimiters are left out.
pub fn h264_nals<'a>(sample: &'a [u8], avc: &'a Avc, keyframe: bool) -> Vec<&'a [u8]> {
    let mut nals = Vec::new();
    let mut at = 0;
    while at + avc.nal_length <= sample.len() {
        let len = sample[at..at + avc.nal_length]
            .iter()
            .fold(0usize, |n, b| (n << 8) | usize::from(*b));
        at += avc.nal_length;
        let Some(nal) = sample.get(at..at + len) else {
            break;
        };
        at += len;
        if nal.first().is_some_and(|h| h & 0x1f != NAL_AUD) {
            nals.push(nal);
        }
    }
    let has_sps = nals.iter().any(|n| n[0] & 0x1f == NAL_SPS);
    if keyframe && !has_sps {
        let sets = avc.sps.iter().chain(&avc.pps).map(Vec::as_slice);
        nals.splice(0..0, sets);
    }
    nals
}

/// Sends one RTP stream: packets, numbered and protected, and its sender reports.
pub struct Sender {
    socket: Arc<UdpSocket>,
    target: SocketAddr,
    packetizer: Packetizer,
    srtp: srtp::Sender,
    ssrc: u32,
    clock: u32,
    /// A random start for the RTP clock.
    offset: u32,
    packets: u32,
    octets: u32,
    /// The last timestamp sent, and when.
    last: Option<(u32, Instant)>,
}

impl Sender {
    pub fn new(socket: Arc<UdpSocket>, output: &Output, clock: u32) -> Self {
        let local = socket.local_addr().ok();
        Self {
            target: destination(local, output.target),
            socket,
            packetizer: Packetizer::new(output.payload_type, output.ssrc, output.mtu),
            srtp: srtp::Sender::new(&output.key),
            ssrc: output.ssrc,
            clock,
            offset: u32::from_be_bytes(crate::random::bytes::<4>()),
            packets: 0,
            octets: 0,
            last: None,
        }
    }

    /// The RTP timestamp `seconds` after the stream's start.
    pub fn timestamp(&self, seconds: f64) -> u32 {
        let ticks = (seconds.max(0.0) * f64::from(self.clock)).round() as u64;
        self.offset.wrapping_add(ticks as u32)
    }

    /// Sends an H.264 access unit.
    pub async fn h264(&mut self, nals: &[&[u8]], timestamp: u32) {
        let packets = self.packetizer.h264(nals, timestamp);
        for p in packets {
            self.send(&p).await;
        }
        self.last = Some((timestamp, Instant::now()));
    }

    /// Sends an Opus packet.
    pub async fn opus(&mut self, frame: &[u8], timestamp: u32) {
        let p = self.packetizer.packet(frame, timestamp, false);
        self.send(&p).await;
        self.last = Some((timestamp, Instant::now()));
    }

    /// Sends a sender report: now on the wall clock, the RTP clock at that moment, and what has
    /// been sent. Nothing before the first packet.
    pub async fn report(&mut self) {
        let Some((timestamp, at)) = self.last else {
            return;
        };
        let elapsed = at.elapsed().as_secs_f64() * f64::from(self.clock);
        let rtp_now = timestamp.wrapping_add(elapsed as u32);
        let since_1900 = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64()
            + 2_208_988_800.0;
        let seconds = since_1900 as u32;
        let fraction = ((since_1900.fract()) * 4_294_967_296.0) as u32;
        let mut r = vec![0x80, 200, 0, 6];
        for word in [
            self.ssrc,
            seconds,
            fraction,
            rtp_now,
            self.packets,
            self.octets,
        ] {
            r.extend_from_slice(&word.to_be_bytes());
        }
        let protected = self.srtp.protect_rtcp(&r);
        let _ = self.socket.send_to(&protected, self.target).await;
    }

    async fn send(&mut self, packet: &[u8]) {
        let protected = self.srtp.protect_rtp(packet);
        // A lost packet is no reason to stop: the viewer's RTCP says whether it is there.
        if self.socket.send_to(&protected, self.target).await.is_ok() {
            self.packets = self.packets.wrapping_add(1);
            self.octets = self
                .octets
                .wrapping_add(packet.len().saturating_sub(HEADER_LEN) as u32);
        }
    }
}

/// A live view's RTP: the video, and the audio if the controller set it up, from fragmented MP4.
pub struct Live {
    video: Sender,
    audio: Option<Sender>,
    tracks: Option<Tracks>,
    clock: Clock,
}

/// How long the catch-up at the start plays, as a share of the media it covers.
const CATCH_UP_SPEED: f64 = 0.1;

/// Maps the media's times to the RTP clock and to when to send, with a catch-up at the start.
///
/// A stream passed through from the prebuffer starts at its newest keyframe, which can be a
/// second old. The first `catch_up` of media is sent ten times as fast, its timestamps squeezed
/// to match, so the viewer plays it as a quick skip forward and is then live, not behind.
struct Clock {
    catch_up: f64,
    /// The first sample's time, in seconds, and when it was sent.
    origin: Option<(f64, Instant)>,
}

impl Clock {
    /// The RTP time, in seconds from the start, for media `seconds` into the stream, and how
    /// long after the start to send it, if it is waiting.
    fn map(&mut self, seconds: f64) -> (f64, Option<std::time::Duration>) {
        let (origin, started) = *self.origin.get_or_insert((seconds, Instant::now()));
        let rel = (seconds - origin).max(0.0);
        if rel >= self.catch_up {
            return (rel - self.catch_up * (1.0 - CATCH_UP_SPEED), None);
        }
        let squeezed = rel * CATCH_UP_SPEED;
        let due = std::time::Duration::from_secs_f64(squeezed);
        (squeezed, Some(due.saturating_sub(started.elapsed())))
    }
}

/// The tracks of the MP4 being sent.
struct Tracks {
    init: Init,
    video: (u32, u32, Avc),
    /// The id and timescale of an Opus track.
    audio: Option<(u32, u32)>,
}

impl Live {
    /// `catch_up`: how much of the start is already old, to be sent quickly; zero for a
    /// transcoded stream, which ffmpeg starts at now.
    pub fn new(
        socket: Arc<UdpSocket>,
        video: &Output,
        audio: Option<&Output>,
        catch_up: std::time::Duration,
    ) -> Self {
        Self {
            video: Sender::new(socket.clone(), video, VIDEO_CLOCK),
            audio: audio.map(|a| Sender::new(socket, a, OPUS_CLOCK)),
            tracks: None,
            clock: Clock {
                catch_up: catch_up.as_secs_f64(),
                origin: None,
            },
        }
    }

    /// Takes the init segment, which says which tracks to send. Fails without H.264 video.
    pub fn init(&mut self, init: &[u8]) -> Result<(), Unsendable> {
        let init = Init::parse(init);
        let video = init
            .video()
            .and_then(|t| match &t.codec {
                Codec::H264(avc) => Some((t.id, t.timescale, avc.clone())),
                _ => None,
            })
            .ok_or(Unsendable::NoH264)?;
        let audio = init
            .audio()
            .filter(|t| t.codec == Codec::Opus)
            .map(|t| (t.id, t.timescale));
        self.tracks = Some(Tracks { init, video, audio });
        Ok(())
    }

    /// Sends a fragment's samples, each at its presentation time.
    pub async fn fragment(&mut self, fragment: &[u8]) {
        let Some(tracks) = &self.tracks else {
            return;
        };
        for sample in mp4::samples(fragment, &tracks.init) {
            let timescale = if sample.track == tracks.video.0 {
                tracks.video.1
            } else if let Some((id, timescale)) = tracks.audio
                && sample.track == id
                && self.audio.is_some()
            {
                timescale
            } else {
                continue;
            };
            let seconds = sample.presentation_time() as f64 / f64::from(timescale.max(1));
            let (rtp_seconds, wait) = self.clock.map(seconds);
            if let Some(wait) = wait.filter(|w| !w.is_zero()) {
                tokio::time::sleep(wait).await;
            }
            if sample.track == tracks.video.0 {
                let nals = h264_nals(sample.data, &tracks.video.2, sample.keyframe);
                let timestamp = self.video.timestamp(rtp_seconds);
                self.video.h264(&nals, timestamp).await;
            } else if let Some(audio) = &mut self.audio {
                let timestamp = audio.timestamp(rtp_seconds);
                audio.opus(sample.data, timestamp).await;
            }
        }
    }

    /// Sends each stream's sender report.
    pub async fn report(&mut self) {
        self.video.report().await;
        if let Some(audio) = &mut self.audio {
            audio.report().await;
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum Unsendable {
    #[error("the stream has no H.264 video")]
    NoH264,
}

/// `target`, as a socket bound to `local` can reach it: an IPv4 address is mapped for a
/// dual-stack IPv6 socket, and unmapped for an IPv4 one.
fn destination(local: Option<SocketAddr>, target: SocketAddr) -> SocketAddr {
    match (local, target) {
        (Some(SocketAddr::V6(_)), SocketAddr::V4(v4)) => {
            SocketAddr::new(v4.ip().to_ipv6_mapped().into(), v4.port())
        }
        (Some(SocketAddr::V4(_)), SocketAddr::V6(v6)) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(v4.into(), v6.port()),
            None => target,
        },
        _ => target,
    }
}

#[cfg(test)]
mod tests {
    use googletest::prelude::*;

    use super::*;

    fn avc() -> Avc {
        Avc {
            nal_length: 4,
            sps: vec![vec![0x67, 1, 2]],
            pps: vec![vec![0x68, 3]],
        }
    }

    fn with_lengths(nals: &[&[u8]]) -> Vec<u8> {
        nals.iter()
            .flat_map(|n| [(n.len() as u32).to_be_bytes().to_vec(), n.to_vec()].concat())
            .collect()
    }

    #[gtest]
    fn gives_a_keyframe_its_parameter_sets() {
        let idr: &[u8] = &[0x65, 9, 9];
        let aud: &[u8] = &[0x09, 0xf0];
        let sample = with_lengths(&[aud, idr]);
        let avc = avc();
        expect_that!(
            h264_nals(&sample, &avc, true),
            elements_are![
                eq(&[0x67u8, 1, 2].as_slice()),
                eq(&[0x68u8, 3].as_slice()),
                eq(&idr)
            ]
        );
        let delta: &[u8] = &[0x41, 7];
        expect_that!(
            h264_nals(&with_lengths(&[delta]), &avc, false),
            elements_are![eq(&delta)]
        );
        let own_sps: &[u8] = &[0x67, 5];
        expect_that!(
            h264_nals(&with_lengths(&[own_sps, idr]), &avc, true),
            elements_are![eq(&own_sps), eq(&idr)],
            "a camera's own parameter sets are kept, not doubled"
        );
    }

    #[gtest]
    fn fragments_big_nal_units_and_marks_the_end() {
        let mut p = Packetizer::new(99, 7, 100);
        let small: &[u8] = &[0x67, 1, 2];
        let big: Vec<u8> = [vec![0x65], vec![0xab; 200]].concat();
        let packets = p.h264(&[small, &big], 1234);
        // 100 - 12 - 10 = 78 bytes of payload; FU-A keeps 2, so 76 of the 200.
        expect_that!(packets.len(), eq(1 + 3));
        expect_that!(packets[0][12..].to_vec(), eq(small.to_vec()));
        expect_that!(packets[1][12], eq(0x60 | FU_A), "NRI kept, type FU-A");
        expect_that!(packets[1][13], eq(0x80 | 5), "start bit, IDR");
        expect_that!(packets[2][13], eq(5));
        expect_that!(packets[3][13], eq(0x40 | 5), "end bit");
        let rebuilt: Vec<u8> = packets[1..].iter().flat_map(|p| p[14..].to_vec()).collect();
        expect_that!(rebuilt, eq(big[1..].to_vec()));
        let markers: Vec<bool> = packets.iter().map(|p| p[1] & 0x80 != 0).collect();
        expect_that!(
            markers,
            elements_are![eq(&false), eq(&false), eq(&false), eq(&true)]
        );
        let seqs: Vec<u16> = packets
            .iter()
            .map(|p| u16::from_be_bytes([p[2], p[3]]))
            .collect();
        expect_true!(
            seqs.windows(2).all(|w| w[1] == w[0].wrapping_add(1)),
            "consecutive sequence numbers: {seqs:?}"
        );
        expect_true!(
            packets.iter().all(|p| p.len() + srtp::TAG_LEN <= 100),
            "every packet fits the MTU with its tag"
        );
        expect_that!(
            packets[0][4..8].to_vec(),
            eq(1234u32.to_be_bytes().to_vec())
        );
        expect_that!(packets[0][8..12].to_vec(), eq(7u32.to_be_bytes().to_vec()));
        expect_that!(packets[0][1] & 0x7f, eq(99));
    }

    #[gtest]
    #[tokio::test(start_paused = true)]
    async fn squeezes_the_catch_up_then_runs_at_real_time() {
        let mut clock = Clock {
            catch_up: 1.0,
            origin: None,
        };
        let (start, wait) = clock.map(100.0);
        expect_that!(start, eq(0.0));
        expect_that!(wait, some(eq(std::time::Duration::ZERO)));
        let (half, wait) = clock.map(100.5);
        expect_that!(
            half,
            near(0.05, 1e-9),
            "half the catch-up, at ten times speed"
        );
        expect_that!(wait, some(eq(std::time::Duration::from_millis(50))));
        let (live, wait) = clock.map(101.0);
        expect_that!(
            live,
            near(0.1, 1e-9),
            "the catch-up took a tenth of its length"
        );
        expect_that!(wait, none(), "live media goes at once");
        let (later, _) = clock.map(102.0);
        expect_that!(later - live, near(1.0, 1e-9), "then a second is a second");
    }

    #[gtest]
    fn maps_ipv4_for_a_dual_stack_socket() {
        let v4: SocketAddr = "10.0.0.9:5000".parse().unwrap_or_else(|_| unreachable!());
        let any6: SocketAddr = "[::]:51900".parse().unwrap_or_else(|_| unreachable!());
        let any4: SocketAddr = "0.0.0.0:51900".parse().unwrap_or_else(|_| unreachable!());
        let mapped: SocketAddr = "[::ffff:10.0.0.9]:5000"
            .parse()
            .unwrap_or_else(|_| unreachable!());
        expect_that!(destination(Some(any6), v4), eq(mapped));
        expect_that!(destination(Some(any4), mapped), eq(v4));
        expect_that!(destination(Some(any4), v4), eq(v4));
    }
}
