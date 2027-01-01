//! Media: ffmpeg processes that read and transcode the camera's streams, fragmented MP4, and
//! the RTP and SRTP that carry live view.

pub mod ffmpeg;
pub mod mp4;
pub mod rtp;
pub mod srtp;
