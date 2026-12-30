//! Apple-defined service and characteristic types, in HAP's short form.

pub mod service {
    pub const ACCESSORY_INFORMATION: &str = "3E";
    pub const PROTOCOL_INFORMATION: &str = "A2";
    pub const MOTION_SENSOR: &str = "85";
    pub const CAMERA_RTP_STREAM_MANAGEMENT: &str = "110";
    pub const MICROPHONE: &str = "112";
    pub const DATA_STREAM_TRANSPORT_MANAGEMENT: &str = "129";
    pub const CAMERA_RECORDING_MANAGEMENT: &str = "204";
    pub const CAMERA_OPERATING_MODE: &str = "21A";
}

pub mod characteristic {
    pub const IDENTIFY: &str = "14";
    pub const MANUFACTURER: &str = "20";
    pub const MODEL: &str = "21";
    pub const NAME: &str = "23";
    pub const SERIAL_NUMBER: &str = "30";
    pub const VERSION: &str = "37";
    pub const FIRMWARE_REVISION: &str = "52";
    pub const MOTION_DETECTED: &str = "22";
    pub const STATUS_ACTIVE: &str = "75";
    pub const MUTE: &str = "11A";
    pub const ACTIVE: &str = "B0";
    pub const STREAMING_STATUS: &str = "120";
    pub const SUPPORTED_VIDEO_STREAM_CONFIGURATION: &str = "114";
    pub const SUPPORTED_AUDIO_STREAM_CONFIGURATION: &str = "115";
    pub const SUPPORTED_RTP_CONFIGURATION: &str = "116";
    pub const SELECTED_RTP_STREAM_CONFIGURATION: &str = "117";
    pub const SETUP_ENDPOINTS: &str = "118";
    pub const SUPPORTED_DATA_STREAM_TRANSPORT_CONFIGURATION: &str = "130";
    pub const SETUP_DATA_STREAM_TRANSPORT: &str = "131";
    pub const SUPPORTED_CAMERA_RECORDING_CONFIGURATION: &str = "205";
    pub const SUPPORTED_VIDEO_RECORDING_CONFIGURATION: &str = "206";
    pub const SUPPORTED_AUDIO_RECORDING_CONFIGURATION: &str = "207";
    pub const SELECTED_CAMERA_RECORDING_CONFIGURATION: &str = "209";
    pub const HOMEKIT_CAMERA_ACTIVE: &str = "21B";
    pub const EVENT_SNAPSHOTS_ACTIVE: &str = "223";
    pub const PERIODIC_SNAPSHOTS_ACTIVE: &str = "225";
    pub const RECORDING_AUDIO_ACTIVE: &str = "226";
}
