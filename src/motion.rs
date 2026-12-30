//! Turns a camera's motion events into the `MotionDetected` state HomeKit sees.
//!
//! A camera may report motion on several topics at once; it is moving while any of them is
//! active. Motion stays on for the hold time after the last one goes inactive, so a person
//! pausing in frame does not end a recording.

use std::collections::BTreeMap;
use std::time::Duration;

use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// Which events count as motion: those whose topic, or DVRIP event name, contains one of these
/// words, ignoring case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Topics(Vec<String>);

impl Topics {
    /// Motion, and the smart detections cameras report beside it: people, vehicles and animals
    /// (Reolink's `PeopleDetect`, Xiongmai's `HumanDetect`), intrusion (`FieldDetector/
    /// ObjectsInside`) and line crossing (`LineDetector/Crossed`).
    pub const DEFAULT: [&str; 10] = [
        "motion",
        "people",
        "person",
        "human",
        "vehicle",
        "animal",
        "dogcat",
        "objectsinside",
        "intrusion",
        "crossed",
    ];

    pub fn new(words: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self(
            words
                .into_iter()
                .map(|w| w.into().to_ascii_lowercase())
                .collect(),
        )
    }

    pub fn matches(&self, topic: &str) -> bool {
        let topic = topic.to_ascii_lowercase();
        self.0.iter().any(|w| topic.contains(w.as_str()))
    }
}

impl Default for Topics {
    fn default() -> Self {
        Self::new(Self::DEFAULT)
    }
}

/// Reports motion events. Cheap to clone.
#[derive(Clone)]
pub struct Reporter {
    tx: mpsc::UnboundedSender<(String, bool)>,
}

impl Reporter {
    /// Reports that `topic` is (or is no longer) detecting motion.
    pub fn report(&self, topic: &str, active: bool) {
        let _ = self.tx.send((topic.to_string(), active));
    }

    /// Reports a moment of motion on `topic`, such as a line crossed, which has no end of its
    /// own: it ends after the hold time.
    pub fn pulse(&self, topic: &str) {
        self.report(topic, true);
        self.report(topic, false);
    }
}

/// Starts tracking motion for camera `id`. Returns the reporter for events and a receiver of the
/// held motion state. The tracker stops when `shutdown` is cancelled.
pub fn track(
    id: &str,
    hold: Duration,
    shutdown: CancellationToken,
) -> (Reporter, watch::Receiver<bool>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let (state_tx, state_rx) = watch::channel(false);
    tokio::spawn(run(id.to_string(), hold, rx, state_tx, shutdown));
    (Reporter { tx }, state_rx)
}

async fn run(
    id: String,
    hold: Duration,
    mut rx: mpsc::UnboundedReceiver<(String, bool)>,
    state: watch::Sender<bool>,
    shutdown: CancellationToken,
) {
    let mut topics: BTreeMap<String, bool> = BTreeMap::new();
    let mut off_at: Option<Instant> = None;
    loop {
        let timer = async {
            match off_at {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = shutdown.cancelled() => return,
            () = timer => {
                off_at = None;
                if state.send_replace(false) {
                    tracing::info!(camera = %id, "motion cleared");
                }
            }
            event = rx.recv() => {
                let Some((topic, active)) = event else { return };
                topics.insert(topic, active);
                if topics.values().any(|a| *a) {
                    off_at = None;
                    if !state.send_replace(true) {
                        tracing::info!(camera = %id, "motion detected");
                    }
                } else if *state.borrow() && off_at.is_none() {
                    off_at = Some(Instant::now() + hold);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use googletest::prelude::*;

    use super::*;

    #[gtest]
    #[tokio::test(start_paused = true)]
    async fn holds_motion_after_the_last_topic_clears() {
        let shutdown = CancellationToken::new();
        let (reporter, mut state) = track("cam", Duration::from_secs(10), shutdown.clone());

        reporter.report("a", true);
        reporter.report("b", true);
        let _ = state.changed().await;
        expect_that!(*state.borrow(), eq(true));

        reporter.report("a", false);
        tokio::time::sleep(Duration::from_secs(30)).await;
        expect_that!(*state.borrow(), eq(true), "b is still active");

        reporter.report("b", false);
        tokio::time::sleep(Duration::from_secs(9)).await;
        expect_that!(*state.borrow(), eq(true), "within the hold time");

        tokio::time::sleep(Duration::from_secs(2)).await;
        expect_that!(*state.borrow(), eq(false), "after the hold time");

        shutdown.cancel();
    }

    #[gtest]
    fn matches_motion_and_smart_detections() {
        let topics = Topics::default();
        for topic in [
            "RuleEngine/CellMotionDetector/Motion",
            "VideoSource/MotionAlarm",
            "RuleEngine/FieldDetector/ObjectsInside",
            "RuleEngine/LineDetector/Crossed",
            "RuleEngine/MyRuleDetector/PeopleDetect",
            "RuleEngine/MyRuleDetector/VehicleDetect",
            "VideoMotion",
            "appEventHumanDetectAlarm",
        ] {
            expect_true!(topics.matches(topic), "{topic}");
        }
        for topic in [
            "RuleEngine/TamperDetector/Tamper",
            "RuleEngine/MyRuleDetector/Visitor",
            "VideoBlind",
            "Device/Trigger/DigitalInput",
        ] {
            expect_false!(topics.matches(topic), "{topic}");
        }
        let people = Topics::new(["PeopleDetect"]);
        expect_true!(people.matches("RuleEngine/MyRuleDetector/PeopleDetect"));
        expect_false!(
            people.matches("RuleEngine/CellMotionDetector/Motion"),
            "a list of its own replaces the default"
        );
    }

    #[gtest]
    #[tokio::test(start_paused = true)]
    async fn ends_a_pulse_after_the_hold_time() {
        let shutdown = CancellationToken::new();
        let (reporter, mut state) = track("cam", Duration::from_secs(10), shutdown.clone());

        reporter.pulse("RuleEngine/LineDetector/Crossed");
        let _ = state.changed().await;
        expect_that!(*state.borrow(), eq(true));
        tokio::time::sleep(Duration::from_secs(9)).await;
        expect_that!(*state.borrow(), eq(true), "within the hold time");
        tokio::time::sleep(Duration::from_secs(2)).await;
        expect_that!(*state.borrow(), eq(false), "after the hold time");
        shutdown.cancel();
    }

    #[gtest]
    #[tokio::test(start_paused = true)]
    async fn motion_within_the_hold_keeps_it_on() {
        let shutdown = CancellationToken::new();
        let (reporter, state) = track("cam", Duration::from_secs(10), shutdown.clone());

        reporter.report("a", true);
        tokio::time::sleep(Duration::from_millis(1)).await;
        reporter.report("a", false);
        tokio::time::sleep(Duration::from_secs(8)).await;
        reporter.report("a", true);
        tokio::time::sleep(Duration::from_secs(5)).await;

        expect_that!(*state.borrow(), eq(true));
        shutdown.cancel();
    }
}
