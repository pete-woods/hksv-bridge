//! ONVIF events over a pull-point subscription (Profile S/T), and reading motion out of them.

use std::time::Duration;

use super::{Client, Error, Result};
use crate::motion::Topics;
use crate::xml::{self, Element};

/// How long a subscription lasts before it must be renewed.
const LIFETIME: Duration = Duration::from_secs(120);

/// One notification from the camera.
#[derive(Debug, Clone, PartialEq)]
pub struct Notification {
    /// The topic without its namespace prefix, e.g. `RuleEngine/CellMotionDetector/Motion`.
    pub topic: String,
    /// `Initialized` (the current state, sent on subscribe), `Changed` or `Deleted`.
    pub operation: Option<String>,
    pub source: Vec<(String, String)>,
    pub data: Vec<(String, String)>,
}

impl Notification {
    pub fn data(&self, name: &str) -> Option<&str> {
        self.data
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// What this notification says about motion, if its topic is one of `topics`.
    ///
    /// The state comes from the standard items, `IsMotion` (`CellMotionDetector`), `State`
    /// (`MotionAlarm`, and vendors' detections) and `IsInside` (`FieldDetector`), or from the one
    /// boolean a vendor's topic carries. A change with no boolean at all, such as
    /// `LineDetector/Crossed` with its `ObjectId`, is a moment of motion.
    pub fn motion(&self, topics: &Topics) -> Option<Activity> {
        if !topics.matches(&self.topic) {
            return None;
        }
        let state = ["IsMotion", "State", "IsInside", "Motion", "motion", "state"]
            .iter()
            .find_map(|key| self.data(key))
            .map(parse_bool);
        let state = match state {
            Some(parsed) => parsed,
            None => {
                // Only words: a vendor's numbers, such as an object's id, are not states.
                let word = |v: &String| match v.to_ascii_lowercase().as_str() {
                    "true" => Some(true),
                    "false" => Some(false),
                    _ => None,
                };
                let mut bools = self.data.iter().filter_map(|(_, v)| word(v));
                match (bools.next(), bools.next()) {
                    (Some(b), None) => Some(b),
                    (None, None) if self.operation.as_deref() != Some("Initialized") => {
                        return Some(Activity::Moment);
                    }
                    _ => None,
                }
            }
        };
        state.map(|on| {
            if on {
                Activity::Started
            } else {
                Activity::Ended
            }
        })
    }
}

/// What a notification says about motion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Activity {
    Started,
    Ended,
    /// Something happened, with no start or end of its own.
    Moment,
}

/// A pull-point subscription.
pub struct Subscription<'a> {
    client: &'a Client,
    address: String,
    renewed: tokio::time::Instant,
}

impl Client {
    pub async fn subscribe(&self) -> Result<Subscription<'_>> {
        let body = format!(
            "<CreatePullPointSubscription xmlns=\"http://www.onvif.org/ver10/events/wsdl\"><InitialTerminationTime>PT{}S</InitialTerminationTime></CreatePullPointSubscription>",
            LIFETIME.as_secs()
        );
        let resp = self.call(&self.events_url, &body).await?;
        let address = resp
            .find("SubscriptionReference")
            .and_then(|r| r.child("Address"))
            .map(|a| a.text.clone())
            .filter(|a| !a.is_empty())
            .ok_or(Error::Missing {
                url: crate::redact::url(&self.events_url),
                what: "SubscriptionReference",
            })?;
        Ok(Subscription {
            client: self,
            address: super::local(&self.device_url, &address),
            renewed: tokio::time::Instant::now(),
        })
    }
}

impl Subscription<'_> {
    /// Waits up to `timeout` for notifications, renewing the subscription first if it is half
    /// way to expiring.
    pub async fn pull(&mut self, timeout: Duration) -> Result<Vec<Notification>> {
        if self.renewed.elapsed() > LIFETIME / 2 {
            self.renew().await?;
        }
        let body = format!(
            "<PullMessages xmlns=\"http://www.onvif.org/ver10/events/wsdl\"><Timeout>PT{}S</Timeout><MessageLimit>32</MessageLimit></PullMessages>",
            timeout.as_secs().max(1)
        );
        let resp = self.client.call(&self.address, &body).await?;
        Ok(resp
            .find_all("NotificationMessage")
            .into_iter()
            .filter_map(notification)
            .collect())
    }

    async fn renew(&mut self) -> Result<()> {
        let body = format!(
            "<Renew xmlns=\"http://docs.oasis-open.org/wsn/b-2\"><TerminationTime>PT{}S</TerminationTime></Renew>",
            LIFETIME.as_secs()
        );
        self.client.call(&self.address, &body).await?;
        self.renewed = tokio::time::Instant::now();
        Ok(())
    }

    /// Ends the subscription, so the camera can free it at once rather than when it expires.
    pub async fn unsubscribe(self) {
        let body = "<Unsubscribe xmlns=\"http://docs.oasis-open.org/wsn/b-2\"/>";
        if let Err(e) = self.client.call(&self.address, body).await {
            tracing::debug!(error = %e, "unsubscribe failed");
        }
    }
}

fn notification(msg: &Element) -> Option<Notification> {
    let topic = msg.child("Topic")?.text.clone();
    let topic = topic
        .split_once(':')
        .map_or(topic.as_str(), |(_, t)| t)
        .to_string();
    let message = msg
        .path(&["Message", "Message"])
        .or_else(|| msg.child("Message"))?;
    let items = |section: &str| -> Vec<(String, String)> {
        message
            .child(section)
            .map(|s| {
                s.children_named("SimpleItem")
                    .filter_map(|i| {
                        Some((i.attr("Name")?.to_string(), i.attr("Value")?.to_string()))
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    Some(Notification {
        topic,
        operation: message.attr("PropertyOperation").map(str::to_string),
        source: items("Source"),
        data: items("Data"),
    })
}

fn parse_bool(v: &str) -> Option<bool> {
    match v.to_ascii_lowercase().as_str() {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

/// Parses a `PullMessagesResponse` body, for tests of other modules.
pub fn parse_pull_response(body: &str) -> std::result::Result<Vec<Notification>, xml::Error> {
    let doc = Element::parse(body)?;
    Ok(doc
        .find_all("NotificationMessage")
        .into_iter()
        .filter_map(notification)
        .collect())
}

#[cfg(test)]
mod tests {
    use googletest::Result;
    use googletest::prelude::*;

    use super::*;

    /// Two notifications as the Hikvision DS-2CD2342WD-I sends them.
    const HIKVISION: &str = r#"<env:Envelope xmlns:env="e" xmlns:wsnt="w" xmlns:tt="t" xmlns:tns1="n">
      <env:Body><tev:PullMessagesResponse xmlns:tev="v">
        <wsnt:NotificationMessage>
          <wsnt:Topic Dialect="http://www.onvif.org/ver10/tev/topicExpression/ConcreteSet">tns1:RuleEngine/CellMotionDetector/Motion</wsnt:Topic>
          <wsnt:Message><tt:Message UtcTime="2026-12-30T11:40:09Z" PropertyOperation="Changed">
            <tt:Source><tt:SimpleItem Name="VideoSourceConfigurationToken" Value="VideoSourceToken"/>
              <tt:SimpleItem Name="Rule" Value="MyMotionDetectorRule"/></tt:Source>
            <tt:Data><tt:SimpleItem Name="IsMotion" Value="true"/></tt:Data>
          </tt:Message></wsnt:Message>
        </wsnt:NotificationMessage>
        <wsnt:NotificationMessage>
          <wsnt:Topic Dialect="d">tns1:VideoSource/MotionAlarm</wsnt:Topic>
          <wsnt:Message><tt:Message PropertyOperation="Initialized">
            <tt:Source><tt:SimpleItem Name="Source" Value="VideoSource_1"/></tt:Source>
            <tt:Data><tt:SimpleItem Name="State" Value="false"/></tt:Data>
          </tt:Message></wsnt:Message>
        </wsnt:NotificationMessage>
        <wsnt:NotificationMessage>
          <wsnt:Topic Dialect="d">tns1:RuleEngine/TamperDetector/Tamper</wsnt:Topic>
          <wsnt:Message><tt:Message PropertyOperation="Changed">
            <tt:Data><tt:SimpleItem Name="IsTamper" Value="true"/></tt:Data>
          </tt:Message></wsnt:Message>
        </wsnt:NotificationMessage>
      </tev:PullMessagesResponse></env:Body></env:Envelope>"#;

    #[gtest]
    fn reads_hikvision_motion() -> Result<()> {
        let got = parse_pull_response(HIKVISION).or_fail()?;

        assert_that!(got, len(eq(3)));
        expect_that!(got[0].topic, eq("RuleEngine/CellMotionDetector/Motion"));
        expect_that!(got[0].operation.as_deref(), some(eq("Changed")));
        let topics = Topics::default();
        expect_that!(got[0].motion(&topics), some(eq(Activity::Started)));
        expect_that!(got[1].topic, eq("VideoSource/MotionAlarm"));
        expect_that!(got[1].motion(&topics), some(eq(Activity::Ended)));
        expect_that!(got[2].motion(&topics), none(), "tamper is not motion");
        Ok(())
    }

    #[gtest]
    fn reads_smart_detections() -> Result<()> {
        let message = |topic: &str, operation: &str, items: &str| {
            format!(
                r#"<wsnt:NotificationMessage><wsnt:Topic Dialect="d">tns1:{topic}</wsnt:Topic><wsnt:Message><tt:Message PropertyOperation="{operation}"><tt:Source><tt:SimpleItem Name="Rule" Value="R"/></tt:Source><tt:Data>{items}</tt:Data></tt:Message></wsnt:Message></wsnt:NotificationMessage>"#
            )
        };
        let body = [
            message(
                "RuleEngine/FieldDetector/ObjectsInside",
                "Changed",
                r#"<tt:SimpleItem Name="IsInside" Value="true"/>"#,
            ),
            message(
                "RuleEngine/LineDetector/Crossed",
                "Changed",
                r#"<tt:SimpleItem Name="ObjectId" Value="12"/>"#,
            ),
            message(
                "RuleEngine/MyRuleDetector/PeopleDetect",
                "Changed",
                r#"<tt:SimpleItem Name="State" Value="false"/>"#,
            ),
            message(
                "RuleEngine/LineDetector/Crossed",
                "Initialized",
                r#"<tt:SimpleItem Name="ObjectId" Value="0"/>"#,
            ),
        ]
        .concat();
        let got = parse_pull_response(&format!(
            r#"<env:Envelope xmlns:env="e" xmlns:wsnt="w" xmlns:tt="t" xmlns:tns1="n"><env:Body><tev:PullMessagesResponse xmlns:tev="v">{body}</tev:PullMessagesResponse></env:Body></env:Envelope>"#
        ))
        .or_fail()?;
        let topics = Topics::default();
        let activity: Vec<_> = got.iter().map(|n| n.motion(&topics)).collect();
        expect_that!(
            activity,
            elements_are![
                some(eq(Activity::Started)),
                some(eq(Activity::Moment)),
                some(eq(Activity::Ended)),
                none()
            ],
            "intrusion, a line crossed, people gone, and a crossing's state on subscribe"
        );
        Ok(())
    }
}
