//! Acceptance tests: the real binary against fakes. See AGENTS.md.

// Helpers are shared by every test module, and not all of them use every helper.
#[allow(dead_code)]
mod support;

mod live;
mod motion;
mod onvif;
mod pairing;
mod recording;
mod snapshot;
mod startup;
