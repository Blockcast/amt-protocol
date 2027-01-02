//! Silence watch: a live flow that goes quiet is probed within seconds instead of
//! waiting for the relay's Query interval (100 to 115 s). Same rules and numbers as
//! go-amt `silence.go` (go-amt#262), so one document describes every gateway.
//!
//! Sans-I/O: the caller passes `now_ms` and reads [`SilenceWatch::deadline`].

/// A flow that has had data may be quiet this long before a Request is sent.
pub const SILENCE_LIMIT_MS: u64 = 2_000;
/// The relay has this long after that Request to answer with a Query.
pub const SILENCE_ANSWER_MS: u64 = 3_000;
/// The same Request is sent once more this long after the first.
pub const SILENCE_RESEND_MS: u64 = 1_000;
/// Spreads the give-up so gateways that lose one relay do not send their
/// Discoveries in the same instant. It only shortens the wait.
pub const SILENCE_JITTER_MS: u64 = 1_000;
/// A step this much later than its deadline means the caller was not running
/// (phone in the background, stalled tab, reader that did not read): the relay's
/// answers lay unread, so the silence says nothing about it.
// Limit: a host whose ticks are always >= this late never probes a dead relay.
pub const SILENCE_AWAY_MS: u64 = 1_000;
/// Silence reconnects to one relay within [`SILENCE_DEAD_WINDOW_MS`] after which
/// another relay is wanted. Data does not reset the count.
pub const SILENCE_DEAD_RECONNECTS: usize = 3;
pub const SILENCE_DEAD_WINDOW_MS: u64 = 600_000;
/// Never before the resend, or the second Request would have no chance.
const MIN_GIVE_UP_MS: u64 = SILENCE_RESEND_MS + 250;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SilenceAction {
    None,
    /// Send a new Request.
    Request,
    /// Send the same Request again.
    Resend,
    /// The relay is dead: discover again.
    Reconnect,
}

#[derive(Debug, Clone, Copy)]
struct Probe {
    at: u64,
    resent: bool,
    give_up_ms: u64,
    answered: bool,
}

#[derive(Debug, Default)]
pub struct SilenceWatch {
    /// Data has come since the watch began or the last reconnect.
    armed: bool,
    last_data_ms: u64,
    /// Silence before this does not count.
    held_at_ms: u64,
    probe: Option<Probe>,
}

impl SilenceWatch {
    pub fn on_data(&mut self, now_ms: u64) {
        self.armed = true;
        self.last_data_ms = now_ms;
        self.probe = None;
    }

    /// A probe Request is out and no Query has answered it yet.
    pub fn probing(&self) -> bool {
        matches!(&self.probe, Some(p) if !p.answered)
    }

    /// A Query came: the relay lives and only the source is quiet.
    pub fn on_answer(&mut self) {
        if let Some(p) = &mut self.probe {
            p.answered = true;
        }
    }

    /// Takes back a Request that could not be sent: no clock runs for it.
    pub fn unsent(&mut self) {
        self.probe = None;
    }

    /// Start the silence anew at `now_ms`, without a Request for it.
    pub fn hold(&mut self, now_ms: u64) {
        self.held_at_ms = now_ms;
        self.probe = None;
    }

    /// End the watch until data comes again.
    pub fn disarm(&mut self) {
        self.armed = false;
        self.probe = None;
    }

    /// When [`step`](Self::step) next has something to do; `None` when it has not.
    pub fn deadline(&self) -> Option<u64> {
        if !self.armed {
            return None;
        }
        match self.probe {
            None => Some(self.last_data_ms.max(self.held_at_ms) + SILENCE_LIMIT_MS),
            Some(p) if p.answered => None,
            Some(p) => Some(if p.resent {
                p.at + p.give_up_ms
            } else {
                p.at + SILENCE_RESEND_MS.min(p.give_up_ms)
            }),
        }
    }

    /// `jitter_ms` is a random number below [`SILENCE_JITTER_MS`], used when a
    /// Request starts a probe.
    pub fn step(&mut self, now_ms: u64, jitter_ms: u64) -> SilenceAction {
        let Some(due) = self.deadline() else {
            return SilenceAction::None;
        };
        if now_ms < due {
            return SilenceAction::None;
        }
        if now_ms >= due + SILENCE_AWAY_MS {
            self.hold(now_ms);
            return SilenceAction::None;
        }
        match &mut self.probe {
            None => {
                self.probe = Some(Probe {
                    at: now_ms,
                    resent: false,
                    give_up_ms: SILENCE_ANSWER_MS
                        .saturating_sub(jitter_ms)
                        .max(MIN_GIVE_UP_MS),
                    answered: false,
                });
                SilenceAction::Request
            }
            Some(p) if !p.resent && now_ms < p.at + p.give_up_ms => {
                p.resent = true;
                SilenceAction::Resend
            }
            Some(_) => {
                self.disarm();
                SilenceAction::Reconnect
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quiet_flow_is_probed_resent_then_given_up() {
        let mut w = SilenceWatch::default();
        assert_eq!(w.step(10_000, 0), SilenceAction::None, "never had data");
        w.on_data(0);
        assert_eq!(w.step(1_999, 0), SilenceAction::None);
        assert_eq!(w.step(2_000, 0), SilenceAction::Request);
        assert_eq!(w.step(2_999, 0), SilenceAction::None);
        assert_eq!(w.step(3_000, 0), SilenceAction::Resend);
        assert_eq!(w.step(4_999, 0), SilenceAction::None);
        assert_eq!(w.step(5_000, 0), SilenceAction::Reconnect);
        assert_eq!(w.step(9_000, 0), SilenceAction::None, "disarmed until data");
    }

    #[test]
    fn jitter_only_shortens_the_wait_and_never_beats_the_resend() {
        let mut w = SilenceWatch::default();
        w.on_data(0);
        w.step(2_000, 999);
        assert_eq!(w.step(3_000, 0), SilenceAction::Resend);
        assert_eq!(w.step(4_001, 0), SilenceAction::Reconnect); // 2000 + (3000 - 999)
        let mut w = SilenceWatch::default();
        w.on_data(0);
        w.step(2_000, 5_000);
        assert_eq!(w.step(3_000, 0), SilenceAction::Resend);
        assert_eq!(w.step(3_250, 0), SilenceAction::Reconnect);
    }

    #[test]
    fn an_answer_means_only_the_source_is_quiet() {
        let mut w = SilenceWatch::default();
        w.on_data(0);
        assert_eq!(w.step(2_000, 0), SilenceAction::Request);
        assert!(
            w.probing(),
            "unanswered probe suppresses the RFC retransmission"
        );
        w.on_answer();
        assert!(!w.probing(), "an answered probe must not");
        assert_eq!(w.step(60_000, 0), SilenceAction::None);
        w.on_data(60_000);
        assert_eq!(w.step(62_000, 0), SilenceAction::Request, "data re-arms");
    }

    #[test]
    fn a_late_step_means_the_caller_was_away() {
        let mut w = SilenceWatch::default();
        w.on_data(0);
        assert_eq!(w.step(12_000, 0), SilenceAction::None, "stalled 10 s");
        assert_eq!(w.step(13_999, 0), SilenceAction::None);
        assert_eq!(
            w.step(14_000, 0),
            SilenceAction::Request,
            "silence counts anew"
        );
        // away between Request and give-up
        let mut w = SilenceWatch::default();
        w.on_data(0);
        w.step(2_000, 0);
        assert_eq!(w.step(12_000, 0), SilenceAction::None);
    }

    #[test]
    fn an_unsent_request_starts_no_clock() {
        let mut w = SilenceWatch::default();
        w.on_data(0);
        assert_eq!(w.step(2_000, 0), SilenceAction::Request);
        w.unsent();
        assert_eq!(w.step(2_001, 0), SilenceAction::Request);
    }
}
