//! The post-start gate (XREVIEW-6 F3, XREVIEW-7 R5): what a freshly started
//! provider refuses to serve, so a frame the previous process already served
//! cannot be served again.
//!
//! The SDK's replay memory is per process. A frame accepted by the previous
//! process is, in the new one, new again for as long as it is still inside the
//! freshness window `W` (120 s). Two rules close that, and they are combined:
//!
//! 1. **The timestamp cutoff (the one that normally decides).** Refuse a
//!    request whose signed `signed_at` is at or before `start + W` (plus a small
//!    clock tolerance). *Why it is sound:* the previous process accepted a frame
//!    at some time `t_a <= start` only if `|t_a - signed_at| <= W`, so any frame
//!    it served has `signed_at <= t_a + W <= start + W`. Every frame it could
//!    have served is therefore refused by the cutoff, however fast or slow its
//!    sender's clock was, and with no state that survives a restart. A frame
//!    signed after `start + W` was signed after this process started and cannot
//!    have been served by the previous one. And it expires by itself: a frame the
//!    cutoff refuses is older than `W` once `now > start + 2W`, where the SDK's
//!    own window refuses it anyway. The cost is a service gap of about `W` for
//!    accurate senders, instead of `2W + 1` ms for the pure hold-off.
//!
//! 2. **The long hold-off (the fallback).** Refuse everything for `holdoff`
//!    after start (default `2W + 1 ms`, measured on the monotonic clock). The
//!    cutoff is **not equivalent** to this on its own, because it reads the
//!    *wall* clock and the hold-off does not: if the wall clock steps after
//!    start (a node with no battery-backed clock boots at 1970 and is corrected
//!    by NTP a minute later, or an operator sets the time) then `start` was
//!    recorded on a clock that is no longer the one the senders use, and the
//!    cutoff would refuse the wrong frames. So the gate compares how far the
//!    wall clock and the monotonic clock have each moved since start; if they
//!    disagree by more than [`CLOCK_STEP_TOLERANCE_MS`] the cutoff is not
//!    trusted and **everything** is refused until the long hold-off has passed.
//!    After `holdoff` of monotonic time since start nothing the previous
//!    process served can still be inside the window, so the gate opens.
//!
//! The one assumption left is the same one the window itself rests on: the wall
//! clock did not run *backwards* across the restart itself (between the previous
//! process's last accept and this process's start). A node that restarts with
//! its clock set back by more than the tolerance can have a replay admitted;
//! the monotonic hold-off cannot see that, and neither can any in-process rule.

use std::time::{Duration, Instant};

/// How far the wall clock may move relative to the monotonic clock after start
/// before its readings are not trusted (slewing, small steps), and the slack
/// added to the cutoff for the same reason.
pub(crate) const CLOCK_STEP_TOLERANCE_MS: i64 = 5_000;

/// See the module docs.
#[derive(Debug, Clone)]
pub(crate) struct ServeGate {
    holdoff: Duration,
    cutoff_ms: i64,
    start_wall_ms: i64,
    start_mono: Instant,
}

impl ServeGate {
    /// A gate that opened (or will open) relative to now. `holdoff` of zero
    /// disables the gate entirely.
    pub(crate) fn new(
        holdoff: Duration,
        cutoff: Duration,
        now_wall_ms: i64,
        now_mono: Instant,
    ) -> Self {
        Self {
            holdoff,
            cutoff_ms: i64::try_from(cutoff.as_millis()).unwrap_or(i64::MAX),
            start_wall_ms: now_wall_ms,
            start_mono: now_mono,
        }
    }

    /// Whether to refuse a request signed at `signed_at_ms`, seen now.
    pub(crate) fn refuses(&self, now_wall_ms: i64, now_mono: Instant, signed_at_ms: i64) -> bool {
        if self.holdoff.is_zero() {
            return false;
        }
        let elapsed = now_mono.saturating_duration_since(self.start_mono);
        if elapsed >= self.holdoff {
            return false;
        }
        let elapsed_ms = i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX);
        let wall_elapsed_ms = now_wall_ms.saturating_sub(self.start_wall_ms);
        if wall_elapsed_ms.abs_diff(elapsed_ms) > CLOCK_STEP_TOLERANCE_MS as u64 {
            // The wall clock stepped since start: `start_wall_ms` is not on the
            // senders' clock any more. Wait out the long hold-off instead.
            return true;
        }
        let cutoff = self
            .start_wall_ms
            .saturating_add(self.cutoff_ms)
            .saturating_add(CLOCK_STEP_TOLERANCE_MS);
        signed_at_ms <= cutoff
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const W: i64 = 120_000;
    const LONG: Duration = Duration::from_millis(2 * 120_000 + 1);

    fn gate(start_wall: i64, t0: Instant) -> ServeGate {
        ServeGate::new(LONG, Duration::from_millis(W as u64), start_wall, t0)
    }

    /// `ms` of monotonic time after `t0`, with the wall clock moving in step.
    fn at(g: &ServeGate, t0: Instant, ms: i64) -> (i64, Instant) {
        (g.start_wall_ms + ms, t0 + Duration::from_millis(ms as u64))
    }

    #[test]
    fn every_frame_the_previous_process_could_have_served_is_refused() {
        // The previous process accepted a frame at `t_a <= start` stamped up to
        // a whole window ahead: `signed_at <= t_a + W <= start + W`. Sweep both.
        let t0 = Instant::now();
        let start = 1_700_000_000_000;
        let g = gate(start, t0);
        for accepted_before_start in [0, 1, 500, 30_000, W, 2 * W] {
            for skew in [-W, -1, 0, 1, W / 2, W] {
                let t_a = start - accepted_before_start;
                let signed_at = t_a + skew; // |t_a - signed_at| <= W
                for now_after_start in [0, 1, 1_000, 60_000, W - 1, W, W + 4_999] {
                    let (wall, mono) = at(&g, t0, now_after_start);
                    assert!(
                        g.refuses(wall, mono, signed_at),
                        "t_a={t_a} signed_at={signed_at} now=start+{now_after_start}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_frame_signed_after_the_cutoff_is_served_before_the_long_holdoff_ends() {
        let t0 = Instant::now();
        let g = gate(1_700_000_000_000, t0);
        let boundary = g.start_wall_ms + W + CLOCK_STEP_TOLERANCE_MS;
        let (wall, mono) = at(&g, t0, W + 6_000); // about 126 s after start
        assert!(
            g.refuses(wall, mono, boundary),
            "the boundary itself is refused"
        );
        assert!(!g.refuses(wall, mono, boundary + 1));
        // ...so an accurate sender is served about a window after start, not
        // after 2W + 1 ms.
        assert!(wall - g.start_wall_ms < 2 * W);
    }

    #[test]
    fn a_fresh_frame_inside_the_first_window_is_refused() {
        let t0 = Instant::now();
        let g = gate(1_700_000_000_000, t0);
        let (wall, mono) = at(&g, t0, 10_000);
        assert!(g.refuses(wall, mono, wall)); // signed "now", 10 s after start
    }

    #[test]
    fn after_the_long_holdoff_everything_passes() {
        let t0 = Instant::now();
        let g = gate(1_700_000_000_000, t0);
        let (wall, mono) = at(&g, t0, 2 * W + 1);
        assert!(!g.refuses(wall, mono, g.start_wall_ms - 5)); // would be stale anyway
        assert!(!g.refuses(wall, mono, wall));
    }

    #[test]
    fn a_stepped_wall_clock_falls_back_to_the_long_holdoff() {
        let t0 = Instant::now();
        let g = gate(0, t0); // started on a clock that read 1970
                             // NTP corrects the clock 10 s later: the wall clock jumps by decades.
        let mono = t0 + Duration::from_secs(10);
        let wall = 1_700_000_000_000;
        // A frame signed well after any cutoff on the CORRECTED clock is still
        // refused: the cutoff cannot be trusted, only the long hold-off can.
        assert!(g.refuses(wall, mono, wall));
        // Backwards steps too.
        let g2 = gate(1_700_000_000_000, t0);
        assert!(g2.refuses(1_699_999_000_000, mono, 1_699_999_000_000));
        // And the long hold-off still ends it.
        let late = t0 + LONG;
        assert!(!g.refuses(wall + 240_001, late, wall + 240_001));
    }

    #[test]
    fn a_zero_holdoff_disables_the_gate() {
        let t0 = Instant::now();
        let g = ServeGate::new(Duration::ZERO, Duration::from_secs(120), 1_000, t0);
        assert!(!g.refuses(1_000, t0, 0));
    }

    #[test]
    fn extreme_timestamps_do_not_overflow() {
        let t0 = Instant::now();
        let g = gate(i64::MAX - 10, t0);
        let _ = g.refuses(i64::MAX, t0, i64::MIN);
        let _ = g.refuses(i64::MIN, t0, i64::MAX);
        let g = ServeGate::new(LONG, Duration::MAX, 5, t0);
        let _ = g.refuses(6, t0, i64::MAX);
    }
}
