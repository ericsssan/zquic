//! CUBIC congestion control (RFC 9438).
//!
//! Implements the core CUBIC window growth formula:
//!   W_cubic(t) = C × (t - K)³ + W_max
//! where t is time since the last reduction, K is the inflection point, and
//! C = 0.4.

const std = @import("std");
const common = @import("common.zig");
const DeliveryRateSample = common.DeliveryRateSample;
const MSS = common.MSS;
const INITIAL_CWND = common.INITIAL_CWND;

/// RFC 9438 §5.1: C = 0.4 (in segments). Since our cwnd is in bytes,
/// scale by MSS to get the correct growth rate: C_bytes = 0.4 × MSS.
/// Without this scaling, K is MSS× too large and CUBIC degenerates to AIMD.
const C: f64 = 0.4 * @as(f64, @floatFromInt(MSS));
const BETA_CUBIC: f64 = 0.7;
/// Minimum congestion window (RFC 9002 §7.2 kMinimumWindow).  The RFC
/// RECOMMENDS 2 × max_datagram_size; we use 8 × MSS (34620e2) so a sender at
/// 100 ms RTT under heavy loss still moves ~96 KB/s.  Both the per-loss floor
/// and the persistent-congestion collapse use this one value, so the next
/// congestion event after persistent congestion never raises cwnd.
pub const MIN_CWND: u64 = 8 * MSS;

// RFC 9406 §4.3. CUBIC paces, so neither slow-start phase caps bytes per ACK.
const MIN_RTT_THRESH_NS = 4 * std.time.ns_per_ms;
const MAX_RTT_THRESH_NS = 16 * std.time.ns_per_ms;
const MIN_RTT_DIVISOR = 8;
const N_RTT_SAMPLE = 8;
const CSS_GROWTH_DIVISOR = 4;
const CSS_ROUNDS = 5;

const HyStart = struct {
    last_min_rtt_ns: ?u64 = null,
    round_min_rtt_ns: ?u64 = null,
    samples: u8 = 0,
    css_baseline_ns: ?u64 = null,
    css_rounds: u8 = 0,
    css_growth_remainder: u64 = 0,
};

pub const Cubic = struct {
    /// Congestion window in bytes.
    cwnd: u64,
    /// Slow-start threshold in bytes.
    ssthresh: u64,
    /// W_max: window at the last congestion event (bytes, as float for formula).
    w_max: f64,
    /// Epoch start timestamp (ns). null means no cubic epoch has started yet.
    /// Using optional instead of sentinel 0 avoids confusion when clock starts at 0.
    epoch_start_ns: ?i64,
    /// K: time to reach W_max from cwnd_at_epoch (seconds).
    k: f64,
    /// cwnd at start of current epoch.
    cwnd_at_epoch: f64,
    /// TCP-friendly estimated window (running accumulator per RFC 9438 §5.1).
    w_est: f64,
    /// Fractional growth accumulator: prevents integer division from stalling cwnd
    /// growth when (target - cwnd) * MSS < cwnd.
    cwnd_remainder: u64,
    /// Start of the current congestion recovery period (ns), or null when not
    /// in recovery.  RFC 9438 §4.6 / RFC 9002 §7.3.2: the window is reduced at
    /// most once per congestion event, so losses (or CE marks) on packets sent
    /// at or before this instant belong to the event already reacted to.
    recovery_start_ns: ?i64,

    hystart: HyStart = .{},

    /// Pacing state (shared token bucket).
    pacing: common.Pacing,

    pub fn init() Cubic {
        return .{
            .cwnd = INITIAL_CWND,
            .ssthresh = std.math.maxInt(u64),
            .w_max = 0,
            .epoch_start_ns = null,
            .k = 0,
            .cwnd_at_epoch = 0,
            .w_est = 0,
            .cwnd_remainder = 0,
            .recovery_start_ns = null,
            .pacing = .{},
        };
    }

    /// True when the congestion window allows sending.
    pub fn canSend(self: *const Cubic) bool {
        return self.cwnd > 0;
    }

    /// CUBIC always paces after the first ACK sets the pacing rate.
    pub fn shouldPace(_: *const Cubic) bool {
        return true;
    }

    /// Called when an ACK is received with a delivery rate sample.
    /// `largest_acked_sent_ns` — send time of the largest packet newly
    ///   acknowledged by this ACK, or null if unknown.  Packet numbers (and so
    ///   send times) are monotonic, so if the largest was sent before recovery
    ///   started, every packet this ACK acknowledges was too.
    pub fn onAckReceived(self: *Cubic, sample: DeliveryRateSample, largest_acked_sent_ns: ?i64, now_ns: i64) void {
        const bytes_acked = sample.bytes_acked;
        const rtt_ns = sample.rtt_ns;
        // RFC 9002 §7.3.2 / Appendix B.5 (OnPacketAcked): do not increase cwnd
        // while in recovery, i.e. for ACKs of packets sent at or before the
        // start of the current recovery period.  Recovery ends once a packet
        // sent after it started is acknowledged.
        const in_recovery = if (largest_acked_sent_ns) |s| self.inRecovery(s) else false;
        if (!in_recovery and (self.cwnd >= self.ssthresh or !self.updateSlowStart(sample))) {
            self.updateCwndCubic(bytes_acked, rtt_ns, now_ns);
        }
        // Update pacing rate: 2× cwnd/RTT.  Enforced by the pacing gate
        // in send() which uses wire-time accounting for bytes_in_flight.
        if (rtt_ns > 0) {
            const base_rate: u64 = @intCast(@min(
                @as(u128, self.cwnd) * 1_000_000_000 / rtt_ns,
                std.math.maxInt(u64),
            ));
            self.pacing.rate = base_rate *| 2;
        }
    }

    /// Returns false when this ACK starts a round in congestion avoidance.
    fn updateSlowStart(self: *Cubic, sample: DeliveryRateSample) bool {
        if (sample.bytes_acked == 0) return true;
        const hs = &self.hystart;
        // Loss recovery's packet-timed delivery round begins when this
        // ACK delivers a packet sent after the previous round began.
        if (sample.round_start) {
            if (hs.css_baseline_ns != null) {
                // The round that entered CSS counts even if it was partial.
                hs.css_rounds += 1;
                if (hs.css_rounds == CSS_ROUNDS) {
                    self.ssthresh = self.cwnd;
                    hs.* = .{};
                    return false;
                }
            }
            hs.last_min_rtt_ns = hs.round_min_rtt_ns;
            hs.round_min_rtt_ns = null;
            hs.samples = 0;
        }

        if (hs.css_baseline_ns != null) {
            // Keep fractional byte growth across ACKs.
            const bytes = sample.bytes_acked +| hs.css_growth_remainder;
            self.cwnd +|= bytes / CSS_GROWTH_DIVISOR;
            hs.css_growth_remainder = bytes % CSS_GROWTH_DIVISOR;
        } else {
            self.cwnd +|= sample.bytes_acked;
        }

        const rtt_ns = sample.latest_rtt_ns;
        if (rtt_ns == 0) return true;
        const round_min = @min(hs.round_min_rtt_ns orelse rtt_ns, rtt_ns);
        hs.round_min_rtt_ns = round_min;
        hs.samples +|= 1;
        if (hs.samples < N_RTT_SAMPLE) return true;

        if (hs.css_baseline_ns) |baseline| {
            if (round_min < baseline) {
                hs.css_baseline_ns = null;
                hs.css_rounds = 0;
                hs.css_growth_remainder = 0;
            }
        } else if (hs.last_min_rtt_ns) |last_min| {
            const threshold = std.math.clamp(last_min / MIN_RTT_DIVISOR, MIN_RTT_THRESH_NS, MAX_RTT_THRESH_NS);
            if (round_min -| last_min >= threshold) hs.css_baseline_ns = round_min;
        }
        return true;
    }

    /// Called when persistent congestion is detected (RFC 9002 §6.1.2).
    /// Collapses cwnd to the minimum (MIN_CWND) and resets the CUBIC epoch.
    pub fn onPersistentCongestion(self: *Cubic) void {
        self.cwnd = MIN_CWND;
        self.ssthresh = self.cwnd;
        self.epoch_start_ns = null;
        self.cwnd_remainder = 0;
        self.hystart = .{};
        // RFC 9002 §B.8: leave recovery so the next loss is a fresh event.
        self.recovery_start_ns = null;
        // Reset pacing so stale rate/tokens from the old path don't cause bursts.
        self.pacing = .{};
    }

    /// Called on packet loss (e.g., timeout or three duplicate ACKs).
    /// `bytes_lost` — total bytes lost (unused by CUBIC, used by BBR).
    /// `largest_lost_sent_ns` — send time of the newest packet declared lost in
    ///   this batch, or null if unknown (treated as a new congestion event).
    /// `now_ns` — current time in nanoseconds.
    pub fn onPacketLost(self: *Cubic, bytes_lost: u64, largest_lost_sent_ns: ?i64, now_ns: i64) void {
        _ = bytes_lost;
        self.onCongestionEvent(largest_lost_sent_ns, now_ns);
    }

    /// Called on ECN CE marks. CUBIC treats ECN the same as packet loss
    /// (RFC 9438 §4.6), including the once-per-recovery-period rule.
    /// `largest_acked_sent_ns` — send time of the largest packet acknowledged
    ///   by the ACK that reported the new CE marks (RFC 9002 §B.7).
    pub fn onEcnCe(self: *Cubic, ce_count: u64, largest_acked_sent_ns: ?i64, now_ns: i64) void {
        _ = ce_count;
        self.onCongestionEvent(largest_acked_sent_ns, now_ns);
    }

    /// True if a packet sent at `sent_ns` was sent before the current recovery
    /// period began (RFC 9002 §B.5 InCongestionRecovery).
    pub fn inRecovery(self: *const Cubic, sent_ns: i64) bool {
        const start = self.recovery_start_ns orelse return false;
        return sent_ns <= start;
    }

    /// Multiplicative decrease (RFC 9438 §4.6), at most once per congestion
    /// event.  Without the recovery-period guard, every ACK that declares more
    /// packets from the same loss burst lost would cut cwnd by β again — three
    /// back-to-back cuts in one RTT collapse a 44 KB window to 15 KB and reset
    /// W_max to the collapsed value, so CUBIC never regains its previous window
    /// (issue #88).
    fn onCongestionEvent(self: *Cubic, sent_ns: ?i64, now_ns: i64) void {
        if (sent_ns) |s| {
            if (self.inRecovery(s)) return;
        }
        self.recovery_start_ns = now_ns;
        self.w_max = @floatFromInt(self.cwnd);
        self.cwnd = @intFromFloat(@as(f64, @floatFromInt(self.cwnd)) * BETA_CUBIC);
        if (self.cwnd < MIN_CWND) {
            self.cwnd = MIN_CWND;
            // RFC 9438 §5.4: when the floor raises cwnd above BETA_CUBIC×w_max,
            // clip w_max to prevent K from becoming pathologically large (~18s).
            // This forces K=0 and immediate convex growth instead of prolonged TCP-friendly phase.
            self.w_max = @floatFromInt(MIN_CWND);
        }
        self.ssthresh = self.cwnd;
        self.cwnd_remainder = 0;
        self.hystart = .{};
        self.epoch_start_ns = now_ns; // begin new epoch at loss time
        self.cwnd_at_epoch = @floatFromInt(self.cwnd);
        self.w_est = self.cwnd_at_epoch; // reset TCP-friendly estimate to post-loss cwnd
        self.k = computeK(self.w_max, self.cwnd_at_epoch);
    }

    /// Refill pacing tokens. Delegates to shared Pacing.
    pub fn pacingRefill(self: *Cubic, now_ns: i64) u64 {
        return self.pacing.refill(self.cwnd, now_ns);
    }

    /// Consume pacing tokens after sending a packet.
    pub fn pacingConsume(self: *Cubic, bytes: u64) void {
        self.pacing.consume(bytes);
    }

    pub fn bdp(self: *const Cubic) u64 {
        return self.cwnd;
    }

    fn updateCwndCubic(self: *Cubic, bytes_acked: u64, rtt_ns: u64, now_ns: i64) void {
        _ = rtt_ns; // RTT not used in CUBIC window computation; w_est uses per-packet accumulation

        if (self.epoch_start_ns == null) {
            // Start a new CUBIC epoch
            self.epoch_start_ns = now_ns;
            self.cwnd_at_epoch = @floatFromInt(self.cwnd);
            self.w_est = self.cwnd_at_epoch; // reset TCP-friendly estimate
            if (self.w_max < self.cwnd_at_epoch) {
                self.w_max = self.cwnd_at_epoch;
                self.k = 0;
            } else {
                self.k = computeK(self.w_max, self.cwnd_at_epoch);
            }
        }

        const t_ns = now_ns - self.epoch_start_ns.?;
        // Guard against non-monotonic clocks: if t_ns is negative, skip this update.
        if (t_ns < 0) return;

        const t_s: f64 = @as(f64, @floatFromInt(t_ns)) / 1e9;

        const w_cubic = cubicWindow(t_s, self.k, self.w_max);

        // TCP-friendly window: RFC 9438 §5.1 running accumulator.
        // W_est is only incremented during the TCP-friendly phase (W_cubic < W_est).
        // When W_cubic > W_est (convex growth phase), W_est stalls and CUBIC dominates.
        const alpha_aimd: f64 = 3.0 * BETA_CUBIC / (2.0 - BETA_CUBIC);
        const cwnd_f: f64 = @floatFromInt(self.cwnd);
        if (w_cubic < self.w_est) {
            self.w_est += alpha_aimd * @as(f64, @floatFromInt(bytes_acked)) / cwnd_f;
        }

        const target = @max(w_cubic, self.w_est);
        // RFC 9438 Appendix B: Cap target after idle/app-limited periods to 1.5×W_max per RTT.
        // Prevents burst congestion when t is very large due to idle time.
        const max_cwnd_target: f64 = 1.5 * self.w_max;
        const target_bytes: u64 = @intFromFloat(@max(@min(target, max_cwnd_target), 0));

        if (target_bytes > self.cwnd) {
            // Accumulate fractional growth to prevent integer division from stalling
            // when (target - cwnd) * MSS < cwnd. The remainder carries across ACKs.
            self.cwnd_remainder +|= (target_bytes - self.cwnd) *| MSS;
            const inc = self.cwnd_remainder / self.cwnd;
            self.cwnd_remainder %= self.cwnd;
            self.cwnd += inc;
        }
    }
};

fn computeK(w_max: f64, cwnd: f64) f64 {
    const diff = (w_max - cwnd) / C;
    return std.math.cbrt(diff);
}

fn cubicWindow(t: f64, k: f64, w_max: f64) f64 {
    const dt = t - k;
    return C * dt * dt * dt + w_max;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------
test "cubic: slow start doubles" {
    const testing = std.testing;
    var c = Cubic.init();
    const initial = c.cwnd;
    c.onAckReceived(.{ .bytes_acked = initial, .rtt_ns = 10_000_000 }, null, 0);
    try testing.expect(c.cwnd >= initial);
}

test "cubic: loss reduces window" {
    const testing = std.testing;
    var c = Cubic.init();
    c.cwnd = 100 * MSS;
    const before = c.cwnd;
    c.onPacketLost(0, null, 1_000_000_000);
    try testing.expect(c.cwnd < before);
    try testing.expectEqual(c.cwnd, c.ssthresh);
}

test "cubic: cwnd grows after loss" {
    const testing = std.testing;
    var c = Cubic.init();
    c.cwnd = 50 * MSS;
    c.onPacketLost(0, null, 0);
    const after_loss = c.cwnd;
    const rtt_ns: u64 = 50_000_000; // 50ms
    // Simulate several ACK events
    var t: i64 = 100_000_000;
    var i: usize = 0;
    while (i < 10) : (i += 1) {
        c.onAckReceived(.{ .bytes_acked = MSS, .rtt_ns = rtt_ns }, null, t);
        t += @intCast(rtt_ns);
    }
    try testing.expect(c.cwnd >= after_loss);
}

test "cubic: canSend" {
    var c = Cubic.init();
    const testing = std.testing;
    try testing.expect(c.canSend());
    c.cwnd = 0;
    try testing.expect(!c.canSend());
}

test "cubic: onAckReceived with zero bytes is a no-op" {
    const testing = std.testing;
    var c = Cubic.init();
    const before = c.cwnd;
    c.onAckReceived(.{ .bytes_acked = 0, .rtt_ns = 50_000_000 }, null, 1_000_000_000);
    try testing.expectEqual(before, c.cwnd);
}

test "cubic: slow start adds bytes_acked directly to cwnd" {
    const testing = std.testing;
    var c = Cubic.init();
    // ssthresh = maxInt(u64) by default — we are in slow start
    const initial = c.cwnd;
    c.onAckReceived(.{ .bytes_acked = MSS, .rtt_ns = 50_000_000 }, null, 1_000_000_000);
    try testing.expectEqual(initial + MSS, c.cwnd);
    c.onAckReceived(.{ .bytes_acked = 2 * MSS, .rtt_ns = 50_000_000 }, null, 1_050_000_000);
    try testing.expectEqual(initial + 3 * MSS, c.cwnd);
}

test "cubic: epoch_start_ns null sentinel prevents spurious reset at clock=0" {
    const testing = std.testing;
    var c = Cubic.init();
    // Force into CUBIC phase by setting ssthresh below cwnd
    c.cwnd = 50 * MSS;
    c.onPacketLost(0, null, 0); // epoch_start_ns = Some(0), not null
    const cwnd_after_loss = c.cwnd;

    // ACK at t=1ms: epoch should NOT reinitialize (epoch_start_ns is Some(0), not null)
    c.onAckReceived(.{ .bytes_acked = MSS, .rtt_ns = 50_000_000 }, null, 1_000_000); // 1ms later
    // cwnd must be >= post-loss cwnd (no spurious reset)
    try testing.expect(c.cwnd >= cwnd_after_loss);
    // epoch_start_ns must still be Some(0), not changed
    try testing.expectEqual(@as(?i64, 0), c.epoch_start_ns);
}

test "cubic: w_est accumulates across ACKs in CUBIC phase" {
    const testing = std.testing;
    var c = Cubic.init();
    c.cwnd = 50 * MSS;
    c.onPacketLost(0, null, 0);
    const w_est_after_loss = c.w_est;

    // Set up a scenario where w_cubic < w_est so TCP-friendly phase is active.
    // Use a very large w_max relative to cwnd_at_epoch so w_cubic stays below w_est.
    c.w_max = 1.0e10; // Very large pre-loss cwnd (simulates old high window)
    c.k = 100.0; // Large K so we're far from inflection point
    c.epoch_start_ns = 0;
    c.cwnd_at_epoch = @floatFromInt(c.cwnd);
    c.w_est = @as(f64, @floatFromInt(c.cwnd)) + 1000.0; // w_est > w_cubic initially

    c.onAckReceived(.{ .bytes_acked = MSS, .rtt_ns = 50_000_000 }, null, 100_000_000);
    try testing.expect(c.w_est > w_est_after_loss);
}

test "cubic: non-monotonic clock (negative t_ns) is a no-op" {
    const testing = std.testing;
    var c = Cubic.init();
    c.cwnd = 50 * MSS;
    c.onPacketLost(0, null, 1_000_000_000);
    const cwnd_before = c.cwnd;

    c.onAckReceived(.{ .bytes_acked = MSS, .rtt_ns = 50_000_000 }, null, 500_000_000);
    try testing.expectEqual(cwnd_before, c.cwnd);
}

test "cubic: cubicWindow formula W_cubic(t)=C*(t-K)^3+W_max" {
    const result = cubicWindow(2.0, 1.0, 10.0);
    const expected: f64 = C * (2.0 - 1.0) * (2.0 - 1.0) * (2.0 - 1.0) + 10.0;
    try std.testing.expectApproxEqAbs(expected, result, 1e-9);
}

test "cubic: single loss event reduces cwnd by exactly BETA_CUBIC" {
    // Multiple packets lost in one ACK event → onPacketLost called once (RFC 9438 §5.6).
    // cwnd must drop by exactly BETA_CUBIC × initial, not BETA_CUBIC^N for N losses.
    const testing = std.testing;
    var c = Cubic.init();
    c.cwnd = 100 * MSS; // 120000 bytes
    const before = c.cwnd;
    c.onPacketLost(0, null, 1_000_000_000);
    // Expected: floor(120000 * 0.7) = 84000, but minimum is 8*MSS
    const expected: u64 = @intFromFloat(@as(f64, @floatFromInt(before)) * BETA_CUBIC);
    try testing.expectEqual(@max(expected, MIN_CWND), c.cwnd);
}

test "cubic: large window growth does not stall" {
    // Regression: cwnd_remainder accumulator must produce growth over many ACKs.
    const testing = std.testing;
    var c = Cubic.init();
    c.cwnd = 100 * MSS;
    c.ssthresh = 0;
    c.epoch_start_ns = 0;
    c.cwnd_at_epoch = @as(f64, @floatFromInt(c.cwnd));
    c.w_max = @as(f64, @floatFromInt(c.cwnd));
    c.k = 0;
    c.w_est = @as(f64, @floatFromInt(c.cwnd));

    const initial = c.cwnd;
    var i: u32 = 0;
    while (i < 100) : (i += 1) {
        c.onAckReceived(.{ .bytes_acked = MSS, .rtt_ns = 100_000_000 }, null, 10_000_000_000);
    }
    try testing.expect(c.cwnd > initial + 100);
}

test "cubic: initial ssthresh is max (slow start from scratch)" {
    const c = Cubic.init();
    try std.testing.expectEqual(std.math.maxInt(u64), c.ssthresh);
    // In slow start, cwnd < ssthresh always holds at initialization
    try std.testing.expect(c.cwnd < c.ssthresh);
}

test "cubic: onPersistentCongestion resets cwnd to MIN_CWND" {
    const testing = std.testing;
    var c = Cubic.init();
    c.cwnd = 100 * MSS;
    c.ssthresh = 50 * MSS;
    c.epoch_start_ns = 1_000_000_000;
    c.onPersistentCongestion();
    try testing.expectEqual(MIN_CWND, c.cwnd);
    try testing.expectEqual(MIN_CWND, c.ssthresh);
    try testing.expectEqual(@as(?i64, null), c.epoch_start_ns);
}

test "cubic: loss reduction is exactly BETA_CUBIC * cwnd" {
    const testing = std.testing;
    var c = Cubic.init();
    c.cwnd = 10 * MSS; // 12000 bytes
    c.onPacketLost(0, null, 0);
    // Expected: floor(12000 * 0.7) = 8400, but floored to MIN_CWND = 8*MSS = 9600.
    // When floor applies, w_max is clipped to MIN_CWND to prevent K ≈ 18s pathology.
    try testing.expectEqual(@as(u64, 8 * MSS), c.cwnd);
    try testing.expectEqual(c.cwnd, c.ssthresh);
    try testing.expectEqual(@as(f64, @floatFromInt(8 * MSS)), c.w_max);
}

test "cubic: cwnd_remainder uses saturating arithmetic on extreme target" {
    // Regression: (target - cwnd) * MSS can overflow u64 for pathological targets.
    // Force extreme values: t=400,000s → cubicWindow ≈ 2.56e16, would overflow without *|
    // To test growth in TCP-friendly phase (w_cubic < w_est), set w_est >> w_cubic.
    const testing = std.testing;
    var c = Cubic.init();
    c.ssthresh = MSS;
    c.cwnd = MSS;
    c.w_max = 1.0e12; // Very large w_max
    c.w_est = 2.0e12; // w_est >> w_cubic (ensures TCP-friendly phase)
    c.k = 0.0;
    c.epoch_start_ns = 0;
    c.cwnd_at_epoch = @floatFromInt(c.cwnd);

    c.onAckReceived(.{ .bytes_acked = 1, .rtt_ns = 10_000_000 }, null, 400_000 * 1_000_000_000);

    try testing.expect(c.cwnd >= MSS);
    try testing.expect(c.cwnd > MSS);
}

test "cubic: losses from one congestion event reduce cwnd only once (RFC 9438 §4.6)" {
    // Regression for issue #88: each ACK that declared more packets from the same
    // burst lost cut cwnd by β again (44 KB → 31 KB → 21 KB → 15 KB in one RTT).
    const testing = std.testing;
    var c = Cubic.init();
    c.cwnd = 40 * MSS;
    const t_loss: i64 = 2_000_000_000;

    // First ACK reveals a loss of a packet sent at t=1.95s: new congestion event.
    c.onPacketLost(MSS, t_loss - 50_000_000, t_loss);
    const after_first = c.cwnd;
    const w_max_first = c.w_max;
    try testing.expectEqual(@as(u64, @intFromFloat(40.0 * @as(f64, @floatFromInt(MSS)) * BETA_CUBIC)), after_first);
    try testing.expectEqual(@as(?i64, t_loss), c.recovery_start_ns);

    // Later ACKs in the same round declare more packets lost — all sent before
    // recovery started.  No further reduction, W_max unchanged.
    c.onPacketLost(MSS, t_loss - 40_000_000, t_loss + 10_000_000);
    c.onPacketLost(3 * MSS, t_loss, t_loss + 25_000_000);
    try testing.expectEqual(after_first, c.cwnd);
    try testing.expectEqual(w_max_first, c.w_max);
    try testing.expectEqual(@as(?i64, t_loss), c.recovery_start_ns);

    // A CE mark for a packet sent before recovery is the same event.
    c.onEcnCe(1, t_loss - 1, t_loss + 30_000_000);
    try testing.expectEqual(after_first, c.cwnd);

    // A loss of a packet sent after recovery started is a new event.
    const t2: i64 = t_loss + 100_000_000;
    c.onPacketLost(MSS, t_loss + 1, t2);
    try testing.expect(c.cwnd < after_first);
    try testing.expectEqual(@as(?i64, t2), c.recovery_start_ns);
}

test "cubic: unknown lost-packet send time is treated as a new event" {
    const testing = std.testing;
    var c = Cubic.init();
    c.cwnd = 100 * MSS;
    c.onPacketLost(0, null, 1_000_000_000);
    const first = c.cwnd;
    c.onPacketLost(0, null, 1_000_000_001);
    try testing.expect(c.cwnd < first);
}

test "cubic: persistent congestion ends the recovery period" {
    const testing = std.testing;
    var c = Cubic.init();
    c.cwnd = 40 * MSS;
    c.onPacketLost(MSS, 900_000_000, 1_000_000_000);
    c.onPersistentCongestion();
    try testing.expectEqual(@as(?i64, null), c.recovery_start_ns);
    try testing.expectEqual(MIN_CWND, c.cwnd);
    // The next loss — even of an old packet — is a fresh congestion event: it
    // starts a new recovery period.  cwnd is already at the minimum window, so
    // the floor holds it there (the floors agree, so it is not raised either).
    c.onPacketLost(MSS, 900_000_000, 1_100_000_000);
    try testing.expectEqual(@as(?i64, 1_100_000_000), c.recovery_start_ns);
    try testing.expectEqual(MIN_CWND, c.cwnd);
    try testing.expectEqual(MIN_CWND, c.ssthresh);
}

test "cubic: no cwnd growth while in recovery (RFC 9002 §7.3.2, B.5)" {
    const testing = std.testing;
    const rtt_ns: u64 = 50_000_000;

    // Both phases: congestion avoidance (cwnd >= ssthresh after the cut) and
    // slow start (ssthresh raised artificially) must hold cwnd during recovery.
    for ([_]bool{ false, true }) |slow_start| {
        var c = Cubic.init();
        c.cwnd = 40 * MSS;
        const t_loss: i64 = 2_000_000_000;
        c.onPacketLost(MSS, t_loss - 50_000_000, t_loss);
        if (slow_start) c.ssthresh = std.math.maxInt(u64);
        const after_cut = c.cwnd;

        // ACKs for packets sent before (or exactly at) recovery start: no growth,
        // even long after the epoch began when W_cubic would be far above cwnd.
        var t: i64 = t_loss;
        var sent: i64 = t_loss - 40_000_000;
        while (sent <= t_loss) : (sent += 10_000_000) {
            t += 1_000_000_000;
            c.onAckReceived(.{ .bytes_acked = 4 * MSS, .rtt_ns = rtt_ns }, sent, t);
            try testing.expectEqual(after_cut, c.cwnd);
        }
        // The pacing rate is still refreshed during recovery.
        try testing.expect(c.pacing.rate > 0);

        // The first ACK for a packet sent after recovery started ends recovery:
        // cwnd grows again.
        t += 1_000_000_000;
        c.onAckReceived(.{ .bytes_acked = 4 * MSS, .rtt_ns = rtt_ns }, t_loss + 1, t);
        try testing.expect(c.cwnd > after_cut);

        // Unknown send time is never treated as in-recovery.
        const before_unknown = c.cwnd;
        t += 1_000_000_000;
        c.onAckReceived(.{ .bytes_acked = 4 * MSS, .rtt_ns = rtt_ns }, null, t);
        try testing.expect(c.cwnd > before_unknown);
    }
}
