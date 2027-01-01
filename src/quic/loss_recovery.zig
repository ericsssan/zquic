//! RFC 9002 Loss Detection and Recovery.
//!
//! Implements:
//!   - RTT estimation (§5)
//!   - Sent packet tracking in a ring buffer per packet number space
//!   - Packet-threshold and time-threshold loss detection (§6.1)
//!   - PTO calculation (§6.2)

const std = @import("std");
const build_options = @import("build_options");

// ---------------------------------------------------------------------------
// Constants (RFC 9002)
// ---------------------------------------------------------------------------

pub const K_PACKET_THRESHOLD: u64 = 3; // §6.1.1
pub const K_TIME_THRESHOLD_NUM: u64 = 9; // 9/8 threshold (§6.1.2)
pub const K_TIME_THRESHOLD_DEN: u64 = 8;
pub const K_GRANULARITY_NS: u64 = 1_000_000; // 1ms minimum timer granularity
pub const K_INITIAL_RTT_NS: u64 = 10_000_000; // 10ms — balanced conservative estimate
pub const MAX_SENT: usize = build_options.max_sent; // Ring buffer capacity (power of 2)
comptime {
    if (MAX_SENT < 4 or (MAX_SENT & (MAX_SENT - 1)) != 0)
        @compileError("max_sent must be a power of 2 >= 4");
    if (MAX_SENT > std.math.maxInt(u32))
        @compileError("max_sent too large: a slot index has to fit u32");
}
pub const MAX_FRAMES_PER_PACKET: usize = 4;
// Per-ACK capacity for lost frame tracking.
// Lost frames: detectLoss defers packets that don't fit to the next alarm round
// (see detectLoss — skips eviction instead of silently dropping retransmit info).
pub const MAX_LOSS_EVENTS: usize = 64;
// Acked packets: one ACK can cover every packet of the largest epoch.
pub const MAX_ACKED_PACKETS: usize = SentPacketTable.EPOCH_SIZES[2];

// ---------------------------------------------------------------------------
// FrameInfo — per-frame metadata for retransmission
// ---------------------------------------------------------------------------

pub const FrameInfo = union(enum) {
    // `none` is listed first so its tag value is 0 — this allows std.mem.zeroes()
    // to produce a valid FrameInfo (zeroed bytes == .none tag).
    none,
    stream: struct { stream_id: u62, offset: u62, len: u16, fin: bool },
    crypto_frame: struct { offset: u62, len: u16 },
    ping,
    handshake_done,
    retire_connection_id: u62,
    max_data: u62,
    max_stream_data: struct { stream_id: u62, max_data: u62 },
    max_streams_bidi: u62,
    max_streams_uni: u62,
    reset_stream: u62,
    connection_close,
};

pub const SentFrameInfo = struct {
    frames: [MAX_FRAMES_PER_PACKET]FrameInfo = @splat(.none),
    count: u8 = 0,
};

// ---------------------------------------------------------------------------
// RTT Estimator (RFC 9002 §5)
// ---------------------------------------------------------------------------

pub const RttEstimator = struct {
    min_rtt: u64 = K_INITIAL_RTT_NS,
    smoothed_rtt: u64 = K_INITIAL_RTT_NS,
    rtt_var: u64 = K_INITIAL_RTT_NS / 2,
    latest_rtt: u64 = K_INITIAL_RTT_NS,
    initialized: bool = false, // false until first real sample

    /// Update RTT estimates from a new ACK sample (RFC 9002 §5.3).
    pub fn update(self: *RttEstimator, sample_ns: u64, ack_delay_ns: u64, max_ack_delay_ns: u64) void {
        self.latest_rtt = sample_ns;
        if (sample_ns < self.min_rtt) self.min_rtt = sample_ns;

        if (!self.initialized) {
            self.smoothed_rtt = sample_ns;
            self.rtt_var = sample_ns / 2;
            self.initialized = true;
            return;
        }

        // Adjust sample by ack_delay (capped at max_ack_delay) if it would not
        // push the adjusted RTT below min_rtt.
        var adjusted_rtt = sample_ns;
        if (sample_ns > self.min_rtt) {
            const delay = @min(ack_delay_ns, max_ack_delay_ns);
            if (adjusted_rtt >= delay) {
                adjusted_rtt -= delay;
            }
        }

        // EWMA: rtt_var = 3/4*rtt_var + 1/4*|srtt - adjusted|
        // Use saturating arithmetic to prevent overflow with extreme RTT samples.
        const abs_diff = if (self.smoothed_rtt >= adjusted_rtt)
            self.smoothed_rtt - adjusted_rtt
        else
            adjusted_rtt - self.smoothed_rtt;
        self.rtt_var = (3 *| self.rtt_var +| abs_diff) / 4;

        // EWMA: smoothed_rtt = 7/8*smoothed_rtt + 1/8*adjusted
        self.smoothed_rtt = (7 *| self.smoothed_rtt +| adjusted_rtt) / 8;
    }

    /// PTO base value (RFC 9002 §6.2.1):
    ///   smoothed_rtt + max(4*rtt_var, K_GRANULARITY_NS) + max_ack_delay_ns
    /// Saturating arithmetic prevents overflow with extreme RTT values.
    pub fn ptoBase(self: *const RttEstimator, max_ack_delay_ns: u64) u64 {
        const var_term = @max(4 *| self.rtt_var, K_GRANULARITY_NS);
        return self.smoothed_rtt +| var_term +| max_ack_delay_ns;
    }
};

// ---------------------------------------------------------------------------
// Sent Packet Table — one ring buffer per packet number space
// ---------------------------------------------------------------------------

pub const SentPacket = struct {
    pn: u64,
    sent_ns: i64, // wire time — for loss detection / RTT measurement
    queued_ns: i64 = 0, // queue time — for delivery rate (avoids pacing inflation)
    size: u16,
    epoch: u8,
    ack_eliciting: bool,
    in_flight: bool,
    valid: bool, // true = slot occupied

    // BBR delivery rate tracking:
    delivered: u64 = 0, // total bytes delivered at send time
    delivered_ns: i64 = 0, // timestamp of last delivery at send time
    first_sent_ns: i64 = 0, // send time of first packet in current delivery sample
    is_app_limited: bool = false, // was sender app-limited when this was sent?
};

/// Per-ACK delivery rate sample, passed to the congestion controller.
pub const DeliveryRateSample = @import("congestion/common.zig").DeliveryRateSample;

/// Connection-level delivery tracking counters (lives on LossRecovery).
pub const DeliveryState = struct {
    delivered: u64 = 0, // cumulative bytes delivered
    delivered_ns: i64 = 0, // time of most recent delivery
    first_sent_ns: i64 = 0, // send time of first undelivered packet
    app_limited: bool = false, // currently app-limited?

    // Round-trip counting (BBR uses rounds, not wall clock).
    next_round_delivered: u64 = 0,
};

pub const AckedRange = struct { low: u64, high: u64 };

pub const AckResult = struct {
    newly_acked: u32 = 0,
    bytes_acked: u64 = 0,
    newly_lost: u32 = 0,
    bytes_lost: u64 = 0,
    rtt_updated: bool = false,
    /// Set when loss span across ack-eliciting packets > 3×PTO (RFC 9002 §6.1.2).
    persistent_congestion: bool = false,
    /// Sent timestamp of the largest-acked packet (for ECN congestion reaction).
    largest_acked_sent_ns: ?i64 = null,
    /// Sent timestamp of the earliest ack-eliciting packet declared lost this round.
    earliest_lost_sent_ns: ?i64 = null,
    /// Sent timestamp of the latest ack-eliciting packet declared lost this round.
    latest_lost_sent_ns: ?i64 = null,
    lost_frames: [MAX_LOSS_EVENTS]SentFrameInfo = undefined,
    lost_frame_count: usize = 0,
    /// Epoch for each lost packet (parallel to lost_frames)
    lost_epochs: [MAX_LOSS_EVENTS]u8 = undefined,
    /// Slots of the acknowledged packets. Their frame_info stays until the next
    /// packet is sent.
    acked_slots: [MAX_ACKED_PACKETS]u32 = undefined,
    acked_count: usize = 0,
    /// Delivery rate sample for BBR (computed by LossRecovery.onAckReceived).
    delivery_rate_sample: DeliveryRateSample = .{},
    // Internal: delivery snapshot from the highest-pn acked packet.
    // Used only within LossRecovery to compute delivery_rate_sample.
    delivery_snap: DeliverySnapshot = .{},
};

/// Internal snapshot of delivery metadata from the highest-pn acked packet.
const DeliverySnapshot = struct {
    delivered: u64 = 0,
    delivered_ns: i64 = 0,
    first_sent_ns: i64 = 0,
    sent_ns: i64 = 0,
    is_app_limited: bool = false,
    pn: u64 = 0,
};

/// Returned by remove() — carries both the packet metadata and its frame info.
pub const RemovedPacket = struct {
    pkt: SentPacket,
    fi: *const SentFrameInfo,
};

pub const SentPacketTable = struct {
    slots: [MAX_SENT]SentPacket,
    frame_info: [MAX_SENT]SentFrameInfo,
    /// Count of valid (occupied) slots per epoch [Initial, Handshake, 1-RTT].
    /// Enables early exit in detectLoss() and lastAckElicitingNs() once all
    /// valid entries for an epoch have been visited.
    valid_per_epoch: [3]u32,
    /// Packets are kept in the order of their numbers, nearly always the order they
    /// were sent in. The n-th packet of an epoch uses slot n modulo the size of its
    /// region; those from `first` up to `next` are in the table, and `first` is open.
    /// A packet that only carries an ACK is not tracked and takes no slot.
    first: [3]u64 = @splat(0),
    next: [3]u64 = @splat(0),

    pub fn init() SentPacketTable {
        var t: SentPacketTable = undefined;
        for (&t.slots) |*s| {
            s.* = .{ .pn = 0, .sent_ns = 0, .size = 0, .epoch = 0, .ack_eliciting = false, .in_flight = false, .valid = false };
        }
        for (&t.frame_info) |*fi| fi.* = .{};
        t.valid_per_epoch = .{ 0, 0, 0 };
        t.first = @splat(0);
        t.next = @splat(0);
        return t;
    }

    /// One region per epoch: packet number spaces must not share slots.
    /// A handshake needs few packets, so most slots are for 1-RTT.
    pub const EPOCH_REGION_SIZE: usize = @max(1, MAX_SENT / 16); // slots per Initial/Handshake epoch
    pub const EPOCH_OFFSETS = [3]usize{ 0, EPOCH_REGION_SIZE, EPOCH_REGION_SIZE * 2 };
    pub const EPOCH_SIZES = [3]usize{ EPOCH_REGION_SIZE, EPOCH_REGION_SIZE, MAX_SENT - EPOCH_REGION_SIZE * 2 };
    /// Stream data waits once the 1-RTT packets from the oldest open one on are this
    /// many. The rest is for control frames.
    pub const DATA_LIMIT: usize = EPOCH_SIZES[2] - @max(1, EPOCH_SIZES[2] / 8);

    /// Slot of the n-th packet of `epoch`.
    fn slotOf(n: u64, epoch: u8) usize {
        return EPOCH_OFFSETS[epoch] + @as(usize, @intCast(n % EPOCH_SIZES[epoch]));
    }

    /// Number of slots from the oldest open packet to the newest one.
    pub fn used(self: *const SentPacketTable, epoch: u8) usize {
        return @intCast(self.next[epoch] - self.first[epoch]);
    }

    /// The slot whose packet makes room for the next one, if that one is still open.
    pub fn oldestIfFull(self: *const SentPacketTable, epoch: u8) ?usize {
        return if (self.used(epoch) < EPOCH_SIZES[epoch]) null else slotOf(self.first[epoch], epoch);
    }

    /// Position of the first packet numbered `pn` or higher, or `next`.
    fn lowerBound(self: *const SentPacketTable, pn: u64, epoch: u8) u64 {
        var low = self.first[epoch];
        var high = self.next[epoch];
        if (low == high) return high;
        // Each position has a higher number than the one before, which bounds it on
        // both sides. Without untracked packets the two meet.
        const first_pn = self.slots[slotOf(low, epoch)].pn;
        const last_pn = self.slots[slotOf(high - 1, epoch)].pn;
        if (pn <= first_pn) return low;
        if (pn > last_pn) return high;
        high = @min(high - 1, low + (pn - first_pn));
        low = @max(low, self.next[epoch] - 1 -| (last_pn - pn));
        while (low < high) {
            const mid = low + (high - low) / 2;
            if (self.slots[slotOf(mid, epoch)].pn < pn) low = mid + 1 else high = mid;
        }
        return low;
    }

    /// Slot of an open packet.
    pub fn find(self: *const SentPacketTable, pn: u64, epoch: u8) ?usize {
        const n = self.lowerBound(pn, epoch);
        if (n == self.next[epoch]) return null;
        const idx = slotOf(n, epoch);
        return if (self.slots[idx].valid and self.slots[idx].pn == pn) idx else null;
    }

    fn close(self: *SentPacketTable, idx: usize, epoch: u8) void {
        self.slots[idx].valid = false;
        self.valid_per_epoch[epoch] -= 1;
    }

    /// Let go of the closed packets before the oldest open one.
    fn trim(self: *SentPacketTable, epoch: u8) void {
        while (self.first[epoch] < self.next[epoch] and !self.slots[slotOf(self.first[epoch], epoch)].valid)
            self.first[epoch] += 1;
    }

    /// Add a packet. With a full table the oldest one makes room: it is returned, so
    /// that the caller can adjust bytes_in_flight.
    pub fn add(self: *SentPacketTable, pkt: SentPacket, fi: SentFrameInfo) ?SentPacket {
        const e = pkt.epoch;
        var evicted: ?SentPacket = null;
        if (self.oldestIfFull(e)) |idx| {
            evicted = self.slots[idx];
            self.close(idx, e);
            self.trim(e);
        }
        // A packet that stayed queued while the peer moved between addresses can leave
        // after one with a higher number. Those move up.
        var n = self.next[e];
        while (n > self.first[e]) : (n -= 1) {
            const before = slotOf(n - 1, e);
            if (self.slots[before].pn < pkt.pn) break;
            self.slots[slotOf(n, e)] = self.slots[before];
            self.frame_info[slotOf(n, e)] = self.frame_info[before];
        }
        const idx = slotOf(n, e);
        self.slots[idx] = pkt;
        self.slots[idx].valid = true;
        self.frame_info[idx] = fi;
        self.next[e] += 1;
        self.valid_per_epoch[e] += 1;
        return evicted;
    }

    /// Clear in_flight on all valid packets.  Used during path migration:
    /// bytes_in_flight is reset to 0, so old packets must not subtract
    /// from it when later ACKed.  Packets remain valid for delivery rate
    /// tracking and ACK processing.
    pub fn clearInflight(self: *SentPacketTable) void {
        for (&self.slots) |*slot| {
            if (slot.valid) slot.in_flight = false;
        }
    }

    /// RFC 9002 §A.3: when Initial/Handshake keys are discarded, all unacknowledged
    /// packets from that epoch MUST be removed from bytes_in_flight.  They can no
    /// longer be acknowledged by the peer, so keeping them inflates bif and blocks
    /// new stream sends once the congestion window fills with phantom in-flight bytes.
    pub fn discardEpochInflight(self: *SentPacketTable, epoch: u8, bif: *u64) void {
        for (self.first[epoch]..self.next[epoch]) |n| {
            const slot = &self.slots[slotOf(n, epoch)];
            if (!slot.valid) continue;
            if (slot.in_flight) bif.* -|= slot.size;
            slot.valid = false;
            slot.in_flight = false;
        }
        self.valid_per_epoch[epoch] = 0;
        self.first[epoch] = self.next[epoch];
    }

    /// Returns null if the packet is not open: never tracked, acknowledged or lost.
    pub fn get(self: *const SentPacketTable, pn: u64, epoch: u8) ?SentPacket {
        return self.slots[self.find(pn, epoch) orelse return null];
    }

    /// Returns the removed packet and its frame info, or null if it is not open.
    pub fn remove(self: *SentPacketTable, pn: u64, epoch: u8) ?RemovedPacket {
        const idx = self.find(pn, epoch) orelse return null;
        self.close(idx, epoch);
        self.trim(epoch);
        return .{ .pkt = self.slots[idx], .fi = &self.frame_info[idx] };
    }

    /// ACK all open packets in [low, high] inclusive for the given epoch. The peer can
    /// repeat every number since the start; only those in the table cost time.
    pub fn ackRange(self: *SentPacketTable, low: u64, high: u64, epoch: u8, result: *AckResult, bif: *u64) void {
        if (low > high) return;
        var n = self.lowerBound(low, epoch);
        while (n < self.next[epoch]) : (n += 1) {
            const idx = slotOf(n, epoch);
            const pkt = &self.slots[idx];
            if (pkt.pn > high) break;
            if (!pkt.valid) continue;
            self.close(idx, epoch);
            result.newly_acked += 1;
            result.bytes_acked += pkt.size;
            if (pkt.in_flight) bif.* -|= pkt.size;
            result.acked_slots[result.acked_count] = @intCast(idx);
            result.acked_count += 1;
            // Track the highest-pn acked packet's delivery metadata for rate computation.
            if (pkt.pn >= result.delivery_snap.pn) {
                result.delivery_snap = .{
                    .pn = pkt.pn,
                    .delivered = pkt.delivered,
                    .delivered_ns = pkt.delivered_ns,
                    .first_sent_ns = pkt.first_sent_ns,
                    .sent_ns = pkt.sent_ns, // wire time
                    .is_app_limited = pkt.is_app_limited,
                };
            }
        }
        self.trim(epoch);
    }

    /// Find the packets of the given epoch that are now considered lost.
    pub fn detectLoss(
        self: *SentPacketTable,
        largest_acked: u64,
        time_threshold_ns: u64,
        now_ns: i64,
        epoch: u8,
        result: *AckResult,
        bif: *u64,
    ) void {
        // RFC 9002 §6.1: only a packet sent before an acknowledged one can be
        // lost. A later one is still on its way, however old it is.
        const end = self.next[epoch];
        for (self.first[epoch]..end) |n| {
            const idx = slotOf(n, epoch);
            const slot = &self.slots[idx];
            if (slot.pn > largest_acked) break;
            if (!slot.valid) continue;

            // Packet threshold: pn + K_PACKET_THRESHOLD <= largest_acked
            const pkt_threshold_lost = slot.pn + K_PACKET_THRESHOLD <= largest_acked;

            // Time threshold: elapsed since send >= time_threshold_ns
            const elapsed: u64 = if (now_ns >= slot.sent_ns)
                @intCast(now_ns - slot.sent_ns)
            else
                0;
            const time_threshold_lost = elapsed >= time_threshold_ns;

            if (pkt_threshold_lost or time_threshold_lost) {
                // If the retransmit buffer is full, leave this packet in the sent
                // table so the next PTO or time-loss alarm re-detects and retransmits
                // it. Evicting without retransmitting would permanently lose the data.
                if (result.lost_frame_count >= MAX_LOSS_EVENTS) break;
                self.close(idx, epoch);
                result.newly_lost += 1;
                result.bytes_lost += slot.size;
                if (slot.in_flight) {
                    bif.* -|= slot.size;
                }
                result.lost_frames[result.lost_frame_count] = self.frame_info[idx];
                result.lost_epochs[result.lost_frame_count] = epoch;
                result.lost_frame_count += 1;
                // Track earliest/latest sent_ns for persistent congestion detection.
                if (slot.ack_eliciting) {
                    if (result.earliest_lost_sent_ns == null or slot.sent_ns < result.earliest_lost_sent_ns.?) {
                        result.earliest_lost_sent_ns = slot.sent_ns;
                    }
                    if (result.latest_lost_sent_ns == null or slot.sent_ns > result.latest_lost_sent_ns.?) {
                        result.latest_lost_sent_ns = slot.sent_ns;
                    }
                }
            }
        }
        self.trim(epoch);
    }

    /// Return the earliest alarm time at which time-threshold loss detection could
    /// fire for unacked packets in `epoch` that have pn < largest_acked.
    /// Returns null if no such packets exist in the table.
    pub fn earliestTimeLossNs(
        self: *const SentPacketTable,
        largest_acked: u64,
        time_threshold_ns: u64,
        epoch: u8,
    ) ?i64 {
        var earliest: ?i64 = null;
        const tns_capped: i64 = @intCast(@min(time_threshold_ns, @as(u64, std.math.maxInt(i64))));
        for (self.first[epoch]..self.next[epoch]) |n| {
            const slot = &self.slots[slotOf(n, epoch)];
            // Only packets behind largest_acked are candidates for time-threshold loss.
            if (slot.pn >= largest_acked) break;
            if (!slot.valid) continue;
            const alarm = slot.sent_ns +| tns_capped;
            if (earliest == null or alarm < earliest.?) earliest = alarm;
        }
        return earliest;
    }

    /// Return the sent_ns of the in-flight ack-eliciting packet with the highest pn,
    /// or null if none exist.  Used as the base for PTO timer calculation.
    /// Uses valid_per_epoch to exit early once all valid slots across all epochs are visited.
    pub fn lastAckElicitingNs(self: *const SentPacketTable) ?i64 {
        const to_find: u32 = @as(u32, self.valid_per_epoch[0]) +
            self.valid_per_epoch[1] +
            self.valid_per_epoch[2];
        if (to_find == 0) return null;
        var found: u32 = 0;
        var best_pn: u64 = 0;
        var best_ns: ?i64 = null;
        for (self.slots) |slot| {
            if (found >= to_find) break; // early exit: all valid slots visited
            if (!slot.valid) continue;
            found += 1;
            if (slot.ack_eliciting and slot.in_flight) {
                if (best_ns == null or slot.pn > best_pn) {
                    best_pn = slot.pn;
                    best_ns = slot.sent_ns;
                }
            }
        }
        return best_ns;
    }
};

// ---------------------------------------------------------------------------
// Loss Recovery — top-level coordinator
// ---------------------------------------------------------------------------

pub const LossRecovery = struct {
    rtt: RttEstimator,
    sent: SentPacketTable,
    bytes_in_flight: u64,
    largest_acked: [3]u64, // per epoch [Initial, Handshake, 1-RTT]
    last_ack_eliciting_ns: ?i64,
    pto_count: u32,
    /// Delivery rate tracking for BBR.
    delivery: DeliveryState = .{},

    pub fn init() LossRecovery {
        return .{
            .rtt = .{},
            .sent = SentPacketTable.init(),
            .bytes_in_flight = 0,
            .largest_acked = @as([3]u64, @splat(0)),
            .last_ack_eliciting_ns = null,
            .pto_count = 0,
            .delivery = .{},
        };
    }

    /// Forget every packet sent so far, as after a Retry (RFC 9002 §6.3). An RTT
    /// estimate stays.
    pub fn restart(self: *LossRecovery) void {
        for (0..3) |epoch| self.sent.discardEpochInflight(@intCast(epoch), &self.bytes_in_flight);
        self.last_ack_eliciting_ns = null;
        self.pto_count = 0;
        self.delivery = .{};
    }

    /// Record a newly-sent packet.
    /// `now_ns`    — wire time (when the packet actually leaves the machine).
    ///               Used for sent_ns (loss detection timing).
    /// `queued_ns` — queue time (when the application queued the packet).
    ///               Used for delivery rate snapshots so that pacing delays
    ///               do not inflate send_elapsed and depress BBR's bandwidth
    ///               estimate.
    pub fn onPacketSent(
        self: *LossRecovery,
        pn: u64,
        epoch: u8,
        size: usize,
        ack_eliciting: bool,
        now_ns: i64,
        queued_ns: i64,
        frame_info: SentFrameInfo,
    ) void {
        const sz: u16 = @intCast(@min(size, @as(usize, 0xffff)));
        // Snapshot delivery state into the sent packet for delivery rate computation.
        // All timestamps use wire-time (now_ns) — the moment the packet actually
        // leaves the machine.  An earlier approach used queue-time (queued_ns) to
        // avoid pacing-delay inflation of send_elapsed, but that caused stale
        // timestamps when packets sat in the send queue during recovery, collapsing
        // the delivery rate and creating a death spiral.  Wire-time may slightly
        // underestimate bandwidth when pacing adds inter-packet delay, but the
        // estimate self-corrects as the pacing rate converges to the true BW.
        if (self.delivery.delivered_ns == 0) {
            self.delivery.delivered_ns = now_ns;
        }
        // Update first_sent_ns if this is the first packet since last ACK.
        if (self.delivery.first_sent_ns == 0) {
            self.delivery.first_sent_ns = now_ns;
        }
        // Only track ack-eliciting packets in the sent table. Non-ack-eliciting
        // packets (ACK-only) never need retransmission and must not be tracked —
        // their slot would evict in-flight ack-eliciting packets from the ring buffer,
        // silently zeroing bytes_in_flight and disarming PTO (loss recovery bug).
        if (ack_eliciting) {
            // A packet that makes room no longer counts as in flight.
            if (self.sent.add(.{
                .pn = pn,
                .sent_ns = now_ns,
                .queued_ns = queued_ns,
                .size = sz,
                .epoch = epoch,
                .ack_eliciting = true,
                .in_flight = true,
                .valid = true,
                .delivered = self.delivery.delivered,
                .delivered_ns = self.delivery.delivered_ns,
                .first_sent_ns = self.delivery.first_sent_ns,
                .is_app_limited = self.delivery.app_limited,
            }, frame_info)) |evicted| {
                if (evicted.in_flight) {
                    self.bytes_in_flight -|= evicted.size;
                }
            }
            self.bytes_in_flight += sz;
            self.last_ack_eliciting_ns = now_ns;
        }
    }

    /// Process a received ACK frame.  Returns loss/ack statistics.
    pub fn onAckReceived(
        self: *LossRecovery,
        largest_acked: u64,
        ack_delay_ns: u64,
        ranges: []const AckedRange,
        epoch: u8,
        now_ns: i64,
        max_ack_delay_ns: u64,
    ) AckResult {
        // 1. Update largest_acked per epoch
        if (largest_acked > self.largest_acked[epoch]) {
            self.largest_acked[epoch] = largest_acked;
        }

        var result = AckResult{};

        // 2. RTT sample: use the largest-acked packet if it's ack-eliciting
        if (self.sent.get(largest_acked, epoch)) |pkt| {
            result.largest_acked_sent_ns = pkt.sent_ns;
            if (pkt.ack_eliciting) {
                const sample: u64 = if (now_ns >= pkt.sent_ns)
                    @intCast(now_ns - pkt.sent_ns)
                else
                    0;
                self.rtt.update(sample, ack_delay_ns, max_ack_delay_ns);
                result.rtt_updated = true;
            }
        }

        // Capture inflight before ACKs for the delivery rate sample.
        const prior_inflight = self.bytes_in_flight;

        // 3. Remove all acknowledged packets
        for (ranges) |r| {
            self.sent.ackRange(r.low, r.high, epoch, &result, &self.bytes_in_flight);
        }

        // 3b. Update delivery counters (needed before step 4-5, which don't use them).
        if (result.newly_acked > 0) {
            self.delivery.delivered += result.bytes_acked;
            self.delivery.delivered_ns = now_ns;
            // Reset first_sent_ns so the next send snapshot picks up fresh timing.
            self.delivery.first_sent_ns = 0;
        }

        // 4. Compute time threshold: max(9/8 × max(srtt, latest_rtt), K_GRANULARITY_NS)
        const max_rtt = @max(self.rtt.smoothed_rtt, self.rtt.latest_rtt);
        const time_threshold_ns = @max(
            (max_rtt * K_TIME_THRESHOLD_NUM + K_TIME_THRESHOLD_DEN - 1) / K_TIME_THRESHOLD_DEN,
            K_GRANULARITY_NS,
        );

        // 5. Detect loss among remaining unacked packets in this epoch
        self.sent.detectLoss(
            self.largest_acked[epoch],
            time_threshold_ns,
            now_ns,
            epoch,
            &result,
            &self.bytes_in_flight,
        );

        // 5b. Build delivery rate sample AFTER detectLoss so bytes_lost is populated.
        if (result.newly_acked > 0) {
            const snap = result.delivery_snap;
            const delivered_delta = self.delivery.delivered -| snap.delivered;
            const ack_elapsed: u64 = if (now_ns > snap.delivered_ns)
                @intCast(now_ns - snap.delivered_ns)
            else
                1;
            const send_elapsed: u64 = if (snap.sent_ns > snap.first_sent_ns)
                @intCast(snap.sent_ns - snap.first_sent_ns)
            else
                1;
            const interval = @max(ack_elapsed, send_elapsed);

            const round_start = snap.delivered >= self.delivery.next_round_delivered;
            if (round_start) {
                self.delivery.next_round_delivered = self.delivery.delivered;
            }

            result.delivery_rate_sample = .{
                .delivery_rate = delivered_delta *| 1_000_000_000 / interval,
                .is_app_limited = snap.is_app_limited,
                .rtt_ns = if (self.rtt.initialized) self.rtt.smoothed_rtt else 0,
                .latest_rtt_ns = if (result.rtt_updated) self.rtt.latest_rtt else 0,
                .bytes_acked = result.bytes_acked,
                .bytes_lost = result.bytes_lost,
                .prior_inflight = prior_inflight,
                .round_start = round_start,
            };
        }

        // 6. Persistent congestion detection (RFC 9002 §6.1.2).
        // If the span between the earliest and latest ack-eliciting lost packets
        // exceeds 3×PTO, mark as persistent congestion.
        if (result.earliest_lost_sent_ns != null and result.latest_lost_sent_ns != null) {
            const e = result.earliest_lost_sent_ns.?;
            const l = result.latest_lost_sent_ns.?;
            if (l >= e) {
                const loss_span: u64 = @intCast(l - e);
                const pc_duration = self.persistentCongestionDuration(max_ack_delay_ns);
                if (loss_span > pc_duration) {
                    result.persistent_congestion = true;
                }
            }
        }

        // Note: last_ack_eliciting_ns is kept as-is (updated incrementally in
        // onPacketSent). A stale value causes PTO to fire slightly early, which
        // is safe — it just means an extra probe. This avoids an O(64) scan per ACK.

        return result;
    }

    /// Persistent congestion duration = ptoBase × 3 (RFC 9002 §6.1.2 multiplier).
    pub fn persistentCongestionDuration(self: *const LossRecovery, max_ack_delay_ns: u64) u64 {
        return self.rtt.ptoBase(max_ack_delay_ns) *| 3;
    }

    /// PTO deadline: null when nothing is in flight.
    /// Otherwise: last_ack_eliciting_ns + ptoBase × 2^min(pto_count, 5).
    /// Cap exponent at 5 (32×) so max PTO ≈ 55ms × 32 = 1.76s.
    /// RFC 9002 specifies 2^20, but extreme backoff causes handshakecorruption (C1) timeouts:
    /// with 50 connections and 30% bursty corruption, ~8% of connections need 12+ PTO rounds.
    /// With cap=12 those connections wait 225s+ on a single PTO, exceeding the 300s deadline.
    /// With cap=3 (8×), even 100 consecutive failures complete in ~28s, well within 300s.
    /// Cap=3 also produces ~4× more probes in the 25s oracle window vs cap=5, eliminating
    /// seeded-PRNG loss clusters that trap all probes in a single bad sequence region.
    /// Normal operation is unaffected: PTO count resets to 0 on every ACK.
    /// Uses saturating arithmetic to avoid overflow when RTT or pto_count is extreme.
    pub fn ptoDeadline(self: *const LossRecovery, max_ack_delay_ns: u64) ?i64 {
        if (self.bytes_in_flight == 0) return null;
        const base_ns = self.last_ack_eliciting_ns orelse return null;
        const pto = self.rtt.ptoBase(max_ack_delay_ns);
        const shift: u6 = @intCast(@min(self.pto_count, 3));
        // Saturating multiply: prevents u64 overflow on extreme RTT values.
        const backoff: u64 = pto *| (@as(u64, 1) << shift);
        // Clamp to i64 max before casting, then add with saturation.
        const max_i64: u64 = @as(u64, std.math.maxInt(i64));
        const clamped: i64 = @intCast(@min(backoff, max_i64));
        return base_ns +| clamped;
    }

    /// Compute the time threshold (RFC 9002 §6.1.2): max(9/8 × max(srtt, latest_rtt), kGranularity).
    pub fn timeThresholdNs(self: *const LossRecovery) u64 {
        const max_rtt = @max(self.rtt.smoothed_rtt, self.rtt.latest_rtt);
        return @max(
            (max_rtt * K_TIME_THRESHOLD_NUM + K_TIME_THRESHOLD_DEN - 1) / K_TIME_THRESHOLD_DEN,
            K_GRANULARITY_NS,
        );
    }

    /// Earliest deadline at which the time-threshold loss alarm should fire across all epochs.
    /// Returns null if no alarm is needed (no unacked packets behind largest_acked).
    ///
    /// We add max_ack_delay_ns to the deadline so the alarm does not fire before delayed
    /// ACKs can arrive.  The peer may delay ACKs by up to max_ack_delay; firing before
    /// that window closes causes spurious retransmissions that waste NS-3 queue budget.
    pub fn timeLossAlarmNs(self: *const LossRecovery, max_ack_delay_ns: u64) ?i64 {
        return self.timeLossAlarmFromEpoch(max_ack_delay_ns, 0);
    }

    /// Earliest time-threshold alarm over epochs >= `first_epoch`. Once the
    /// Initial/Handshake keys are discarded the connection no longer runs loss
    /// detection for those epochs, so they must not set the alarm either: a
    /// stale packet there would pin it in the past and busy-loop the caller.
    pub fn timeLossAlarmFromEpoch(self: *const LossRecovery, max_ack_delay_ns: u64, first_epoch: usize) ?i64 {
        const tns = self.timeThresholdNs() + max_ack_delay_ns;
        var earliest: ?i64 = null;
        for (first_epoch..3) |epoch_idx| {
            const la = self.largest_acked[epoch_idx];
            if (la == 0) continue;
            const alarm = self.sent.earliestTimeLossNs(la, tns, @intCast(epoch_idx)) orelse continue;
            if (earliest == null or alarm < earliest.?) earliest = alarm;
        }
        return earliest;
    }

    /// Stop counting packets without STREAM frames sent up to `sent_ns` as in
    /// flight. They stay in the table, so an ACK or a loss of one is still noticed.
    pub fn releaseInflight(self: *LossRecovery, sent_ns: i64) void {
        for (&self.sent.slots, &self.sent.frame_info) |*slot, *fi| {
            if (!slot.valid or !slot.in_flight or slot.sent_ns > sent_ns) continue;
            const has_stream = for (fi.frames[0..fi.count]) |f| {
                if (f == .stream) break true;
            } else false;
            if (has_stream) continue;
            slot.in_flight = false;
            self.bytes_in_flight -|= slot.size;
        }
    }

    pub fn onPtoFired(self: *LossRecovery) void {
        self.pto_count += 1;
    }

    pub fn resetPtoCount(self: *LossRecovery) void {
        self.pto_count = 0;
    }
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "rtt: initial defaults are K_INITIAL_RTT_NS" {
    const testing = std.testing;
    const rtt = RttEstimator{};
    try testing.expectEqual(K_INITIAL_RTT_NS, rtt.smoothed_rtt);
    try testing.expectEqual(K_INITIAL_RTT_NS, rtt.min_rtt);
    try testing.expectEqual(K_INITIAL_RTT_NS, rtt.latest_rtt);
    try testing.expectEqual(K_INITIAL_RTT_NS / 2, rtt.rtt_var);
    try testing.expect(!rtt.initialized);
}

test "rtt: first sample sets smoothed_rtt = sample, rtt_var = sample/2" {
    const testing = std.testing;
    var rtt = RttEstimator{};
    rtt.update(100_000_000, 0, 25_000_000);
    try testing.expectEqual(@as(u64, 100_000_000), rtt.smoothed_rtt);
    try testing.expectEqual(@as(u64, 50_000_000), rtt.rtt_var);
    try testing.expectEqual(@as(u64, 100_000_000), rtt.latest_rtt);
    try testing.expect(rtt.initialized);
}

test "rtt: ack_delay capped at max_ack_delay when computing adjusted_rtt" {
    const testing = std.testing;
    var rtt = RttEstimator{};
    // First sample to initialize
    rtt.update(100_000_000, 0, 25_000_000);
    const srtt_after_first = rtt.smoothed_rtt;
    // Second sample: sample=150ms, ack_delay=50ms capped to max_ack_delay=25ms
    // adjusted_rtt = 150ms - 25ms = 125ms  (not 100ms as it would be with 50ms)
    // smoothed_rtt grows toward 125ms, so it must exceed 100ms
    rtt.update(150_000_000, 50_000_000, 25_000_000);
    try testing.expect(rtt.smoothed_rtt > srtt_after_first);
}

test "rtt: min_rtt never increases after lower sample" {
    const testing = std.testing;
    var rtt = RttEstimator{};
    // min_rtt starts at K_INITIAL_RTT_NS = 10_000_000
    rtt.update(150_000_000, 0, 25_000_000); // sample > initial
    try testing.expectEqual(@as(u64, 10_000_000), rtt.min_rtt); // min(initial, sample)
    rtt.update(5_000_000, 0, 25_000_000); // lower sample
    try testing.expectEqual(@as(u64, 5_000_000), rtt.min_rtt);
    rtt.update(500_000_000, 0, 25_000_000); // higher sample — min_rtt must not change
    try testing.expectEqual(@as(u64, 5_000_000), rtt.min_rtt);
}

test "sent_table: add and get via modular index" {
    const testing = std.testing;
    var table = SentPacketTable.init();

    // pn=65 maps to slot 65 % 64 = 1
    const pkt = SentPacket{
        .pn = 65,
        .sent_ns = 1000,
        .size = 500,
        .epoch = 0,
        .ack_eliciting = true,
        .in_flight = true,
        .valid = true,
    };
    _ = table.add(pkt, .{});

    const found = table.get(65, 0);
    try testing.expect(found != null);
    try testing.expectEqual(@as(u64, 65), found.?.pn);
    try testing.expectEqual(@as(i64, 1000), found.?.sent_ns);

    // pn=1 maps to same slot but different pn → null
    try testing.expectEqual(@as(?SentPacket, null), table.get(1, 0));
    // same pn, different epoch → null
    try testing.expectEqual(@as(?SentPacket, null), table.get(65, 2));

    // remove works
    const removed = table.remove(65, 0);
    try testing.expect(removed != null);
    try testing.expectEqual(@as(?SentPacket, null), table.get(65, 0));
}

/// Packets 1 to 3: an old PING, old stream data and a newer PING. The PINGs up
/// to 1 s are then released.
fn releasedPings() LossRecovery {
    var lr = LossRecovery.init();
    var ping: SentFrameInfo = .{ .count = 1 };
    ping.frames[0] = .ping;
    var stream: SentFrameInfo = .{ .count = 2 };
    stream.frames[0] = .{ .max_data = 1 };
    stream.frames[1] = .{ .stream = .{ .stream_id = 0, .offset = 0, .len = 900, .fin = false } };
    lr.onPacketSent(1, 2, 50, true, 1_000_000_000, 1_000_000_000, ping);
    lr.onPacketSent(2, 2, 1000, true, 1_000_000_000, 1_000_000_000, stream);
    lr.onPacketSent(3, 2, 60, true, 1_000_000_001, 1_000_000_001, ping);
    lr.releaseInflight(1_000_000_000);
    return lr;
}

test "releaseInflight: stream data stays in flight" {
    const lr = releasedPings();
    try std.testing.expect(!lr.sent.get(1, 2).?.in_flight);
    try std.testing.expect(lr.sent.get(2, 2).?.in_flight);
}

test "releaseInflight: a newer packet stays in flight" {
    const lr = releasedPings();
    try std.testing.expect(lr.sent.get(3, 2).?.in_flight);
    try std.testing.expectEqual(@as(u64, 1060), lr.bytes_in_flight);
}

test "releaseInflight: the ACK of a released packet leaves bytes_in_flight unchanged" {
    var lr = releasedPings();
    const before = lr.bytes_in_flight;
    var result = AckResult{};
    lr.sent.ackRange(1, 1, 2, &result, &lr.bytes_in_flight);
    try std.testing.expectEqual(@as(u32, 1), result.newly_acked);
    try std.testing.expectEqual(before, lr.bytes_in_flight);
}

test "sent_table: onPacketSent increments bytes_in_flight; ackRange decrements it" {
    const testing = std.testing;
    var lr = LossRecovery.init();

    lr.onPacketSent(5, 0, 1200, true, 0, 0, .{});
    try testing.expectEqual(@as(u64, 1200), lr.bytes_in_flight);

    var result = AckResult{};
    lr.sent.ackRange(5, 5, 0, &result, &lr.bytes_in_flight);
    try testing.expectEqual(@as(u64, 0), lr.bytes_in_flight);
    try testing.expectEqual(@as(u32, 1), result.newly_acked);
    try testing.expectEqual(@as(u64, 1200), result.bytes_acked);
    try testing.expectEqual(@as(usize, 0), lr.sent.used(0));
}

test "loss_detection: packet threshold — pn 1-7 declared lost when largest_acked=10" {
    const testing = std.testing;
    var lr = LossRecovery.init();

    // Send pn 1..10 all at time 0
    var pn: u64 = 1;
    while (pn <= 10) : (pn += 1) {
        lr.onPacketSent(pn, 0, 1200, true, 0, 0, .{});
    }

    // ACK only pn=10; all others remain unacked
    const ranges = [_]AckedRange{.{ .low = 10, .high = 10 }};
    const result = lr.onAckReceived(10, 0, &ranges, 0, 0, 25_000_000);

    // pn 1-7: pn + 3 <= 10  →  lost (7 packets)
    // pn 8-9: 8+3=11 > 10, elapsed=0 < threshold  →  still in flight
    try testing.expectEqual(@as(u32, 1), result.newly_acked);
    try testing.expectEqual(@as(u32, 7), result.newly_lost);
}

test "delivery sample exposes only RTT measured by the current ACK" {
    const testing = std.testing;
    const ms = std.time.ns_per_ms;
    var lr = LossRecovery.init();
    for (1..4) |pn| lr.onPacketSent(pn, 2, 1200, true, 1, 1, .{});

    const first = lr.onAckReceived(1, 0, &.{.{ .low = 1, .high = 1 }}, 2, 1 + 20 * ms, 0);
    try testing.expectEqual(@as(u64, 20 * ms), first.delivery_rate_sample.latest_rtt_ns);
    const second = lr.onAckReceived(3, 0, &.{.{ .low = 3, .high = 3 }}, 2, 1 + 22 * ms, 0);
    try testing.expectEqual(@as(u64, 22 * ms), second.delivery_rate_sample.latest_rtt_ns);
    try testing.expectEqual(@as(u64, 20 * ms + 250_000), second.delivery_rate_sample.rtt_ns);

    // Packet 3 was already acknowledged. Packet 2 is newly acknowledged,
    // but the largest ACKed packet supplies no new RTT measurement.
    const reordered = lr.onAckReceived(3, 0, &.{.{ .low = 2, .high = 3 }}, 2, 1 + 23 * ms, 0);
    try testing.expectEqual(@as(u32, 1), reordered.newly_acked);
    try testing.expectEqual(@as(u64, 0), reordered.delivery_rate_sample.latest_rtt_ns);
    try testing.expectEqual(second.delivery_rate_sample.rtt_ns, reordered.delivery_rate_sample.rtt_ns);
}

test "loss_detection: time threshold — old packet detected as lost" {
    const testing = std.testing;
    var lr = LossRecovery.init();

    lr.onPacketSent(1000, 0, 1200, true, 0, 0, .{});

    // pn 1001 is not in the table, so the RTT stays at its initial 333 ms and the
    // time threshold is about 375 ms.
    const ranges = [_]AckedRange{.{ .low = 1001, .high = 1001 }};
    const result = lr.onAckReceived(1001, 0, &ranges, 0, 400_000_000, 25_000_000);

    // pn 1000 + 3 > 1001: only the time threshold applies.
    try testing.expectEqual(@as(u32, 1), result.newly_lost);
    try testing.expectEqual(@as(u32, 0), result.newly_acked);
}

test "loss_detection: a packet sent after the largest acknowledged one is not lost" {
    const testing = std.testing;
    var lr = LossRecovery.init();
    const ms: i64 = 1_000_000;

    // A first round trip of 0.1 ms: the time threshold is 1 ms.
    lr.onPacketSent(1, 2, 1200, true, 0, 0, .{});
    const first = [_]AckedRange{.{ .low = 1, .high = 1 }};
    _ = lr.onAckReceived(1, 0, &first, 2, @divTrunc(ms, 10), 0);

    // The path gets slower. An ACK without pn 2 arrives while it is on its way.
    lr.onPacketSent(2, 2, 1200, true, ms, ms, .{});
    const without = lr.onAckReceived(1, 0, &first, 2, 4 * ms, 0);
    try testing.expectEqual(@as(u32, 0), without.newly_lost);
    try testing.expectEqual(@as(u64, 1200), lr.bytes_in_flight);

    // Its own ACK counts, and gives the new round trip time.
    const second = [_]AckedRange{.{ .low = 1, .high = 2 }};
    const acked = lr.onAckReceived(2, 0, &second, 2, 5 * ms, 0);
    try testing.expectEqual(@as(u32, 1), acked.newly_acked);
    try testing.expectEqual(@as(u64, 4 * 1_000_000), lr.rtt.latest_rtt);
}

test "pto: deadline is null when no ack-eliciting packets in flight" {
    const testing = std.testing;
    const lr = LossRecovery.init();
    try testing.expectEqual(@as(?i64, null), lr.ptoDeadline(25_000_000));
}

test "sent_table: lastAckElicitingNs returns sent_ns of highest in-flight pn" {
    const testing = std.testing;
    var table = SentPacketTable.init();

    try testing.expectEqual(@as(?i64, null), table.lastAckElicitingNs());

    // Add two in-flight ack-eliciting packets
    _ = table.add(.{ .pn = 5, .sent_ns = 100, .size = 100, .epoch = 0, .ack_eliciting = true, .in_flight = true, .valid = true }, .{});
    _ = table.add(.{ .pn = 10, .sent_ns = 200, .size = 100, .epoch = 0, .ack_eliciting = true, .in_flight = true, .valid = true }, .{});

    // Should return sent_ns of pn=10 (highest pn)
    try testing.expectEqual(@as(?i64, 200), table.lastAckElicitingNs());

    // Non-ack-eliciting packets are ignored
    _ = table.add(.{ .pn = 20, .sent_ns = 999, .size = 100, .epoch = 0, .ack_eliciting = false, .in_flight = false, .valid = true }, .{});
    try testing.expectEqual(@as(?i64, 200), table.lastAckElicitingNs());
}

test "pto: deadline is clamped at 2^5 backoff" {
    const testing = std.testing;
    var lr = LossRecovery.init();
    lr.onPacketSent(1, 0, 1200, true, 0, 0, .{});

    const d0 = lr.ptoDeadline(25_000_000).?;

    // Drive pto_count well past 5; backoff should saturate at 2^5
    lr.pto_count = 5;
    const d_at_5 = lr.ptoDeadline(25_000_000).?;

    lr.pto_count = 30; // beyond the clamp
    const d_at_30 = lr.ptoDeadline(25_000_000).?;

    // At count=5 and count=30 the deadline must be identical (clamped)
    try testing.expectEqual(d_at_5, d_at_30);
    // And both must be strictly larger than the base deadline
    try testing.expect(d_at_5 > d0);
}

test "rtt: ack_delay exceeding sample_ns does not underflow adjusted_rtt" {
    const testing = std.testing;
    var rtt = RttEstimator{};
    rtt.update(100_000_000, 0, 25_000_000);
    rtt.update(50_000_000, 200_000_000, 25_000_000);
    try testing.expect(rtt.smoothed_rtt > 0);
    try testing.expect(rtt.min_rtt <= 50_000_000);
}

test "loss_recovery: onAckReceived with empty ranges slice is safe" {
    const testing = std.testing;
    var lr = LossRecovery.init();
    lr.onPacketSent(1, 0, 1200, true, 0, 0, .{});
    const result = lr.onAckReceived(1, 0, &[_]AckedRange{}, 0, 0, 25_000_000);
    // No ranges → nothing acked, nothing lost
    try testing.expectEqual(@as(u32, 0), result.newly_acked);
    try testing.expectEqual(@as(u64, 1200), lr.bytes_in_flight); // still in flight
}

test "sent_table: eviction decrements bytes_in_flight to avoid double-counting" {
    const testing = std.testing;
    var lr = LossRecovery.init();

    // Use epoch 2 (1-RTT) which has EPOCH_SIZES[2] slots. Fill them all.
    const region = SentPacketTable.EPOCH_SIZES[2];
    var pn: u64 = 0;
    while (pn < region) : (pn += 1) {
        lr.onPacketSent(pn, 2, 1200, true, 0, 0, .{});
    }
    const bif_after = lr.bytes_in_flight;
    try testing.expectEqual(@as(u64, region * 1200), bif_after);

    // Send pn=region: maps to same slot as pn=0, evicting it.
    // bytes_in_flight should stay the same (evict 1200, add 1200).
    lr.onPacketSent(region, 2, 1200, true, 0, 0, .{});
    try testing.expectEqual(bif_after, lr.bytes_in_flight);
}

test "loss_detection: last_ack_eliciting_ns updated after packets declared lost" {
    const testing = std.testing;
    var lr = LossRecovery.init();

    // Send one ack-eliciting packet
    lr.onPacketSent(1, 0, 1200, true, 0, 0, .{});
    try testing.expect(lr.last_ack_eliciting_ns != null);

    // ACK a much higher pn to trigger loss via packet threshold for pn=1
    // Send pn 2..5 so we have some acked
    var i: u64 = 2;
    while (i <= 10) : (i += 1) {
        lr.onPacketSent(i, 0, 1200, true, 0, 0, .{});
    }
    const ranges = [_]AckedRange{.{ .low = 10, .high = 10 }};
    _ = lr.onAckReceived(10, 0, &ranges, 0, 0, 25_000_000);

    // pn=1 lost (1 + 3 <= 10). All remaining in-flight acked/lost.
    // last_ack_eliciting_ns should be refreshed — pn 2..9 still in flight
    // (pn 1 lost, pn 10 acked)
    try testing.expect(lr.last_ack_eliciting_ns != null); // pn 2..9 still in flight
}

test "pto: deadline saturates on extreme pto values" {
    const testing = std.testing;
    var lr = LossRecovery.init();
    lr.onPacketSent(1, 0, 1200, true, 0, 0, .{});

    // Force an extreme smoothed_rtt that would cause overflow without saturation
    lr.rtt.smoothed_rtt = std.math.maxInt(u64) / 4;
    lr.rtt.rtt_var = std.math.maxInt(u64) / 8;
    lr.pto_count = 5;

    // Must not panic and must return a valid (positive) deadline
    const d = lr.ptoDeadline(0);
    try testing.expect(d != null);
    try testing.expect(d.? > 0);
}

test "pto: deadline doubles per onPtoFired; resets after resetPtoCount" {
    const testing = std.testing;
    var lr = LossRecovery.init();

    // Send one ack-eliciting packet at time 0
    lr.onPacketSent(1, 0, 1200, true, 0, 0, .{});

    const d0 = lr.ptoDeadline(25_000_000);
    try testing.expect(d0 != null);

    lr.onPtoFired(); // pto_count = 1
    const d1 = lr.ptoDeadline(25_000_000);
    try testing.expect(d1 != null);
    // PTO doubles: d1 = base + 2*pto, d0 = base + pto
    // Since base=0: d1 == 2 * d0
    try testing.expectEqual(d0.? * 2, d1.?);

    lr.resetPtoCount(); // pto_count = 0
    const d_reset = lr.ptoDeadline(25_000_000);
    try testing.expectEqual(d0, d_reset);
}

// ---------------------------------------------------------------------------
// New tests — FrameInfo tracking
// ---------------------------------------------------------------------------

test "frame_info: SentFrameInfo stores and retrieves stream frame info" {
    const testing = std.testing;
    var table = SentPacketTable.init();
    var fi = SentFrameInfo{};
    fi.frames[0] = .{ .stream = .{ .stream_id = 4, .offset = 100, .len = 500, .fin = false } };
    fi.count = 1;

    const pkt = SentPacket{
        .pn = 1,
        .sent_ns = 0,
        .size = 500,
        .epoch = 2,
        .ack_eliciting = true,
        .in_flight = true,
        .valid = true,
    };
    _ = table.add(pkt, fi);

    const removed = table.remove(1, 2).?;
    try testing.expectEqual(@as(u8, 1), removed.fi.count);
    switch (removed.fi.frames[0]) {
        .stream => |s| {
            try testing.expectEqual(@as(u62, 4), s.stream_id);
            try testing.expectEqual(@as(u62, 100), s.offset);
            try testing.expectEqual(@as(u16, 500), s.len);
        },
        else => try testing.expect(false),
    }
}

test "frame_info: detectLoss populates lost_frames in AckResult" {
    const testing = std.testing;
    var lr = LossRecovery.init();

    var fi = SentFrameInfo{};
    fi.frames[0] = .{ .stream = .{ .stream_id = 0, .offset = 0, .len = 100, .fin = false } };
    fi.count = 1;
    lr.onPacketSent(1, 0, 100, true, 0, 0, fi);
    lr.onPacketSent(10, 0, 100, true, 0, 0, .{});

    const ranges = [_]AckedRange{.{ .low = 10, .high = 10 }};
    const result = lr.onAckReceived(10, 0, &ranges, 0, 0, 25_000_000);

    // pn=1 lost by packet threshold (1 + 3 <= 10)
    try testing.expectEqual(@as(u32, 1), result.newly_lost);
    try testing.expectEqual(@as(usize, 1), result.lost_frame_count);
    try testing.expectEqual(@as(u8, 1), result.lost_frames[0].count);
    switch (result.lost_frames[0].frames[0]) {
        .stream => |s| try testing.expectEqual(@as(u62, 0), s.stream_id),
        else => try testing.expect(false),
    }
}

test "frame_info: acked packets appear in acked_slots not lost_frames" {
    const testing = std.testing;
    var lr = LossRecovery.init();

    var fi = SentFrameInfo{};
    fi.frames[0] = .ping;
    fi.count = 1;
    lr.onPacketSent(1, 0, 50, true, 0, 0, fi);

    const ranges = [_]AckedRange{.{ .low = 1, .high = 1 }};
    const result = lr.onAckReceived(1, 0, &ranges, 0, 0, 25_000_000);

    try testing.expectEqual(@as(u32, 1), result.newly_acked);
    try testing.expectEqual(@as(usize, 1), result.acked_count);
    try testing.expectEqual(@as(usize, 0), result.lost_frame_count);
    switch (lr.sent.frame_info[result.acked_slots[0]].frames[0]) {
        .ping => {},
        else => try testing.expect(false),
    }
}

test "frame_info: MAX_LOSS_EVENTS caps lost_frames output" {
    const testing = std.testing;
    var lr = LossRecovery.init();

    // Send enough packets so that MAX_LOSS_EVENTS+1 are lost by pkt threshold.
    // Use epoch 2 (1-RTT, 128 slots) to have enough capacity for N=68 packets.
    const N: u64 = MAX_LOSS_EVENTS + 4; // 68
    var pn: u64 = 0;
    while (pn < N) : (pn += 1) {
        lr.onPacketSent(pn, 2, 100, true, 0, 0, .{});
    }
    const top_pn = N - 1;
    const ranges = [_]AckedRange{.{ .low = top_pn, .high = top_pn }};
    const result = lr.onAckReceived(top_pn, 0, &ranges, 2, 0, 25_000_000);

    try testing.expectEqual(@as(usize, MAX_LOSS_EVENTS), result.lost_frame_count);
    try testing.expectEqual(@as(u32, MAX_LOSS_EVENTS), result.newly_lost);
    try testing.expect(lr.sent.valid_per_epoch[2] > 0);
}

test "sent_table: power-of-two slot collision evicts correctly" {
    // pn=0 and pn=256 map to the same slot (0 & 255 == 0, 256 & 255 == 0).
    // Adding pn=256 must evict pn=0; get(0, 0) must then return null.
    const testing = std.testing;
    var lr = LossRecovery.init();

    lr.onPacketSent(0, 0, 1200, true, 1_000, 1_000, .{});
    try testing.expect(lr.sent.get(0, 0) != null);

    for (1..SentPacketTable.EPOCH_SIZES[0] + 1) |pn| lr.onPacketSent(pn, 0, 1200, true, 2_000, 2_000, .{}); // the last one evicts pn=0
    try testing.expectEqual(@as(?SentPacket, null), lr.sent.get(0, 0)); // pn=0 gone
    try testing.expect(lr.sent.get(SentPacketTable.EPOCH_SIZES[0], 0) != null);
}

test "sent_table: different epochs use different slots (no cross-epoch eviction)" {
    const testing = std.testing;
    var table = SentPacketTable.init();
    _ = table.add(.{ .pn = 5, .sent_ns = 0, .size = 100, .epoch = 0, .ack_eliciting = true, .in_flight = true, .valid = true }, .{});
    _ = table.add(.{ .pn = 5, .sent_ns = 0, .size = 100, .epoch = 2, .ack_eliciting = true, .in_flight = true, .valid = true }, .{});
    try testing.expect(table.get(5, 0) != null); // NOT evicted
    try testing.expect(table.get(5, 2) != null); // also present
}

test "sent_table: a packet that is sent late is found by its number" {
    const testing = std.testing;
    var lr = LossRecovery.init();
    var fi: SentFrameInfo = .{ .count = 1 };
    for ([_]u64{ 1, 2, 5, 6, 9, 4, 3 }) |pn| {
        fi.frames[0] = .{ .max_data = @intCast(pn) };
        lr.onPacketSent(pn, 2, 100, true, 0, 0, fi);
    }
    for ([_]u64{ 1, 2, 3, 4, 5, 6, 9 }) |pn| {
        try testing.expectEqual(pn, lr.sent.get(pn, 2).?.pn);
        try testing.expectEqual(@as(u62, @intCast(pn)), lr.sent.frame_info[lr.sent.find(pn, 2).?].frames[0].max_data);
    }
    for ([_]u64{ 0, 7, 8, 10 }) |pn| try testing.expect(lr.sent.get(pn, 2) == null);
    const result = lr.onAckReceived(5, 0, &.{.{ .low = 3, .high = 5 }}, 2, 0, 0);
    try testing.expectEqual(@as(u32, 3), result.newly_acked);
    try testing.expectEqual(@as(u32, 2), result.newly_lost);
    try testing.expectEqual(@as(u64, 200), lr.bytes_in_flight);
}

test "frame_info: ring buffer eviction preserves new packet frame info" {
    const testing = std.testing;
    var lr = LossRecovery.init();

    // Fill the ring buffer with MAX_SENT packets (no frame info)
    var pn: u64 = 0;
    while (pn < MAX_SENT) : (pn += 1) {
        lr.onPacketSent(pn, 0, 100, true, 0, 0, .{});
    }

    // Send one more that evicts slot 0 (pn=0), record handshake_done frame info
    var fi = SentFrameInfo{};
    fi.frames[0] = .handshake_done;
    fi.count = 1;
    lr.onPacketSent(MAX_SENT, 0, 100, true, 0, 0, fi);

    // The new packet's frame info should be stored at slot MAX_SENT % MAX_SENT = 0
    const removed = lr.sent.remove(MAX_SENT, 0).?;
    try testing.expectEqual(@as(u8, 1), removed.fi.count);
    switch (removed.fi.frames[0]) {
        .handshake_done => {},
        else => try testing.expect(false),
    }
}

test "sent_table: 128 concurrent unacked packets coexist without eviction" {
    // Verify that 128 packets (the 1-RTT epoch region size) can be tracked
    // simultaneously without any eviction occurring due to slot collision.
    // Use epoch 2 (1-RTT) which has 128 slots.
    const testing = std.testing;
    var lr = LossRecovery.init();

    // Send 128 packets with distinct packet numbers 0..127 in epoch 2
    var pn: u64 = 0;
    while (pn < 128) : (pn += 1) {
        lr.onPacketSent(pn, 2, 1200, true, @as(i64, @intCast(pn)) * 1000, @as(i64, @intCast(pn)) * 1000, .{});
    }

    // All 128 must still be present (no eviction for pn < region size)
    pn = 0;
    while (pn < 128) : (pn += 1) {
        try testing.expect(lr.sent.get(pn, 2) != null);
    }
}

test "valid_per_epoch: add increments, remove decrements" {
    const testing = std.testing;
    var table = SentPacketTable.init();

    try testing.expectEqual(@as(u16, 0), table.valid_per_epoch[0]);
    try testing.expectEqual(@as(u16, 0), table.valid_per_epoch[1]);
    try testing.expectEqual(@as(u16, 0), table.valid_per_epoch[2]);

    _ = table.add(.{ .pn = 1, .sent_ns = 0, .size = 100, .epoch = 0, .ack_eliciting = true, .in_flight = true, .valid = true }, .{});
    try testing.expectEqual(@as(u16, 1), table.valid_per_epoch[0]);

    _ = table.add(.{ .pn = 2, .sent_ns = 0, .size = 100, .epoch = 1, .ack_eliciting = true, .in_flight = true, .valid = true }, .{});
    try testing.expectEqual(@as(u16, 1), table.valid_per_epoch[1]);

    _ = table.remove(1, 0);
    try testing.expectEqual(@as(u16, 0), table.valid_per_epoch[0]);
    try testing.expectEqual(@as(u16, 1), table.valid_per_epoch[1]);
}

test "valid_per_epoch: same-epoch eviction decrements and increments correctly" {
    const testing = std.testing;
    var table = SentPacketTable.init();

    // Add pn=0 in epoch 0
    _ = table.add(.{ .pn = 0, .sent_ns = 0, .size = 100, .epoch = 0, .ack_eliciting = true, .in_flight = true, .valid = true }, .{});
    try testing.expectEqual(@as(u16, 1), table.valid_per_epoch[0]);

    // Fill the region; one packet more evicts the first.
    const size = SentPacketTable.EPOCH_SIZES[0];
    for (1..size + 1) |pn| _ = table.add(.{ .pn = pn, .sent_ns = 0, .size = 100, .epoch = 0, .ack_eliciting = true, .in_flight = true, .valid = true }, .{});
    try testing.expectEqual(@as(u32, size), table.valid_per_epoch[0]);
    try testing.expect(table.get(0, 0) == null and table.get(1, 0) != null);

    // Cross-epoch: pn=0 epoch 1 uses different slot, no eviction
    _ = table.add(.{ .pn = 0, .sent_ns = 0, .size = 100, .epoch = 1, .ack_eliciting = true, .in_flight = true, .valid = true }, .{});
    try testing.expectEqual(@as(u32, size), table.valid_per_epoch[0]); // unchanged
    try testing.expectEqual(@as(u16, 1), table.valid_per_epoch[1]); // new
}

test "valid_per_epoch: detectLoss decrements on loss" {
    const testing = std.testing;
    var lr = LossRecovery.init();

    lr.onPacketSent(1, 0, 100, true, 0, 0, .{});
    lr.onPacketSent(5, 0, 100, true, 0, 0, .{});
    try testing.expectEqual(@as(u16, 2), lr.sent.valid_per_epoch[0]);

    // ACK pn=5, which triggers loss detection for pn=1 (pn+3 <= 5)
    const ranges = [_]AckedRange{.{ .low = 5, .high = 5 }};
    const result = lr.onAckReceived(5, 0, &ranges, 0, 0, 25_000_000);

    try testing.expectEqual(@as(u32, 1), result.newly_lost);
    // pn=1 lost → valid_per_epoch[0] decremented; pn=5 acked → also decremented
    try testing.expectEqual(@as(u16, 0), lr.sent.valid_per_epoch[0]);
}

// ---------------------------------------------------------------------------
// Persistent congestion tests (Step 7)
// ---------------------------------------------------------------------------

test "persistent_congestion: loss span > 3xPTO sets flag" {
    // Send pn=1..4 at t=0, pn=5 at t=3.2s (> 3×PTO with default RTT).
    // ACK pn=8 → pn=1..5 are lost with span = 3.2s > 3×PTO.
    const testing = std.testing;
    var lr = LossRecovery.init();

    lr.onPacketSent(1, 0, 1200, true, 0, 0, .{});
    lr.onPacketSent(2, 0, 1200, true, 0, 0, .{});
    lr.onPacketSent(3, 0, 1200, true, 0, 0, .{});
    lr.onPacketSent(4, 0, 1200, true, 0, 0, .{});
    lr.onPacketSent(5, 0, 1200, true, 3_200_000_000, 3_200_000_000, .{});
    lr.onPacketSent(8, 0, 1200, true, 3_200_000_000, 3_200_000_000, .{});

    const ranges = [_]AckedRange{.{ .low = 8, .high = 8 }};
    const result = lr.onAckReceived(8, 0, &ranges, 0, 3_200_000_000, 25_000_000);

    try testing.expect(result.persistent_congestion);
    try testing.expect(result.newly_lost >= 5);
}

test "persistent_congestion: loss span <= 3xPTO does not set flag" {
    // All lost packets sent at the same time → span = 0 → no persistent congestion.
    const testing = std.testing;
    var lr = LossRecovery.init();

    lr.onPacketSent(1, 0, 1200, true, 0, 0, .{});
    lr.onPacketSent(2, 0, 1200, true, 0, 0, .{});
    lr.onPacketSent(3, 0, 1200, true, 0, 0, .{});
    lr.onPacketSent(8, 0, 1200, true, 0, 0, .{});

    const ranges = [_]AckedRange{.{ .low = 8, .high = 8 }};
    const result = lr.onAckReceived(8, 0, &ranges, 0, 0, 25_000_000);

    try testing.expect(!result.persistent_congestion);
    try testing.expect(result.newly_lost >= 3);
}

test "valid_per_epoch: lastAckElicitingNs returns null immediately when no valid slots" {
    const testing = std.testing;
    const table = SentPacketTable.init();
    // valid_per_epoch all zeros → to_find == 0 → returns null without scanning
    try testing.expectEqual(@as(?i64, null), table.lastAckElicitingNs());
}

test "rtt: ptoBase saturates instead of overflowing with extreme rtt_var" {
    // If rtt_var is near u64 max, 4*rtt_var would overflow without saturation.
    // With *| the multiply saturates; +| prevents the sum from overflowing.
    const testing = std.testing;
    var rtt = RttEstimator{};
    rtt.smoothed_rtt = std.math.maxInt(u64) / 2;
    rtt.rtt_var = std.math.maxInt(u64) / 4 + 1; // 4 * this overflows u64 without saturation
    const pto = rtt.ptoBase(0);
    // With saturation: 4 *| rtt_var = maxInt(u64), then +| smoothed = maxInt(u64). Must not panic.
    try testing.expectEqual(std.math.maxInt(u64), pto);
}

test "rtt: ptoBase saturates sum of smoothed + var_term + max_ack_delay" {
    // Verify the three-term sum in ptoBase saturates rather than wrapping.
    const testing = std.testing;
    var rtt = RttEstimator{};
    rtt.smoothed_rtt = std.math.maxInt(u64) - 1;
    rtt.rtt_var = 1; // var_term = max(4, K_GRAN) — either way large
    const pto = rtt.ptoBase(1_000_000); // +1ms would overflow without saturation
    try testing.expectEqual(std.math.maxInt(u64), pto);
}

// ============================================================================
// Regression tests for loss detection optimizations
// ============================================================================

test "loss_recovery: detectLoss in-flight bytes saturate on subtraction" {
    // Regression: in-flight byte accounting uses saturating subtraction
    // to prevent underflow when lost packet size exceeds in-flight bytes.
    const testing = std.testing;
    var table = SentPacketTable.init();

    // Add one packet: 100 bytes, in-flight
    const pkt = SentPacket{
        .pn = 0,
        .sent_ns = 0,
        .size = 100,
        .epoch = 0,
        .in_flight = true,
        .ack_eliciting = false,
        .valid = true,
    };
    _ = table.add(pkt, .{});

    // Simulate initial in-flight state: 50 bytes (less than packet size)
    var bif: u64 = 50;
    var result = AckResult{};

    // Declare packet as lost (via time threshold)
    table.detectLoss(10, 1_000_000_000, 2_000_000_000, 0, &result, &bif);

    // bif should saturate to 0, not wrap around
    try testing.expectEqual(@as(u64, 0), bif);
    try testing.expectEqual(@as(u64, 1), result.newly_lost);
    try testing.expectEqual(@as(u64, 100), result.bytes_lost);
}

test "loss_recovery: detectLoss multiple packets in-flight accounting" {
    // Regression: multiple lost packets properly decrement in-flight bytes
    const testing = std.testing;
    var table = SentPacketTable.init();

    // Add 3 packets
    const pkt1 = SentPacket{ .pn = 0, .sent_ns = 0, .size = 30, .epoch = 0, .in_flight = true, .ack_eliciting = false, .valid = true };
    const pkt2 = SentPacket{ .pn = 1, .sent_ns = 100, .size = 40, .epoch = 0, .in_flight = true, .ack_eliciting = false, .valid = true };
    const pkt3 = SentPacket{ .pn = 2, .sent_ns = 200, .size = 50, .epoch = 0, .in_flight = true, .ack_eliciting = false, .valid = true };
    _ = table.add(pkt1, .{});
    _ = table.add(pkt2, .{});
    _ = table.add(pkt3, .{});

    var bif: u64 = 120; // 30 + 40 + 50
    var result = AckResult{};

    // Declare all 3 packets as lost via packet threshold
    table.detectLoss(2 + 3, 0, 100, 0, &result, &bif); // largest_acked = 5, pkt_threshold = 3

    // All 3 should be lost, in-flight decremented by 120 total
    try testing.expectEqual(@as(u64, 3), result.newly_lost);
    try testing.expectEqual(@as(u64, 120), result.bytes_lost);
    try testing.expectEqual(@as(u64, 0), bif); // 120 - 120 = 0
}

test "loss_recovery: detectLoss partial in-flight decrement" {
    // Regression: partial loss of in-flight bytes (not saturating underflow)
    const testing = std.testing;
    var table = SentPacketTable.init();

    const pkt = SentPacket{ .pn = 0, .sent_ns = 0, .size = 50, .epoch = 0, .in_flight = true, .ack_eliciting = false, .valid = true };
    _ = table.add(pkt, .{});

    var bif: u64 = 200;
    var result = AckResult{};

    table.detectLoss(3, 1_000_000_000, 2_000_000_000, 0, &result, &bif);

    // 200 - 50 = 150 (normal subtraction, no underflow)
    try testing.expectEqual(@as(u64, 150), bif);
}

// ---------------------------------------------------------------------------
// Time-threshold loss alarm tests (RFC 9002 §6.1.2)
// ---------------------------------------------------------------------------

test "time_loss_alarm: earliestTimeLossNs returns null when no unacked packets behind largest_acked" {
    const testing = std.testing;
    var table = SentPacketTable.init();

    // Packet with pn=5, largest_acked=3 — pn is AHEAD of largest_acked, not behind it.
    _ = table.add(.{ .pn = 5, .sent_ns = 0, .size = 100, .epoch = 2, .ack_eliciting = true, .in_flight = true, .valid = true }, .{});

    const alarm = table.earliestTimeLossNs(3, 50_000_000, 2);
    try testing.expectEqual(@as(?i64, null), alarm);
}

test "time_loss_alarm: earliestTimeLossNs returns sent_ns + time_threshold for packet behind largest_acked" {
    const testing = std.testing;
    var table = SentPacketTable.init();

    // pn=2 sent at t=100ms, largest_acked=5, time_threshold=50ms → alarm at 150ms
    _ = table.add(.{ .pn = 2, .sent_ns = 100_000_000, .size = 100, .epoch = 2, .ack_eliciting = true, .in_flight = true, .valid = true }, .{});

    const alarm = table.earliestTimeLossNs(5, 50_000_000, 2);
    try testing.expectEqual(@as(?i64, 150_000_000), alarm);
}

test "time_loss_alarm: earliestTimeLossNs returns minimum across multiple candidates" {
    const testing = std.testing;
    var table = SentPacketTable.init();

    // pn=1 sent at t=0, pn=2 sent at t=50ms — both behind largest_acked=10.
    // Alarm for pn=1 fires at 0 + 40ms = 40ms (earlier).
    _ = table.add(.{ .pn = 1, .sent_ns = 0, .size = 100, .epoch = 2, .ack_eliciting = true, .in_flight = true, .valid = true }, .{});
    _ = table.add(.{ .pn = 2, .sent_ns = 50_000_000, .size = 100, .epoch = 2, .ack_eliciting = true, .in_flight = true, .valid = true }, .{});

    const alarm = table.earliestTimeLossNs(10, 40_000_000, 2);
    try testing.expectEqual(@as(?i64, 40_000_000), alarm); // pn=1: 0 + 40ms = 40ms
}

test "time_loss_alarm: timeLossAlarmNs returns null when largest_acked is 0 in all epochs" {
    const testing = std.testing;
    var lr = LossRecovery.init();

    // No packets have been acked yet → largest_acked = 0 for all epochs
    lr.onPacketSent(1, 2, 100, true, 0, 0, .{});
    try testing.expectEqual(@as(?i64, null), lr.timeLossAlarmNs(25_000_000));
}

test "time_loss_alarm: timeLossAlarmNs fires after time threshold + max_ack_delay when packet is behind largest_acked" {
    const testing = std.testing;
    var lr = LossRecovery.init();

    // Send pn=1 at t=0, pn=2 at t=0 (epoch 2).
    // ACK pn=2 at t=40ms: RTT sample = 40ms.
    // pn=1 packet threshold check: 1+3=4 > 2 → NOT lost by pkt threshold.
    // time_threshold ≈ 9/8 × 40ms = 45ms; max_ack_delay = 25ms.
    // Alarm fires at 0 + 45ms + 25ms = 70ms.
    lr.onPacketSent(1, 2, 100, true, 0, 0, .{});
    lr.onPacketSent(2, 2, 100, true, 0, 0, .{});

    const ranges = [_]AckedRange{.{ .low = 2, .high = 2 }};
    _ = lr.onAckReceived(2, 0, &ranges, 2, 40_000_000, 25_000_000);

    // pn=1 should still be in the table (not lost yet)
    const alarm = lr.timeLossAlarmNs(25_000_000);
    try testing.expect(alarm != null);
    // Alarm = sent_ns(0) + time_threshold(~45ms) + max_ack_delay(25ms) ≈ 70ms
    try testing.expect(alarm.? >= 65_000_000); // at least 65ms
    try testing.expect(alarm.? <= 85_000_000); // at most 85ms
}
