//! Stream and CRYPTO data under packet loss (RFC 9000 §13, RFC 9002): lost data
//! is sent again, and only packets whose data was recorded are acknowledged.

const std = @import("std");
const testing = std.testing;
const conn_mod = @import("connection.zig");
const stream_mod = @import("stream.zig");
const crypto = @import("crypto.zig");
const frame = @import("frame.zig");
const packet = @import("packet.zig");
const cid_mod = @import("connection_id.zig");
const NetSim = @import("netsim.zig").NetSim;
const SentTable = @import("loss_recovery.zig").SentPacketTable;
const Conn = conn_mod.Connection(16);
const SocketAddr = conn_mod.SocketAddr;

const CLIENT_ADDR: SocketAddr = .{ .v4 = .{ .addr = .{ 127, 0, 0, 1 }, .port = 12345 } };
const SERVER_ADDR: SocketAddr = .{ .v4 = .{ .addr = .{ 127, 0, 0, 1 }, .port = 4433 } };

fn patternByte(sender: usize, id: u62, offset: usize) u8 {
    return @truncate(sender *% 97 +% id *% 41 +% offset *% 31 +% offset / 256);
}

/// One direction of one stream, as the two applications see it.
const Flow = struct { queued: usize = 0, read: usize = 0, ended: bool = false };

/// A handshaken client and server on a simulated network.
const Pair = struct {
    const STREAMS = 3;

    sim: NetSim,
    ends: [2]Conn,
    /// flows[i][s]: data that ends[i] sends on stream 4 * s.
    flows: [2][STREAMS]Flow = @splat(@splat(.{})),
    /// Source address of the client's packets, as the server sees it.
    client_addr: SocketAddr = CLIENT_ADDR,
    /// Steps in a row that neither moved the clock nor delivered a packet.
    idle_steps: usize = 0,

    fn create(io: std.Io, seed: u64) !*Pair {
        const p = try testing.allocator.create(Pair);
        errdefer testing.allocator.destroy(p);
        p.* = .{ .sim = NetSim.init(.{ .seed = seed, .delay_ns = 10_000_000 }), .ends = undefined };
        p.ends[0] = try Conn.connect(.{ .insecure_skip_server_verification = true }, io);
        p.ends[1] = try Conn.accept(.{}, io);
        try testing.expect(try p.sim.runPairHandshake(&p.ends[0], &p.ends[1], io));
        try p.sim.runPairIdle(&p.ends[0], &p.ends[1], io);
        return p;
    }

    fn destroy(p: *Pair) void {
        for (&p.ends) |*c| c.deinit();
        testing.allocator.destroy(p);
    }

    fn queue(p: *Pair, i: usize, s: usize, len: usize, total: usize) bool {
        const id: u62 = @intCast(4 * s);
        const flow = &p.flows[i][s];
        var buf: [1200]u8 = undefined;
        const n = @min(len, total - flow.queued);
        for (buf[0..n], flow.queued..) |*b, at| b.* = patternByte(i, id, at);
        p.ends[i].streamSend(id, buf[0..n], flow.queued + n == total) catch return false;
        flow.queued += n;
        return true;
    }

    /// Read what arrived from ends[i] on stream `s` and check it.
    fn readAll(p: *Pair, i: usize, s: usize, total: usize) !void {
        const id: u62 = @intCast(4 * s);
        const flow = &p.flows[i][s];
        const receiver = &p.ends[1 - i];
        var buf: [2048]u8 = undefined;
        while (true) {
            const n = receiver.streamRecv(id, &buf);
            if (n == 0) break;
            try testing.expect(!flow.ended);
            for (buf[0..n], flow.read..) |b, at| try testing.expectEqual(patternByte(i, id, at), b);
            flow.read += n;
        }
        if (!flow.ended and receiver.streamFinished(id)) {
            try testing.expectEqual(total, flow.read);
            flow.ended = true;
        }
    }

    fn flush(p: *Pair) void {
        p.sim.drainEndpointSend(&p.ends[0], .c2s);
        p.sim.drainEndpointSend(&p.ends[1], .s2c);
    }

    fn checkEvents(p: *Pair) !void {
        for (&p.ends) |*c| {
            while (c.pollEvent()) |ev| switch (ev) {
                .connection_closed => |e| {
                    std.debug.print("closed with 0x{x}\n", .{e.error_code});
                    return error.Closed;
                },
                .idle_timed_out => return error.IdleTimeout,
                else => {},
            };
        }
    }

    /// Advance to the next event. The caller has flushed both ends.
    fn step(p: *Pair, io: std.Io) !void {
        var next = p.sim.nextDeliveryTime();
        for (&p.ends) |*c| {
            if (c.nextTimeout()) |t| next = @min(next orelse t, t);
        }
        const before = p.sim.now_ns;
        p.sim.advanceTo(next orelse return error.NoTimer);
        p.idle_steps = if (p.sim.now_ns > before) 0 else p.idle_steps + 1;
        if (p.idle_steps > 20) return error.TimerInThePast;
        for (&p.ends) |*c| {
            if (c.nextTimeout()) |t| if (t <= p.sim.now_ns) c.tick(p.sim.now_ns);
        }
        try p.checkEvents();
        const due = p.sim.nextDeliveryTime() orelse return;
        if (due > p.sim.now_ns) return;
        p.idle_steps = 0;
        const pkt = p.sim.deliver().?;
        const to: usize = if (pkt.dir == .c2s) 1 else 0;
        try p.ends[to].receive(pkt.data, if (to == 1) p.client_addr else SERVER_ADDR, p.sim.now_ns, 0, io);
        try p.checkEvents();
    }
};

/// A connection with fixed 1-RTT keys, for packets built by the test.
const Receiver = struct {
    const keys: crypto.PacketKeys = .{ .key = @splat(0xaa), .iv = @splat(0xbb), .hp = @splat(0xcc), .suite = .aes_128_gcm };

    conn: Conn,
    /// Receive buffers, used in turn. A slice borrowed from one packet has to be
    /// saved when the next packet arrives.
    wire: [2][1500]u8 = undefined,
    now: i64 = 1_000_000_000,

    fn create(io: std.Io) !*Receiver {
        return createAs(.server, io);
    }

    fn createAs(role: enum { server, client }, io: std.Io) !*Receiver {
        const r = try testing.allocator.create(Receiver);
        errdefer testing.allocator.destroy(r);
        r.* = .{ .conn = switch (role) {
            .server => try Conn.accept(.{}, io),
            .client => try Conn.connect(.{ .insecure_skip_server_verification = true }, io),
        } };
        if (role == .client) {
            r.conn.sq_head = r.conn.sq_tail; // no handshake
            r.conn.bytes_queued = 0;
            r.conn.handshake_confirmed = true;
        }
        r.conn.hot.state = .established;
        r.conn.app_keys = .{ .client = keys, .server = keys };
        r.conn.path_validated = true;
        r.conn.peer_addr = CLIENT_ADDR;
        // No handshake, so no transport parameters of a peer.
        r.conn.peer_max_streams_bidi = 100;
        r.conn.peer_max_streams_uni = 100;
        return r;
    }

    fn destroy(r: *Receiver) void {
        r.conn.deinit();
        testing.allocator.destroy(r);
    }

    fn deliver(r: *Receiver, pn: u32, frames: []const frame.Frame, io: std.Io) !void {
        try r.deliverAny(pn, frames, io);
        try testing.expect(!r.conn.isClosed());
    }

    /// Deliver a packet that closes the connection with `code`.
    fn deliverBad(r: *Receiver, pn: u32, code: u62, frames: []const frame.Frame, io: std.Io) !void {
        while (r.conn.pollEvent()) |_| {}
        try r.deliverAny(pn, frames, io);
        while (r.conn.pollEvent()) |ev| switch (ev) {
            .connection_closed => |e| return testing.expectEqual(code, e.error_code),
            else => {},
        };
        return error.NotClosed;
    }

    fn deliverAny(r: *Receiver, pn: u32, frames: []const frame.Frame, io: std.Io) !void {
        var plain: [1400]u8 = undefined;
        var len: usize = 0;
        for (frames) |f| len += frame.encodeFrame(plain[len..], f);
        while (len < 8) len += frame.encodeFrame(plain[len..], .{ .padding = 1 });
        const wire = &r.wire[pn % 2];
        const hdr = packet.encodeShortHeader(wire, &r.conn.local_cid.bytes, pn, false);
        crypto.encryptPayload(keys, pn, wire[0..hdr], plain[0..len], wire[hdr..][0 .. len + 16]);
        crypto.applyHeaderProtection(keys, &wire[0], wire[hdr - 4 ..][0..4], wire[hdr..][0..16]);
        try r.conn.receive(wire[0 .. hdr + len + 16], CLIENT_ADDR, r.now, 0, io);
    }

    /// Whether the newest ACK in the send queue covers `pn`.
    fn acked(r: *Receiver, pn: u64) !bool {
        var out: [1500]u8 = undefined;
        var covered = false;
        while (true) {
            const n = r.conn.send(&out, r.now);
            if (n == 0) return covered;
            const data = out[0..n];
            const pn_off = 1 + @as(usize, r.conn.peer_scid_len);
            _ = crypto.removeHeaderProtection(keys, &data[0], data[pn_off..][0..4], data[pn_off + 4 ..][0..16]);
            const parsed = try packet.parseShortHeader(data, r.conn.peer_scid_len);
            const start = parsed.consumed - parsed.header.payload.len;
            const len = try crypto.decryptPayloadInPlace(keys, parsed.header.packet_number, data[0..start], data[start..]);
            var pos: usize = 0;
            while (pos < len) {
                const f = try frame.parseFrame(data[start..][pos..len]);
                pos += f.consumed;
                if (f.frame != .ack) continue;
                covered = false;
                var high: u64 = f.frame.ack.largest_acked;
                for (f.frame.ack.ranges[0..f.frame.ack.range_count], 0..) |range, i| {
                    if (i > 0) high -= @as(u64, range.gap) + 2;
                    const low = high - range.ack_range;
                    if (pn >= low and pn <= high) covered = true;
                    high = low;
                }
            }
        }
    }
};

fn streamFrame(id: u62, offset: usize, data: []const u8, fin: bool) frame.Frame {
    return .{ .stream = .{ .stream_id = id, .offset = @intCast(offset), .fin = fin, .data = data } };
}

/// Acknowledge `first`, `first + 2`, ... up to `last`, one packet at a time.
fn ackEverySecond(c: *Conn, first: u64, last: u64) !void {
    var pn = first;
    while (pn <= last) : (pn += 2) try ackPacket(c, pn);
}

fn ackPacket(c: *Conn, pn: u64) !void {
    const ranges: [32]frame.AckRange = @splat(.{ .gap = 0, .ack_range = 0 });
    try c.processAck(.{
        .largest_acked = @intCast(pn),
        .ack_delay = 0,
        .ranges = ranges,
        .range_count = 1,
        .ect0 = 0,
        .ect1 = 0,
        .ecn_ce = 0,
        .has_ecn = false,
    }, 2);
}

fn ackSpan(c: *Conn, low: u64, high: u64) !void {
    var ranges: [32]frame.AckRange = @splat(.{ .gap = 0, .ack_range = 0 });
    ranges[0].ack_range = @intCast(high - low);
    try c.processAck(.{
        .largest_acked = @intCast(high),
        .ack_delay = 0,
        .ranges = ranges,
        .range_count = 1,
        .ect0 = 0,
        .ect1 = 0,
        .ecn_ce = 0,
        .has_ecn = false,
    }, 2);
}

/// Send `frames` frames of 90 bytes and lose every second one, then acknowledge
/// all that is sent afterwards until the whole stream is acknowledged.
fn loseEverySecond(frames: usize, cwnd: u64) !void {
    const io = testing.io;
    const p = try Pair.create(io, 1);
    defer p.destroy();
    const c = &p.ends[0];
    c.congestion.cwnd = 1 << 20;
    const total = frames * 90;
    const first = c.hot.tx_pn[2];
    const st = (try c.streams.getOrCreate(0)).?;
    st.send_max = 1 << 20;
    var now = p.sim.now_ns;
    var out: [1500]u8 = undefined;
    while (p.flows[0][0].queued < total) {
        try testing.expect(p.queue(0, 0, 90, total));
        while (c.sq_head != c.sq_tail) {
            if (c.send(&out, now) == 0) now += 100_000;
        }
    }
    const sent = c.hot.tx_pn[2];
    now += 20_000_000;
    c.current_time_ns = now;
    c.congestion.cwnd = cwnd;
    try ackEverySecond(c, first + 1, sent - 1);

    var next = sent;
    var rounds: usize = 0;
    while (st.send_acked < total or !st.fin_acked) : (rounds += 1) {
        try testing.expect(rounds < 5000);
        try testing.expect(c.stream_pending_retx_count <= c.stream_pending_retx.len);
        const progress = c.send(&out, now) > 0;
        if (progress) {
            now += 20_000_000;
            c.current_time_ns = now;
            while (next < c.hot.tx_pn[2] and c.loss.sent.get(next, 2) != null) : (next += 1) try ackPacket(c, next);
            continue;
        }
        // Something is still owed, so a timer well before the idle timeout runs.
        const due = c.nextTimeout().?;
        try testing.expect(due < now + 2_000_000_000);
        now = @max(now, due);
        c.tick(now);
    }
}

test "loss: more separate lost frames than the retransmission list holds are all sent again" {
    try loseEverySecond(300, 4_000);
    try loseEverySecond(700, 4_000);
}

test "loss: a packet is acknowledged only when its stream data was recorded" {
    const io = testing.io;
    const r = try Receiver.create(io);
    defer r.destroy();
    var data: [30]u8 = undefined;
    // Every second 10-byte segment arrives until one more gap cannot be kept.
    var pn: u32 = 0;
    var offset: usize = 10;
    while (true) : (pn += 1) {
        for (data[0..10], offset..) |*b, at| b.* = patternByte(0, 0, at);
        try r.deliver(pn, &.{streamFrame(0, offset, data[0..10], false)}, io);
        if (!try r.acked(pn)) break;
        offset += 20;
        try testing.expect(offset < stream_mod.STREAM_BUF_SIZE);
    }
    try testing.expectEqual(stream_mod.MAX_GAPS, r.conn.streams.get(0).?.gap_list.count);

    // A packet in which only the first frame fits is not acknowledged either,
    // nor is one that is processed a second time.
    for (data[0..20], 0..) |*b, at| b.* = patternByte(0, 0, at);
    pn += 1;
    const other = [_]u8{ 7, 7, 7 };
    try r.deliver(pn, &.{ streamFrame(4, 0, &other, false), streamFrame(0, offset + 20, data[0..10], false) }, io);
    try testing.expect(!try r.acked(pn));
    try r.deliver(pn, &.{ streamFrame(4, 0, &other, false), streamFrame(0, offset + 20, data[0..10], false) }, io);
    try testing.expect(!try r.acked(pn));
    var out: [64]u8 = undefined;
    try testing.expectEqual(@as(usize, 3), r.conn.streamRecv(4, &out));

    // Later packets are, and the missing data is accepted once a gap closes.
    pn += 1;
    try r.deliver(pn, &.{streamFrame(0, 0, data[0..10], false)}, io);
    try testing.expect(try r.acked(pn));
    try testing.expect(!try r.acked(pn - 1));
    pn += 1;
    for (data[0..10], offset..) |*b, at| b.* = patternByte(0, 0, at);
    try r.deliver(pn, &.{streamFrame(0, offset, data[0..10], false)}, io);
    try testing.expect(try r.acked(pn));
}

test "loss: a packet is acknowledged only when its CRYPTO data was recorded" {
    const io = testing.io;
    const r = try Receiver.create(io);
    defer r.destroy();
    const data: [10]u8 = @splat(4);
    // Sixteen fragments behind a missing one are kept; repeating one takes no room.
    var pn: u32 = 0;
    while (pn < 17) : (pn += 1) {
        const offset: u62 = 20 * (1 + @as(u62, @min(pn, 15)));
        try r.deliver(pn, &.{.{ .crypto = .{ .offset = offset, .data = &data } }}, io);
        try testing.expect(try r.acked(pn));
    }
    try r.deliver(pn, &.{.{ .crypto = .{ .offset = 1000, .data = &data } }}, io);
    try testing.expect(!try r.acked(pn));
}

test "loss: two streams that start in one packet keep their data" {
    const io = testing.io;
    const r = try Receiver.create(io);
    defer r.destroy();
    try r.deliver(0, &.{ streamFrame(0, 0, "first", false), streamFrame(4, 0, "second", false) }, io);
    try r.deliver(1, &.{ .ping, .{ .padding = 100 } }, io);
    try r.deliver(2, &.{ .ping, .{ .padding = 100 } }, io);
    var out: [16]u8 = undefined;
    try testing.expectEqualStrings("first", out[0..r.conn.streamRecv(0, &out)]);
    try testing.expectEqualStrings("second", out[0..r.conn.streamRecv(4, &out)]);
}

test "loss: the server advertises the stream window it can hold" {
    const p = try Pair.create(testing.io, 3);
    defer p.destroy();
    const params = p.ends[0].tls_state.peerTransportParams();
    try testing.expectEqual(@as(u64, stream_mod.STREAM_BUF_SIZE), params.initial_max_stream_data_bidi_local);
    try testing.expectEqual(@as(u64, stream_mod.STREAM_BUF_SIZE), params.initial_max_stream_data_bidi_remote);
    try testing.expectEqual(@as(u64, stream_mod.STREAM_BUF_SIZE), params.initial_max_stream_data_uni);
}

/// A connection with 1000 bytes and a FIN sent on stream 0, of which the first
/// 400 bytes were acknowledged by way of another packet.
fn partlyAcked(io: std.Io) !*Receiver {
    const r = try Receiver.create(io);
    errdefer r.destroy();
    r.conn.current_time_ns = 1_000_000_000;
    r.conn.pmtud_next_probe_ns = std.math.maxInt(i64);
    try r.conn.streamSend(0, &@as([1000]u8, @splat(5)), false);
    var out: [1500]u8 = undefined;
    try testing.expect(r.conn.send(&out, 1_000_000_000) > 1000);
    r.conn.streams.get(0).?.onAcked(0, 400);
    return r;
}

fn expectRest(r: *Receiver) !void {
    const meta = r.conn.sq_meta[r.conn.sq_head & (conn_mod.SEND_QUEUE_DEPTH - 1)];
    try testing.expect(r.conn.sq_head != r.conn.sq_tail);
    try testing.expectEqual(@as(u62, 400), meta.frame_info.frames[0].stream.offset);
    try testing.expectEqual(@as(u16, 600), meta.frame_info.frames[0].stream.len);
}

test "loss: a waiting frame whose start was acknowledged sends the rest" {
    const r = try partlyAcked(testing.io);
    defer r.destroy();
    r.conn.stream_pending_retx[0] = .{ .stream_id = 0, .offset = 0, .len = 1000, .fin = false };
    r.conn.stream_pending_retx_count = 1;
    r.conn.tick(1_000_000_001);
    try expectRest(r);
}

test "loss: a probe with a frame whose start was acknowledged sends the rest" {
    const r = try partlyAcked(testing.io);
    defer r.destroy();
    try testing.expect(r.conn.probeUnackedStreamData());
    try expectRest(r);
}

test "sent table: packets with only an ACK do not push out open ones" {
    const r = try Receiver.create(testing.io);
    defer r.destroy();
    const c = &r.conn;
    var out: [1500]u8 = undefined;
    const first = c.hot.tx_pn[2];
    for (0..3) |_| {
        try c.streamSend(0, "data", false);
        try testing.expect(c.send(&out, 1_000_000_000) > 0);
        c.hot.tx_pn[2] += SentTable.EPOCH_SIZES[2] - 1; // the numbers of 1,791 ACKs
    }
    try testing.expectEqual(@as(u8, 0), c.stream_pending_retx_count);
    for (0..3) |i| {
        const pn = first + i * SentTable.EPOCH_SIZES[2];
        try testing.expect(c.loss.sent.get(pn, 2) != null and c.loss.sent.get(pn + 1, 2) == null);
    }
    // One ACK range that also covers the numbers in between.
    try ackSpan(c, first + 1, c.hot.tx_pn[2] - 1);
    try testing.expectEqual(@as(u8, 1), c.stream_pending_retx_count + @as(u8, @intCast(c.sendQueueLen())));
    try testing.expect(c.loss.sent.get(first, 2) == null);
}

test "sent table: a packet that leaves after a newer one is still known" {
    const r = try quietServer(testing.io);
    defer r.destroy();
    const c = &r.conn;
    var out: [1500]u8 = undefined;
    const first = c.hot.tx_pn[2];
    for (0..2) |_| try c.queuePing();
    // The peer has moved: the first packet has to be counted against the limit of the
    // new address, which has no room, and the second goes to another address.
    c.path_validated = false;
    c.bytes_unvalidated_recv = 10;
    c.bytes_unvalidated_sent = 30;
    const mask = conn_mod.SEND_QUEUE_DEPTH - 1;
    c.sq_meta[c.sq_head & mask].uncounted = true;
    c.sq_meta[(c.sq_head +% 1) & mask].dest = .{ .v4 = .{ .addr = .{ 10, 9, 9, 9 }, .port = 1 } };
    try testing.expect(c.send(&out, r.now) > 0);
    try testing.expect(c.loss.sent.get(first, 2) == null and c.loss.sent.get(first + 1, 2) != null);
    // It moves again, and the first packet may go as it is.
    c.path_validated = true;
    c.sq_meta[c.sq_head & mask].uncounted = false;
    try testing.expect(c.send(&out, r.now) > 0);
    for ([_]u64{ first, first + 1 }) |pn| try testing.expect(c.loss.sent.get(pn, 2) != null);
    try ackSpan(c, first, first + 1);
    try testing.expectEqual(@as(u64, 0), c.loss.bytes_in_flight);
}

test "sent table: new data waits at the limit, and every open packet is still known" {
    const r = try Receiver.create(testing.io);
    defer r.destroy();
    const c = &r.conn;
    c.congestion.cwnd = 1 << 30;
    c.peer_max_streams_uni = 100;
    var out: [1500]u8 = undefined;
    const first = c.hot.tx_pn[2];
    var written: u64 = 0;
    while (c.streamSend(0, "0123456789", false)) |_| : (written += 1) {
        c.congestion.pacing.tokens = 1 << 30;
        // The last ten are only queued: they count as well.
        if (written < SentTable.DATA_LIMIT - 10) try testing.expect(c.send(&out, 1_000_000_000) > 0);
    } else |err| try testing.expectEqual(error.CongestionWindowFull, err);
    try testing.expectEqual(@as(u64, SentTable.DATA_LIMIT), written);
    while (c.send(&out, 1_000_000_000) > 0) {}
    for (first..first + written) |pn| try testing.expect(c.loss.sent.get(pn, 2) != null);
    // A control frame still goes, and the ACK of the first packet lets data go on.
    try c.queuePing();
    c.congestion.pacing.tokens = 1 << 30;
    try testing.expect(c.send(&out, 1_000_000_000) > 0);
    try testing.expectError(error.CongestionWindowFull, c.streamSend(0, "0123456789", false));
    try ackPacket(c, first);
    try ackPacket(c, first + 1);
    try c.streamSend(0, "0123456789", false);
}

test "sent table: with every slot in use a PTO still probes, and an ACK recovers all data" {
    const r = try quietServer(testing.io);
    defer r.destroy();
    const c = &r.conn;
    c.idle_timeout_i64 = 0;
    c.congestion.cwnd = 1 << 30;
    var out: [1500]u8 = undefined;
    while (c.streamSend(0, "0123456789", false)) |_| {
        c.congestion.pacing.tokens = 1 << 30;
        _ = c.send(&out, r.now);
    } else |_| {}
    const size = c.streams.get(0).?.send_offset;
    // The peer is silent: two packets for each PTO, also once the table is full.
    for (0..1000) |_| {
        r.now = c.nextTimeout().?;
        c.tick(r.now);
        c.congestion.pacing.tokens = 1 << 30;
        var sent: usize = 0;
        while (c.send(&out, r.now) > 0) sent += 1;
        try testing.expect(sent >= 1 and sent <= 2);
    }
    try testing.expectEqual(@as(u32, SentTable.EPOCH_SIZES[2]), c.loss.sent.valid_per_epoch[2]);
    // It is back, and acknowledges each packet from now on.
    for (0..40) |_| {
        try ackPacket(c, c.hot.tx_pn[2] - 1);
        for (0..200) |_| {
            r.now += 1_000_000;
            const from = c.hot.tx_pn[2];
            if (c.nextTimeout()) |t| if (t <= r.now) c.tick(r.now);
            c.congestion.pacing.tokens = 1 << 30;
            while (c.send(&out, r.now) > 0) {}
            if (c.hot.tx_pn[2] > from) try ackSpan(c, from, c.hot.tx_pn[2] - 1);
        }
        if (c.streams.get(0).?.send_acked == size) break;
    }
    try testing.expectEqual(size, c.streams.get(0).?.send_acked);
    try testing.expectEqual(@as(u64, 0), c.loss.bytes_in_flight);
}

test "loss: a reset that the send queue had no room for is sent later" {
    const io = testing.io;
    const r = try Receiver.create(io);
    defer r.destroy();
    const c = &r.conn;
    try c.streamSend(0, "data", false);
    while (c.sq_tail - c.sq_head < conn_mod.SEND_QUEUE_DEPTH) try c.queuePing();
    // Repeated frames still leave one reset to send.
    for (0..300) |pn| try r.deliver(@intCast(pn), &.{.{ .stop_sending = .{ .stream_id = 0, .error_code = 9 } }}, io);
    try testing.expectEqual(@as(u8, 1), c.pending_reset_count);
    c.sq_head = c.sq_tail;
    c.tick(1_000_000_001);
    try testing.expectEqual(@as(u8, 0), c.pending_reset_count);
    var kinds: [8]u8 = undefined;
    try testing.expectEqualStrings("R", sentKinds(r, &kinds));
}

test "flow control: a repeated RESET_STREAM is charged once" {
    const io = testing.io;
    const r = try Receiver.create(io);
    defer r.destroy();
    const reset: frame.Frame = .{ .reset_stream = .{ .stream_id = 0, .error_code = 1, .final_size = 100 } };
    try r.deliver(0, &.{ streamFrame(0, 0, "abc", false), reset }, io);
    try r.deliver(1, &.{reset}, io);
    try testing.expectEqual(@as(u64, 100), r.conn.conn_flow.recv_total);
}

test "anti-amplification: a 1-RTT packet is counted with its real size" {
    const r = try Receiver.create(testing.io);
    defer r.destroy();
    const c = &r.conn;
    c.path_validated = false;
    c.bytes_unvalidated_recv = 1000;
    for ([_]u8{ 0, 8, 20 }) |cid_len| {
        c.peer_scid_len = cid_len;
        const before = c.bytes_unvalidated_sent;
        try c.queuePing();
        const slot = c.sq[(c.sq_tail - 1) & (conn_mod.SEND_QUEUE_DEPTH - 1)];
        try testing.expectEqual(slot.len, c.bytes_unvalidated_sent - before);
    }
}

fn transfer(io: std.Io, seed: u64, loss_pct: u8, total: usize, new_addresses: usize) !void {
    const p = try Pair.create(io, seed);
    defer p.destroy();
    p.sim.config.loss_pct = loss_pct;
    p.sim.config.reorder_pct = 5;
    // A new path starts with an RTT estimate of 10 ms; stay below it.
    if (new_addresses > 0) p.sim.config.delay_ns = 4_000_000;
    var prng = std.Random.DefaultPrng.init(seed ^ 0x5eed);
    const rnd = prng.random();
    const deadline = p.sim.now_ns + 120_000_000_000;
    const start = p.sim.now_ns;
    var moves: usize = 0;
    while (true) {
        // The client gets a new address every 60 ms, sometimes only a new port.
        if (moves < new_addresses and p.sim.now_ns >= start + @as(i64, @intCast(moves + 1)) * 60_000_000) {
            moves += 1;
            if (moves % 3 != 0) p.client_addr.v4.addr[3] += 1;
            p.client_addr.v4.port += 1;
        }
        var done = true;
        for (0..2) |i| for (0..Pair.STREAMS) |s| {
            // The server answers on streams the client opened.
            const open = i == 0 or p.flows[0][s].read > 0;
            while (open and p.flows[i][s].queued < total) {
                if (!p.queue(i, s, rnd.intRangeAtMost(usize, 20, 180), total)) break;
            }
            try p.readAll(i, s, total);
            if (!p.flows[i][s].ended) done = false;
        };
        for (&p.ends) |*c| {
            var it = c.streams.iter();
            while (it.next()) |st| {
                try testing.expect(st.gap_list.count <= stream_mod.MAX_GAPS);
                try testing.expect(st.sack_count <= st.sack_ranges.len);
                try testing.expect(st.recv_buf.readable() <= stream_mod.STREAM_BUF_SIZE);
                try testing.expect(st.send_buf.readable() <= st.send_buf.buf.len);
            }
            try testing.expect(c.stream_pending_retx_count <= c.stream_pending_retx.len);
            try testing.expect(c.sq_tail - c.sq_head <= conn_mod.SEND_QUEUE_DEPTH);
        }
        if (done) return;
        p.flush();
        try p.step(io);
        try testing.expect(p.sim.now_ns < deadline);
    }
}

test "loss: random transfers in both directions deliver every byte once" {
    for ([_]u8{ 0, 6, 12, 18, 24 }, 0..) |loss_pct, i| {
        for (0..3) |n| {
            const seed = 1000 * i + n;
            transfer(testing.io, seed, loss_pct, 48 * 1024, 0) catch |err| {
                std.debug.print("loss {d}%, seed {d}: {t}\n", .{ loss_pct, seed, err });
                return err;
            };
        }
    }
}

test "loss: random transfers finish while the client changes its address" {
    for ([_]u8{ 0, 10, 20 }, 0..) |loss_pct, i| {
        for (0..3) |n| {
            const seed = 5000 + 1000 * i + n;
            transfer(testing.io, seed, loss_pct, 24 * 1024, 8) catch |err| {
                std.debug.print("loss {d}%, seed {d}: {t}\n", .{ loss_pct, seed, err });
                return err;
            };
        }
    }
}

const Blocked = enum { nothing_in_flight, in_flight, path_challenge };

/// A server that sent stream data and is waiting for its peer. In the first two
/// cases the anti-amplification limit leaves no room to send.
fn blockedServer(io: std.Io, case: Blocked) !*Receiver {
    const r = try Receiver.create(io);
    errdefer r.destroy();
    const c = &r.conn;
    c.pmtud_next_probe_ns = std.math.maxInt(i64);
    c.handshake_confirmed = true;
    try r.deliver(0, &.{.ping}, io);
    try c.streamSend(0, &@as([1000]u8, @splat(5)), true);
    var out: [1500]u8 = undefined;
    while (c.send(&out, r.now) > 0) {}
    if (case != .in_flight) {
        c.loss.bytes_in_flight = 0;
        c.loss.sent.clearInflight();
    }
    if (case == .path_challenge) try c.sendPathChallenge(@splat(7)) else {
        c.path_validated = false;
        c.bytes_unvalidated_recv = 100;
        c.bytes_unvalidated_sent = 300;
    }
    return r;
}

/// Run the timers for 20 s. Returns how often the connection asked to be woken.
fn wakeUps(r: *Receiver) !usize {
    const end = r.now + 20_000_000_000;
    var out: [1500]u8 = undefined;
    var count: usize = 0;
    while (r.conn.nextTimeout()) |due| : (count += 1) {
        if (due >= end or count == 1000) break;
        r.now = @max(r.now, due);
        r.conn.tick(r.now);
        while (r.conn.send(&out, r.now) > 0) {}
    }
    r.now = end;
    return count;
}

test "timer: a connection that cannot send sets its next deadline from the backoff" {
    for (std.enums.values(Blocked)) |case| {
        const r = try blockedServer(testing.io, case);
        defer r.destroy();
        const count = try wakeUps(r);
        errdefer std.debug.print("{t}: {d} wake-ups\n", .{ case, count });
        try testing.expect(count > 0 and count <= 40);
        try testing.expect(!r.conn.isClosed());
    }
}

test "timer: a connection closed by the idle timeout has no timer left" {
    const r = try blockedServer(testing.io, .in_flight);
    defer r.destroy();
    r.conn.tick(r.conn.idle_deadline_ns.?);
    try testing.expect(r.conn.isClosed());
    try testing.expectEqual(@as(?i64, null), r.conn.nextTimeout());
}

test "timer: stream data is sent again as soon as the peer makes room for it" {
    const io = testing.io;
    for (std.enums.values(Blocked)) |case| {
        const r = try blockedServer(io, case);
        defer r.destroy();
        const c = &r.conn;
        if (case == .path_challenge) c.path_validated = false;
        _ = try wakeUps(r);
        const sent = c.pkts_sent;
        // More room in the first two cases, a validated path in the last one.
        const answer: frame.Frame = if (case == .path_challenge) .{ .path_response = .{ .data = @splat(7) } } else .{ .padding = 1000 };
        try r.deliver(1, &.{ .ping, answer }, io);
        try testing.expect(c.nextTimeout().? <= r.now);
        c.tick(r.now);
        var stream_data = false;
        for (c.sq_head..c.sq_tail) |i| {
            const meta = c.sq_meta[i & (conn_mod.SEND_QUEUE_DEPTH - 1)];
            for (meta.frame_info.frames[0..meta.frame_info.count]) |f| {
                if (f == .stream) stream_data = true;
            }
        }
        errdefer std.debug.print("{t}\n", .{case});
        try testing.expect(stream_data);
        var out: [1500]u8 = undefined;
        while (c.send(&out, r.now) > 0) {}
        try testing.expect(c.pkts_sent > sent);
        try testing.expect(c.nextTimeout().? > r.now);
    }
}

fn resetFrame(id: u62, final_size: u62) frame.Frame {
    return .{ .reset_stream = .{ .stream_id = id, .error_code = 1, .final_size = final_size } };
}

test "flow control: the final size of a reset has to fit the connection window" {
    const io = testing.io;
    for ([_]u62{ 1000, 1001 }) |final_size| {
        const r = try Receiver.create(io);
        defer r.destroy();
        r.conn.conn_flow.recv_max = 1000;
        r.conn.config.initial_max_data = 1000;
        try r.deliver(0, &.{streamFrame(0, 0, "abc", false)}, io);
        if (final_size > 1000) {
            try r.deliverBad(1, 0x03, &.{resetFrame(0, final_size)}, io);
            continue;
        }
        // The whole window is used, so the peer gets a new limit at once.
        try r.deliver(1, &.{resetFrame(0, final_size)}, io);
        try testing.expectEqual(@as(u64, 1000), r.conn.conn_flow.recv_total);
        try testing.expectEqual(@as(u64, 2000), r.conn.conn_flow.recv_max);
    }
}

test "final size: a changed one, or data beyond it, closes the connection" {
    const io = testing.io;
    const data: [20]u8 = @splat(3);
    const Case = struct { first: frame.Frame, bad: frame.Frame };
    const cases = [_]Case{
        // Below data that was received out of order.
        .{ .first = streamFrame(0, 100, &data, false), .bad = resetFrame(0, 119) },
        .{ .first = streamFrame(0, 100, &data, false), .bad = streamFrame(0, 99, &data, true) },
        // Data beyond the final size of a reset, next in line and further on.
        .{ .first = resetFrame(0, 20), .bad = streamFrame(0, 3, data[0..18], false) },
        .{ .first = resetFrame(0, 20), .bad = streamFrame(0, 30, &data, false) },
        // Another final size.
        .{ .first = resetFrame(0, 20), .bad = resetFrame(0, 21) },
        .{ .first = resetFrame(0, 20), .bad = streamFrame(0, 3, data[0..10], true) },
        .{ .first = streamFrame(0, 3, &data, true), .bad = resetFrame(0, 24) },
        .{ .first = streamFrame(0, 3, &data, true), .bad = resetFrame(0, 22) },
    };
    for (cases, 0..) |case, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        const r = try Receiver.create(io);
        defer r.destroy();
        try r.deliver(0, &.{streamFrame(0, 0, "abc", false)}, io);
        try r.deliver(1, &.{case.first}, io);
        try r.deliverBad(2, 0x06, &.{case.bad}, io);
    }
    // Frames that agree with the final size are fine.
    const r = try Receiver.create(io);
    defer r.destroy();
    try r.deliver(0, &.{ streamFrame(0, 0, "abc", false), resetFrame(0, 20) }, io);
    try r.deliver(1, &.{ streamFrame(0, 3, data[0..17], true), resetFrame(0, 20) }, io);
    try testing.expectEqual(@as(u64, 20), r.conn.conn_flow.recv_total);
}

/// The peer opens stream `id` with 1000 bytes. The server answers with a FIN,
/// resets the stream and gets everything acknowledged.
fn openAndReset(r: *Receiver, pn: u32, id: u62, io: std.Io) !void {
    const c = &r.conn;
    try r.deliver(pn, &.{streamFrame(id, 0, &@as([1000]u8, @splat(1)), false)}, io);
    const first = c.hot.tx_pn[2];
    try c.streamSend(id, "x", true);
    try c.resetStream(id, 5);
    var out: [1500]u8 = undefined;
    while (c.sq_head != c.sq_tail) {
        if (c.send(&out, r.now) == 0) r.now += 1_000_000;
    }
    for (first..c.hot.tx_pn[2]) |n| try ackPacket(c, n);
}

test "flow control: data on streams reset after the FIN is charged to the window" {
    const io = testing.io;
    const r = try Receiver.create(io);
    defer r.destroy();
    const c = &r.conn;
    c.pmtud_next_probe_ns = std.math.maxInt(i64);
    c.conn_flow.recv_max = 64 * 1024;
    const chunk: [1000]u8 = @splat(1);
    var pn: u32 = 0;
    var sent: u64 = 0;
    for (0..8) |s| {
        try openAndReset(r, pn, @intCast(4 * s), io);
        pn += 1;
        sent += chunk.len;
    }
    // The peer goes on up to 20000 bytes per stream, within the limit it was given.
    for (1..20) |n| for (0..8) |s| {
        const f = streamFrame(@intCast(4 * s), n * chunk.len, &chunk, n == 19);
        try testing.expect(sent + chunk.len <= c.conn_flow.recv_max);
        sent += chunk.len;
        // Every frame arrives twice.
        try r.deliver(pn, &.{f}, io);
        try r.deliver(pn + 1, &.{f}, io);
        pn += 2;
        try testing.expectEqual(sent, c.conn_flow.recv_total);
    };
    try testing.expectEqual(@as(u64, 160_000), c.conn_flow.recv_total);
    try testing.expectEqual(@as(usize, 0), c.streams.count);

    // Another stream still gets its data through.
    var got: usize = 0;
    for (0..400) |n| {
        try testing.expect(sent + chunk.len <= c.conn_flow.recv_max);
        sent += chunk.len;
        try r.deliver(pn, &.{streamFrame(32, n * chunk.len, &chunk, n == 399)}, io);
        pn += 1;
        var buf: [2000]u8 = undefined;
        got += c.streamRecv(32, &buf);
    }
    try testing.expectEqual(@as(usize, 400_000), got);
    try testing.expect(c.streamFinished(32));
    try testing.expectEqual(sent, c.conn_flow.recv_total);
}

test "flow control: a reset from both sides is charged once" {
    const io = testing.io;
    for ([_]bool{ false, true }) |after_fin| {
        errdefer std.debug.print("after FIN: {}\n", .{after_fin});
        const r = try Receiver.create(io);
        defer r.destroy();
        const c = &r.conn;
        if (after_fin) try openAndReset(r, 0, 0, io) else {
            try r.deliver(0, &.{streamFrame(0, 0, &@as([1000]u8, @splat(1)), false)}, io);
            try c.resetStream(0, 5);
        }
        try r.deliver(1, &.{streamFrame(0, 1500, "abc", false)}, io);
        try testing.expectEqual(@as(u64, 1503), c.conn_flow.recv_total);
        try r.deliver(2, &.{resetFrame(0, 5000)}, io);
        try r.deliver(3, &.{ resetFrame(0, 5000), streamFrame(0, 1500, "abc", false) }, io);
        try testing.expectEqual(@as(u64, 5000), c.conn_flow.recv_total);
    }
}

test "loss: data is sent again in whole multiples of the frames sent before" {
    const io = testing.io;
    const r = try Receiver.create(io);
    defer r.destroy();
    const c = &r.conn;
    c.pmtud_next_probe_ns = std.math.maxInt(i64);
    c.congestion.cwnd = 1 << 20;
    const st = (try c.streams.getOrCreate(0)).?;
    _ = st.bufferSendData(&@as([8 * 1500]u8, @splat(6)));
    const mask = conn_mod.SEND_QUEUE_DEPTH - 1;
    for ([_]u64{ 0, 1 << 40 }) |base| for ([_]u8{ 0, 20 }) |cid_len| {
        c.peer_scid_len = cid_len;
        st.send_acked = base;
        // Short header, tag and STREAM frame header around the longest frame.
        const offset_len: usize = if (base == 0) 2 else 8;
        const longest = conn_mod.MAX_SEND_PACKET_SIZE - (1 + @as(usize, cid_len) + 4 + 16) - (1 + 1 + offset_len + 2);
        for (1..longest + 1) |len| {
            errdefer std.debug.print("frames of {d} bytes at {d}\n", .{ len, base });
            const pieces = if (len > 1140) 1 else 1140 / len;
            const total = 4 * pieces * len + 1;
            st.max_frame_len = @intCast(len);
            st.send_offset = base + total;
            c.stream_pending_retx[0] = .{ .stream_id = 0, .offset = @intCast(base), .len = @intCast(total), .fin = false };
            c.stream_pending_retx_count = 1;
            c.tick(r.now);
            // Four full packets and the last byte.
            try testing.expectEqual(@as(usize, 5), c.sq_tail - c.sq_head);
            for (c.sq_head..c.sq_tail, 0..) |i, n| {
                const s = c.sq_meta[i & mask].frame_info.frames[0].stream;
                try testing.expectEqual(base + n * pieces * len, s.offset);
                try testing.expectEqual(if (n == 4) 1 else pieces * len, s.len);
                try testing.expect(c.sq[i & mask].len <= conn_mod.MAX_SEND_PACKET_SIZE);
            }
            c.sq_head = c.sq_tail;
            c.bytes_queued = 0;
        }
    };
}

/// Send what is queued and let the peer acknowledge everything from `first` on.
fn ackAll(r: *Receiver, first: u64) !void {
    const c = &r.conn;
    var out: [1500]u8 = undefined;
    while (c.sq_head != c.sq_tail) {
        if (c.send(&out, r.now) == 0) r.now += 1_000_000;
    }
    for (first..c.hot.tx_pn[2]) |n| try ackPacket(c, n);
}

test "stream table: a full table still serves the streams in it" {
    const io = testing.io;
    const r = try Receiver.create(io);
    defer r.destroy();
    const c = &r.conn;
    for (0..16) |s| try r.deliver(@intCast(s), &.{streamFrame(@intCast(4 * s), 0, "abc", false)}, io);
    try testing.expectEqual(@as(usize, 16), c.streams.count);
    const first = c.hot.tx_pn[2];
    try r.deliver(16, &.{streamFrame(0, 3, "def", false)}, io);
    try r.deliver(17, &.{streamFrame(0, 6, "g", true)}, io);
    try r.deliver(18, &.{resetFrame(4, 10)}, io);
    try c.streamSend(0, "answer", true);
    var out: [16]u8 = undefined;
    try testing.expectEqualStrings("abcdefg", out[0..c.streamRecv(0, &out)]);
    try testing.expect(c.streamFinished(0));
    // The ended stream makes room for a new one.
    try ackAll(r, first);
    try testing.expectEqual(@as(usize, 15), c.streams.count);
    try r.deliver(19, &.{streamFrame(64, 0, "new", false)}, io);
    try testing.expectEqualStrings("new", out[0..c.streamRecv(64, &out)]);
}

test "stream control: ACK follows recording in the stream table" {
    const io = testing.io;
    const controls = [_]frame.Frame{
        .{ .max_stream_data = .{ .stream_id = 0, .max_data = 1024 } },
        resetFrame(0, 0),
        .{ .stop_sending = .{ .stream_id = 0, .error_code = 0 } },
        .{ .stream_data_blocked = .{ .stream_id = 0, .max = stream_mod.STREAM_BUF_SIZE } },
    };
    for (controls) |control| {
        const r = try Receiver.create(io);
        defer r.destroy();
        const c = &r.conn;
        c.pmtud_next_probe_ns = std.math.maxInt(i64);
        for (0..16) |i| try c.streamSend(@intCast(4 * i + 3), "", true);
        try testing.expectEqual(@as(usize, 16), c.streams.count);
        try r.deliver(0, &.{control}, io);
        try testing.expect(!try r.acked(0));
        try testing.expect(c.streams.get(0) == null);
        try testing.expectEqual(@as(usize, 16), c.streams.count);

        // Acknowledging a FIN frees a slot for the retransmitted control frame.
        try ackPacket(c, 0);
        try testing.expectEqual(@as(usize, 15), c.streams.count);
        try r.deliver(1, &.{control}, io);
        try testing.expect(try r.acked(1));
        try testing.expect(c.streams.get(0) != null);
    }
}

test "flow credit: PTO probes pending credit and an ACK ends recovery" {
    const r = try Receiver.create(testing.io);
    defer r.destroy();
    const c = &r.conn;
    c.pmtud_next_probe_ns = std.math.maxInt(i64);
    c.handshake_confirmed = true;
    const st = (try c.streams.getOrCreate(0)).?;
    st.recv_max += st.recv_window / 4;
    c.conn_flow.recv_max += 1024;
    c.pending_max_data = true;
    c.local_max_streams_bidi += 1;
    c.local_max_streams_uni += 1;
    c.pending_max_streams_bidi = c.local_max_streams_bidi;
    c.pending_max_streams_uni = c.local_max_streams_uni;
    try c.flushControlFrames();

    var wire: [1500]u8 = undefined;
    const original = c.sq_meta[c.sq_head & (conn_mod.SEND_QUEUE_DEPTH - 1)];
    try testing.expectEqual(@as(usize, 4), original.frame_info.count);
    const original_size = c.send(&wire, r.now);
    try testing.expect(original_size > 0);
    const due = c.pto_deadline_ns.?;
    c.tick(due - 1);
    try testing.expectEqual(@as(usize, 0), c.sendQueueLen());
    c.tick(due);
    try testing.expectEqual(@as(usize, 1), c.sendQueueLen());
    const probe = c.sq_meta[c.sq_head & (conn_mod.SEND_QUEUE_DEPTH - 1)];
    try testing.expectEqualDeep(original.frame_info, probe.frame_info);
    const probe_size = c.send(&wire, due);
    try testing.expect(probe_size > original_size);
    try ackPacket(c, probe.pn);
    c.tick(c.pto_deadline_ns orelse c.time_loss_alarm_ns orelse due + 1);
    try testing.expectEqual(@as(usize, 0), c.sendQueueLen());
    try testing.expect(c.pto_deadline_ns == null);

    try c.queuePing();
    const ping = c.sq_meta[c.sq_head & (conn_mod.SEND_QUEUE_DEPTH - 1)];
    try testing.expectEqual(probe_size, @as(usize, ping.size));
}

test "flow credit: a probe preserves the idle deadline" {
    const r = try Receiver.create(testing.io);
    defer r.destroy();
    const c = &r.conn;
    c.pmtud_next_probe_ns = std.math.maxInt(i64);
    c.handshake_confirmed = true;
    c.pending_max_data = true;
    try c.flushControlFrames();
    var wire: [1500]u8 = undefined;
    try testing.expect(c.send(&wire, r.now) > 0);

    const idle = c.idle_deadline_ns.?;
    const due = c.pto_deadline_ns.?;
    try testing.expect(due < idle);
    c.idle_ping_count = 29;
    c.tick(due);
    try testing.expectEqual(@as(u8, 30), c.idle_ping_count);
    try testing.expect(c.send(&wire, due) > 0);
    c.tick(c.pto_deadline_ns.?);
    try testing.expectEqual(@as(usize, 0), c.sendQueueLen());
    try testing.expectEqual(idle, c.idle_deadline_ns.?);
    c.tick(idle);
    try testing.expect(c.isClosed());
    try testing.expect(c.nextTimeout() == null);
}

test "stream reset: unread data is dropped until the peer has ended its side" {
    const io = testing.io;
    const total = 100_000;
    // Unread bytes at the time of the reset: none, one borrowed packet, some behind
    // a gap, the whole window.
    for ([_]usize{ 0, 1000, 3000, stream_mod.STREAM_BUF_SIZE }) |unread| for ([_]bool{ false, true }) |repeat| {
        errdefer std.debug.print("{d} bytes unread, repeat {}\n", .{ unread, repeat });
        const r = try Receiver.create(io);
        defer r.destroy();
        const c = &r.conn;
        c.pmtud_next_probe_ns = std.math.maxInt(i64);
        const chunk: [1000]u8 = @splat(1);
        var pn: u32 = 0;
        var offset: usize = 0;
        const gap = unread == 3000;
        while (offset < @max(unread, 1)) : (pn += 1) {
            const n = @min(chunk.len, @max(unread, 1) - offset);
            if (!gap or offset != 1000) try r.deliver(pn, &.{streamFrame(0, offset, chunk[0..n], false)}, io);
            offset += n;
        }
        if (unread == 0) {
            var one: [1]u8 = undefined;
            try testing.expectEqual(@as(usize, 1), c.streamRecv(0, &one));
        }
        const first = c.hot.tx_pn[2];
        try c.streamSend(0, "x", true);
        try c.resetStream(0, 5);
        try testing.expect(!c.streamReadable(0));
        try ackAll(r, first);
        if (gap) {
            try r.deliver(pn, &.{streamFrame(0, 1000, &chunk, false)}, io);
            pn += 1;
        }
        while (offset < total) {
            // The peer stays within the limits it was given.
            const st = c.streams.get(0).?;
            if (offset == st.last_sent_max_stream_data) {
                try r.deliver(pn, &.{.ping}, io);
                pn += 1;
            }
            const n = @min(chunk.len, total - offset, st.last_sent_max_stream_data - offset);
            try testing.expect(n > 0);
            try testing.expect(offset + n <= c.conn_flow.recv_max);
            const f = streamFrame(0, offset, chunk[0..n], offset + n == total);
            offset += n;
            try r.deliver(pn, &.{f}, io);
            try testing.expectEqual(@as(u64, offset), c.conn_flow.recv_total);
            try testing.expect(!c.streamReadable(0));
            if (repeat) try r.deliver(pn + 1, &.{f}, io);
            pn += 2;
            c.sq_head = c.sq_tail;
        }
        try testing.expectEqual(@as(u64, total), c.conn_flow.recv_total);
        try testing.expectEqual(@as(usize, 0), c.streams.count);
    };
}

test "stream reset: a send-only stream is freed by a reset, or once its data is acknowledged" {
    const io = testing.io;
    for ([_]bool{ false, true }) |acked_first| {
        errdefer std.debug.print("acknowledged first: {}\n", .{acked_first});
        const r = try Receiver.create(io);
        defer r.destroy();
        const c = &r.conn;
        const first = c.hot.tx_pn[2];
        try c.streamSend(3, "data", true);
        if (acked_first) {
            try ackAll(r, first);
            try testing.expectError(error.StreamNotFound, c.resetStream(3, 5));
        } else {
            try c.resetStream(3, 5);
        }
        try testing.expectEqual(@as(usize, 0), c.streams.count);
    }
}

fn expectUnread(c: *Conn, id: u62, expected: []const u8) !void {
    var out: [64]u8 = undefined;
    try testing.expectEqual(expected.len > 0, c.streamReadable(id));
    try testing.expectEqualStrings(expected, out[0..c.streamRecv(id, &out)]);
}

test "stream reset: a stream we reset before our FIN is finished when the peer has sent all of it" {
    const io = testing.io;
    const End = enum { fin, fin_after_gap, reset, reset_then_fin, fin_then_reset };
    for (std.enums.values(End)) |end| for ([_]bool{ false, true }) |read_first| {
        errdefer std.debug.print("{t}, read first: {}\n", .{ end, read_first });
        const r = try Receiver.create(io);
        defer r.destroy();
        const c = &r.conn;
        try r.deliver(0, &.{streamFrame(0, 0, "abc", false)}, io);
        try c.resetStream(0, 5);
        if (read_first) try expectUnread(c, 0, "abc");
        try testing.expect(!c.streamFinished(0));
        const last = streamFrame(0, 3, "def", true);
        switch (end) {
            .fin => try r.deliver(1, &.{last}, io),
            .fin_after_gap => {
                try r.deliver(1, &.{streamFrame(0, 5, "f", true)}, io);
                try testing.expect(!c.streamFinished(0));
                try r.deliver(2, &.{streamFrame(0, 3, "de", false)}, io);
            },
            .reset => {
                // A reset does not say that the application has all data.
                try r.deliver(1, &.{resetFrame(0, 3)}, io);
                try testing.expect(!c.streamFinished(0));
                try expectUnread(c, 0, if (read_first) "" else "abc");
                try testing.expect(!c.streamFinished(0));
                continue;
            },
            .reset_then_fin => {
                try r.deliver(1, &.{resetFrame(0, 6)}, io);
                try testing.expect(!c.streamFinished(0));
                try r.deliver(2, &.{last}, io);
                if (read_first) {
                    // Both directions had ended: the slot was freed by the reset.
                    try expectUnread(c, 0, "");
                    try testing.expect(!c.streamFinished(0));
                    continue;
                }
            },
            .fin_then_reset => {
                try r.deliver(1, &.{last}, io);
                try r.deliver(2, &.{resetFrame(0, 6)}, io);
            },
        }
        try testing.expect(c.streamFinished(0));
        try expectUnread(c, 0, if (read_first) "def" else "abcdef");
        try testing.expect(c.streamFinished(0));
        try testing.expectEqual(@as(u64, 6), c.conn_flow.recv_total);
    };
}

test "stream table: a freed stream is not opened again by sending on it" {
    const io = testing.io;
    const FreedBy = enum { our_reset, peer_fin, ack };
    for (std.enums.values(FreedBy)) |freed_by| {
        errdefer std.debug.print("freed by {t}\n", .{freed_by});
        const r = try Receiver.create(io);
        defer r.destroy();
        const c = &r.conn;
        const first = c.hot.tx_pn[2];
        try r.deliver(0, &.{streamFrame(0, 0, "abc", freed_by == .ack)}, io);
        try c.streamSend(0, "answer", true);
        switch (freed_by) {
            .our_reset => {
                try ackAll(r, first);
                try r.deliver(1, &.{streamFrame(0, 3, "def", true)}, io);
                try testing.expectEqual(@as(usize, 1), c.streams.count);
                try c.resetStream(0, 5);
            },
            .peer_fin => {
                try c.resetStream(0, 5);
                try ackAll(r, first);
                try testing.expectEqual(@as(usize, 1), c.streams.count);
                try r.deliver(1, &.{streamFrame(0, 3, "def", true)}, io);
            },
            .ack => {
                try ackAll(r, first);
                try expectUnread(c, 0, "abc");
            },
        }
        try testing.expectEqual(@as(usize, 0), c.streams.count);
        const sent = c.hot.tx_pn[2];
        try testing.expectError(error.StreamNotWritable, c.streamSend(0, "more", false));
        try testing.expectError(error.StreamNotWritable, c.streamSend(0, "", true));
        try testing.expectError(error.StreamNotFound, c.resetStream(0, 5));
        try testing.expectEqual(@as(usize, 0), c.streamRecv(0, &@as([0]u8, .{})));
        try testing.expect(!c.streamReadable(0) and c.streamFinished(0));
        try testing.expectEqual(@as(usize, 0), c.streams.count);
        try testing.expectEqual(sent, c.hot.tx_pn[2]);
        // The next stream is not affected.
        try r.deliver(2, &.{streamFrame(4, 0, "new", false)}, io);
        try c.streamSend(4, "more", false);
    }
}

fn dataEvents(c: *Conn) usize {
    var n: usize = 0;
    while (c.pollEvent()) |ev| {
        if (ev == .stream_data) n += 1;
    }
    return n;
}

test "stream reset: dropped data gives no stream_data event" {
    const io = testing.io;
    const r = try Receiver.create(io);
    defer r.destroy();
    const c = &r.conn;
    try r.deliver(0, &.{streamFrame(0, 0, "abc", false)}, io);
    try testing.expectEqual(@as(usize, 1), dataEvents(c));
    try c.streamSend(0, "x", true);
    try c.resetStream(0, 5);
    try r.deliver(1, &.{streamFrame(0, 3, "def", false)}, io);
    try r.deliver(2, &.{streamFrame(0, 7, "h", true)}, io);
    try r.deliver(3, &.{streamFrame(0, 6, "g", false)}, io);
    try testing.expectEqual(@as(usize, 0), dataEvents(c));
    try testing.expectEqual(@as(u64, 8), c.conn_flow.recv_total);
    // Another stream still reports its data.
    try r.deliver(4, &.{streamFrame(4, 0, "abc", false)}, io);
    try testing.expectEqual(@as(usize, 1), dataEvents(c));
}

test "stream reset: data after a reset from both sides is not read" {
    const io = testing.io;
    for ([_]bool{ false, true }) |acked| {
        errdefer std.debug.print("acknowledged: {}\n", .{acked});
        const r = try Receiver.create(io);
        defer r.destroy();
        const c = &r.conn;
        const first = c.hot.tx_pn[2];
        try r.deliver(0, &.{streamFrame(0, 0, "abc", false)}, io);
        try c.streamSend(0, "x", true);
        try c.resetStream(0, 5);
        if (acked) try ackAll(r, first);
        try r.deliver(1, &.{streamFrame(0, 6, "ghi", false)}, io);
        try r.deliver(2, &.{resetFrame(0, 9)}, io);
        try testing.expectEqual(@as(usize, 0), c.streams.count);
        _ = dataEvents(c);
        try r.deliver(3, &.{streamFrame(0, 3, "d", false)}, io);
        try expectUnread(c, 0, "");
        try r.deliver(4, &.{streamFrame(0, 4, "ef", false)}, io);
        try expectUnread(c, 0, "");
        try testing.expectEqual(@as(usize, 0), dataEvents(c));
        try testing.expectEqual(@as(u64, 9), c.conn_flow.recv_total);
        try ackAll(r, first);
        try testing.expectEqual(@as(usize, 0), c.streams.count);
    }
}

test "stream reset: unread data of an ended stream is dropped before and after the ACK of our FIN" {
    const io = testing.io;
    for ([_]bool{ false, true }) |acked| for ([_]bool{ false, true }) |by_reset| {
        errdefer std.debug.print("acknowledged: {}, ended by a reset: {}\n", .{ acked, by_reset });
        const r = try Receiver.create(io);
        defer r.destroy();
        const c = &r.conn;
        const first = c.hot.tx_pn[2];
        try r.deliver(0, &.{streamFrame(0, 0, "abc", false)}, io);
        try c.streamSend(0, "x", true);
        if (acked) try ackAll(r, first);
        try r.deliver(1, &.{if (by_reset) resetFrame(0, 6) else streamFrame(0, 3, "def", true)}, io);
        try testing.expect(c.streamReadable(0));
        try c.resetStream(0, 5);
        try expectUnread(c, 0, "");
        try testing.expectEqual(@as(u64, 6), c.conn_flow.recv_total);
        try ackAll(r, first);
        try testing.expectEqual(@as(usize, 0), c.streams.count);
    };
}

test "stream lifetime: data stays readable after the ACK of our FIN" {
    const io = testing.io;
    const Read = enum { copied, borrowed, direct };
    for (std.enums.values(Read)) |how| {
        errdefer std.debug.print("{t}\n", .{how});
        const r = try Receiver.create(io);
        defer r.destroy();
        const c = &r.conn;
        const first = c.hot.tx_pn[2];
        try r.deliver(0, &.{streamFrame(0, 0, "abc", how != .borrowed)}, io);
        if (how == .borrowed) try r.deliver(1, &.{streamFrame(0, 3, "", true)}, io);
        try c.streamSend(0, "x", true);
        try ackAll(r, first);
        if (how == .direct) {
            const st = c.streams.get(0).?;
            try testing.expectEqualStrings("abc", st.recv_buf.peekContiguous());
            st.consumeRecv(3);
            c.tick(r.now);
        } else try expectUnread(c, 0, "abc");
        try testing.expectEqual(@as(usize, 0), c.streams.count);
        try testing.expect(c.streamFinished(0));
    }
}

test "stream lifetime: the slot is freed when the peer ends after the ACK of our FIN" {
    const io = testing.io;
    const r = try Receiver.create(io);
    defer r.destroy();
    const c = &r.conn;
    var pn: u32 = 0;
    for (0..20) |n| {
        const id: u62 = @intCast(4 * n);
        const first = c.hot.tx_pn[2];
        try r.deliver(pn, &.{streamFrame(id, 0, "abc", false)}, io);
        try expectUnread(c, id, "abc");
        try c.streamSend(id, "x", true);
        try ackAll(r, first);
        try testing.expectEqual(@as(usize, 1), c.streams.count);
        try r.deliver(pn + 1, &.{streamFrame(id, 3, "", true)}, io);
        pn += 2;
        try testing.expectEqual(@as(usize, 0), c.streams.count);
        try testing.expect(c.streamFinished(id));
    }
}

test "stream lifetime: a reset by either end frees the slot once both directions have ended" {
    const io = testing.io;
    const Case = enum { peer_reset_first, reset_then_peer_fin, reset_then_peer_reset, stop_sending, peer_reset_after_ack };
    for (std.enums.values(Case)) |case| {
        errdefer std.debug.print("{t}\n", .{case});
        const r = try Receiver.create(io);
        defer r.destroy();
        const c = &r.conn;
        const first = c.hot.tx_pn[2];
        try r.deliver(0, &.{streamFrame(0, 0, "abc", false)}, io);
        switch (case) {
            .peer_reset_first => {
                try r.deliver(1, &.{resetFrame(0, 3)}, io);
                try c.resetStream(0, 5);
            },
            .reset_then_peer_fin => {
                try c.resetStream(0, 5);
                try r.deliver(1, &.{streamFrame(0, 3, "d", true)}, io);
                try testing.expectEqual(@as(usize, 1), c.streams.count);
                try expectUnread(c, 0, "abcd");
            },
            .reset_then_peer_reset => {
                try c.resetStream(0, 5);
                try r.deliver(1, &.{resetFrame(0, 3)}, io);
                try expectUnread(c, 0, "abc");
            },
            .stop_sending => {
                try r.deliver(1, &.{.{ .stop_sending = .{ .stream_id = 0, .error_code = 1 } }}, io);
                try testing.expectError(error.StreamNotWritable, c.streamSend(0, "x", true));
                try r.deliver(2, &.{streamFrame(0, 3, "", true)}, io);
                try expectUnread(c, 0, "abc");
            },
            .peer_reset_after_ack => {
                try c.streamSend(0, "x", true);
                try ackAll(r, first);
                try r.deliver(1, &.{resetFrame(0, 3)}, io);
                try expectUnread(c, 0, "abc");
                try testing.expect(!c.streamFinished(0));
            },
        }
        try testing.expectEqual(@as(usize, 0), c.streams.count);
    }
}

test "stream lifetime: one-way streams are freed" {
    const io = testing.io;
    const r = try Receiver.create(io);
    defer r.destroy();
    const c = &r.conn;
    const limit = c.local_max_streams_uni;
    // Send-only: freed by the ACK, and the peer gets no new stream for our own.
    const first = c.hot.tx_pn[2];
    c.peer_max_streams_uni = 1;
    try c.streamSend(3, "x", true);
    try ackAll(r, first);
    try testing.expectEqual(@as(usize, 0), c.streams.count);
    try testing.expectEqual(limit, c.local_max_streams_uni);
    // Receive-only: freed once read, or by a reset.
    try r.deliver(0, &.{streamFrame(2, 0, "abc", true)}, io);
    try testing.expectEqual(@as(usize, 1), c.streams.count);
    try expectUnread(c, 2, "abc");
    try testing.expectEqual(@as(usize, 0), c.streams.count);
    try testing.expect(c.streamFinished(2));
    try r.deliver(1, &.{streamFrame(6, 0, "abc", false)}, io);
    try r.deliver(2, &.{resetFrame(6, 3)}, io);
    try expectUnread(c, 6, "abc");
    try testing.expectEqual(@as(usize, 0), c.streams.count);
    try testing.expectEqual(limit + 2, c.local_max_streams_uni);
}

test "stream lifetime: more requests than the stream limit, one after another" {
    const io = testing.io;
    var sim = NetSim.init(.{ .seed = 1, .delay_ns = 10_000_000 });
    var client = try Conn.connect(.{ .insecure_skip_server_verification = true, .initial_max_streams_bidi = 8 }, io);
    defer client.deinit();
    var server = try Conn.accept(.{ .initial_max_streams_bidi = 8 }, io);
    defer server.deinit();
    try testing.expect(try sim.runPairHandshake(&client, &server, io));
    try sim.runPairIdle(&client, &server, io);
    var buf: [16]u8 = undefined;
    for (0..30) |n| {
        errdefer std.debug.print("request {d}\n", .{n});
        const id: u62 = @intCast(4 * n);
        try client.streamSend(id, "request", true);
        try sim.runPairIdle(&client, &server, io);
        try testing.expectEqual(@as(usize, 7), server.streamRecv(id, &buf));
        try server.streamSend(id, "reply", true);
        try sim.runPairIdle(&client, &server, io);
        try testing.expect(!client.isClosed() and !server.isClosed());
        try testing.expectEqual(@as(usize, 5), client.streamRecv(id, &buf));
        try testing.expect(client.streamFinished(id));
        try sim.runPairIdle(&client, &server, io);
        try testing.expectEqual(@as(usize, 0), client.streams.count);
        try testing.expectEqual(@as(usize, 0), server.streams.count);
    }
}

test "stream lifetime: data on a stream of ours that was never opened is an error" {
    const io = testing.io;
    const r = try Receiver.createAs(.client, io);
    defer r.destroy();
    try r.deliverBad(0, 0x05, &.{streamFrame(0, 0, "abc", false)}, io);
}

test "stream lifetime: a very late frame for a stream of ours is ignored" {
    const io = testing.io;
    const r = try Receiver.createAs(.client, io);
    defer r.destroy();
    const c = &r.conn;
    // Stream 0 is older than what the table remembers about closed streams.
    c.streams.closed[0].end = 5000;
    try r.deliver(0, &.{streamFrame(0, 0, "abc", false)}, io);
    try testing.expectEqual(@as(usize, 0), c.streams.count);
    try testing.expectEqual(@as(u64, 0), c.conn_flow.recv_total);
}

test "stream lifetime: reading or resetting a stream sends the MAX_STREAMS it frees" {
    const io = testing.io;
    const Freed = enum { read, reset };
    for (std.enums.values(Freed)) |how| {
        errdefer std.debug.print("{t}\n", .{how});
        const r = try Receiver.create(io);
        defer r.destroy();
        const c = &r.conn;
        const id: u62 = if (how == .read) 2 else 0;
        const first = c.hot.tx_pn[2];
        try r.deliver(0, &.{streamFrame(id, 0, "abc", true)}, io);
        if (how == .reset) {
            try c.streamSend(id, "x", true);
            try ackAll(r, first);
        }
        try testing.expectEqual(@as(usize, 1), c.streams.count);
        const sent = c.hot.tx_pn[2];
        if (how == .read) try expectUnread(c, id, "abc") else try c.resetStream(id, 5);
        try testing.expectEqual(@as(usize, 0), c.streams.count);
        try testing.expect(c.pending_max_streams_uni == null and c.pending_max_streams_bidi == null);
        // Reading queues the MAX_STREAMS, a reset the RESET_STREAM before it.
        try testing.expectEqual(sent + @as(u64, if (how == .read) 1 else 2), c.hot.tx_pn[2]);
    }
}

test "stream lifetime: no STREAM_DATA_BLOCKED for a reset stream" {
    const io = testing.io;
    for ([_]bool{ false, true }) |by_peer| {
        errdefer std.debug.print("reset by the peer: {}\n", .{by_peer});
        const r = try Receiver.create(io);
        defer r.destroy();
        const c = &r.conn;
        try r.deliver(0, &.{streamFrame(0, 0, "abc", false)}, io);
        try r.deliver(1, &.{if (by_peer)
            resetFrame(0, 3)
        else
            .{ .stop_sending = .{ .stream_id = 0, .error_code = 1 } }}, io);
        const sent = c.hot.tx_pn[2];
        try testing.expectError(error.StreamNotWritable, c.streamSend(0, "x", false));
        try testing.expectEqual(sent, c.hot.tx_pn[2]);
    }
}

test "stream lifetime: a RESET_STREAM before any data opens the stream" {
    const io = testing.io;
    const r = try Receiver.create(io);
    defer r.destroy();
    const c = &r.conn;
    const uni_limit = c.local_max_streams_uni;
    const bidi_limit = c.local_max_streams_bidi;
    // Receive-only: freed at once, and the data that was overtaken is ignored.
    try r.deliver(0, &.{resetFrame(2, 3)}, io);
    try testing.expectEqual(@as(usize, 0), c.streams.count);
    try testing.expectEqual(uni_limit + 1, c.local_max_streams_uni);
    try r.deliver(1, &.{streamFrame(2, 0, "abc", true)}, io);
    try testing.expectEqual(@as(usize, 0), c.streams.count);
    // Bidirectional: our direction is still open.
    try r.deliver(2, &.{resetFrame(0, 3)}, io);
    try r.deliver(3, &.{streamFrame(0, 0, "abc", false)}, io);
    try testing.expectEqual(@as(usize, 1), c.streams.count);
    try expectUnread(c, 0, "abc");
    try testing.expect(!c.streamFinished(0));
    try testing.expectError(error.StreamNotWritable, c.streamSend(0, "x", true));
    try c.resetStream(0, 5);
    try testing.expectEqual(@as(usize, 0), c.streams.count);
    try testing.expectEqual(bidi_limit + 1, c.local_max_streams_bidi);
    try testing.expectEqual(@as(u64, 6), c.conn_flow.recv_total);
    // Not for one too old to tell.
    c.streams.closed[2].end = 5000;
    try r.deliver(4, &.{resetFrame(6, 3)}, io);
    try testing.expectEqual(@as(usize, 0), c.streams.count);
}

test "stream lifetime: a stream that closes after many newer ones stays closed" {
    const io = testing.io;
    const r = try Receiver.create(io);
    defer r.destroy();
    const c = &r.conn;
    try r.deliver(0, &.{streamFrame(2, 0, "abc", false)}, io);
    try expectUnread(c, 2, "abc");
    var pn: u32 = 1;
    for (1..1100) |n| {
        const id: u62 = @intCast(4 * n + 2);
        try r.deliver(pn, &.{streamFrame(id, 0, "abc", true)}, io);
        try expectUnread(c, id, "abc");
        while (c.pollEvent()) |_| {}
        pn += 1;
    }
    try r.deliver(pn, &.{streamFrame(2, 3, "def", true)}, io);
    try expectUnread(c, 2, "def");
    try testing.expectEqual(@as(usize, 0), c.streams.count);
    try testing.expect(c.streamFinished(2));
    const limit = c.local_max_streams_uni;
    try r.deliver(pn + 1, &.{streamFrame(2, 3, "def", true)}, io);
    try testing.expectEqual(@as(usize, 0), c.streams.count);
    try testing.expectEqual(limit, c.local_max_streams_uni);
}

/// What can happen to a stream on which the peer sends 3000 bytes. The first 1000
/// arrive at the start.
const Step = enum { fin, fin_acked, reset, middle, peer_fin, peer_reset };

const Orders = struct {
    r: *Receiver,
    io: std.Io,
    /// Low bits of the stream ID.
    kind: u62,
    /// Every frame of the peer arrives twice, and once more at the end.
    repeat: bool,
    number: u62 = 0,
    pn: u32 = 0,

    const chunk: [1000]u8 = @splat(1);

    fn peerFrame(id: u62, step: Step) ?frame.Frame {
        return switch (step) {
            .middle => streamFrame(id, 1000, &chunk, false),
            .peer_fin => streamFrame(id, 2000, &chunk, true),
            .peer_reset => resetFrame(id, 3000),
            else => null,
        };
    }

    fn arrive(o: *Orders, f: frame.Frame) !void {
        for (0..@as(usize, if (o.repeat) 2 else 1)) |_| {
            try o.r.deliver(o.pn, &.{f}, o.io);
            o.pn += 1;
        }
    }

    fn run(o: *Orders, steps: []const Step) !void {
        errdefer std.debug.print("stream type {d}, repeat {}: {any}\n", .{ o.kind, o.repeat, steps });
        const c = &o.r.conn;
        const id = o.number * 4 + o.kind;
        o.number += 1;
        c.local_max_streams_bidi = std.math.maxInt(u32);
        c.peer_max_streams_bidi = std.math.maxInt(u32);
        const ours = (o.kind & 1 == 0) != c.config.is_server;
        const charged = c.conn_flow.recv_total;
        const first = c.hot.tx_pn[2];
        const start = streamFrame(id, 0, &chunk, false);
        if (!ours) try o.arrive(start);
        for (steps) |step| switch (step) {
            .fin => {
                try c.streamSend(id, "x", true);
                if (ours) try o.arrive(start);
            },
            .fin_acked => try ackAll(o.r, first),
            .reset => c.resetStream(id, 5) catch |err| {
                if (err != error.StreamNotFound) return err;
            },
            else => try o.arrive(peerFrame(id, step).?),
        };
        // Without a reset the application may still want to read, so a stream with
        // unread data waits for the application.
        if (std.mem.indexOfScalar(Step, steps, .reset) == null) {
            if (c.streams.get(id)) |st| {
                try testing.expectEqual(stream_mod.StreamState.closed, st.state);
                try testing.expect(c.streamReadable(id));
                try c.resetStream(id, 5);
            }
        }
        try testing.expect(c.streams.get(id) == null);
        try testing.expectEqual(@as(usize, 0), c.streams.count);
        if (o.repeat) for (steps) |step| {
            if (peerFrame(id, step)) |f| try o.arrive(f);
        };
        try testing.expectEqual(charged + 3000, c.conn_flow.recv_total);
        try testing.expectEqual(@as(usize, 0), c.streams.count);
        try ackAll(o.r, first); // a reset that is not acknowledged takes up room
    }

    /// Run every order of `steps[done..]`. The ACK and the reset follow our FIN, and
    /// so does the reset of the peer, after which no FIN can be sent.
    fn permute(o: *Orders, steps: []Step, done: usize) !void {
        if (done == steps.len) return o.run(steps);
        const ours = (o.kind & 1 == 0) != o.r.conn.config.is_server;
        const fin_sent = std.mem.indexOfScalar(Step, steps[0..done], .fin) != null;
        for (done..steps.len) |i| {
            const step = steps[i];
            if (!fin_sent and (step == .fin_acked or step == .reset or step == .peer_reset or (ours and step != .fin))) continue;
            std.mem.swap(Step, &steps[done], &steps[i]);
            defer std.mem.swap(Step, &steps[done], &steps[i]);
            try o.permute(steps, done + 1);
        }
    }
};

test "stream reset: the slot is freed and the data charged once in every order" {
    const io = testing.io;
    const sets = [_][]const Step{
        &.{ .fin, .fin_acked, .middle, .peer_fin },
        &.{ .fin, .fin_acked, .middle, .peer_reset },
        &.{ .fin, .fin_acked, .middle, .peer_fin, .peer_reset },
        &.{ .fin, .fin_acked, .reset, .middle, .peer_fin },
        &.{ .fin, .fin_acked, .reset, .middle, .peer_reset },
        &.{ .fin, .fin_acked, .reset, .middle, .peer_fin, .peer_reset },
    };
    // Streams opened by the client, seen from both ends, and by the server.
    const Case = struct { client: bool, kind: u62 };
    for ([_]Case{
        .{ .client = false, .kind = 0 },
        .{ .client = true, .kind = 0 },
        .{ .client = true, .kind = 1 },
    }) |case| for ([_]bool{ false, true }) |repeat| {
        const r = try Receiver.createAs(if (case.client) .client else .server, io);
        defer r.destroy();
        r.conn.pmtud_next_probe_ns = std.math.maxInt(i64);
        var o: Orders = .{ .r = r, .io = io, .kind = case.kind, .repeat = repeat };
        for (sets) |set| {
            var steps: [6]Step = undefined;
            @memcpy(steps[0..set.len], set);
            try o.permute(steps[0..set.len], 0);
        }
    };
}

/// Both ends send on three streams, end them, and reset some of them at random
/// times. Some streams are never read.
fn resetTransfer(io: std.Io, seed: u64, loss_pct: u8) !void {
    const p = try Pair.create(io, seed);
    defer p.destroy();
    p.sim.config.loss_pct = loss_pct;
    p.sim.config.reorder_pct = 10;
    var prng = std.Random.DefaultPrng.init(seed ^ 0x5eed);
    const rnd = prng.random();
    const deadline = p.sim.now_ns + 120_000_000_000;
    const Side = struct { total: usize, reads: bool, resets: bool, opened: bool = false, reset: bool = false };
    var sides: [2][Pair.STREAMS]Side = undefined;
    for (&sides) |*end| for (end) |*side| {
        const reads = rnd.boolean();
        side.* = .{ .total = rnd.intRangeAtMost(usize, 1, 100_000), .reads = reads, .resets = !reads or rnd.boolean() };
    };
    while (true) {
        var done = true;
        for (0..2) |i| for (0..Pair.STREAMS) |s| {
            const id: u62 = @intCast(4 * s);
            const c = &p.ends[i];
            const side = &sides[i][s];
            const flow = &p.flows[i][s];
            if (i == 0 or c.streams.get(id) != null) side.opened = true;
            if (!side.opened) {
                done = false;
                continue;
            }
            const refused = if (c.streams.get(id)) |st| st.state == .reset else false;
            while (flow.queued < side.total and !refused and !side.reset) {
                if (!p.queue(i, s, rnd.intRangeAtMost(usize, 20, 1000), side.total)) break;
            }
            const ended = flow.queued == side.total;
            const in = &p.flows[1 - i][s];
            if (side.reads and !side.reset) {
                var buf: [2048]u8 = undefined;
                while (true) {
                    const n = c.streamRecv(id, &buf);
                    if (n == 0) break;
                    for (buf[0..n], in.read..) |b, at| try testing.expectEqual(patternByte(1 - i, id, at), b);
                    in.read += n;
                }
            }
            // A stream the application is done with is reset too. One that the peer
            // reset before our FIN can only be answered with a reset.
            // With nothing on its way, no later step may come to decide in.
            const now = rnd.uintLessThan(u8, 20) == 0 or p.sim.nextDeliveryTime() == null;
            const finished = ended and ((side.resets and now) or c.streamFinished(id));
            if (!side.reset and c.streams.get(id) != null and (refused or finished)) {
                side.reset = true;
                c.resetStream(id, 5) catch {};
            }
            if (ended and c.streams.get(id) != null) done = false;
        };
        for (0..2) |i| {
            var sent: u64 = 0;
            for (p.flows[i]) |flow| sent += flow.queued;
            try testing.expect(p.ends[1 - i].conn_flow.recv_total <= sent);
            if (p.ends[1 - i].conn_flow.recv_total < sent) done = false;
        }
        if (done) return;
        p.flush();
        try p.step(io);
        try testing.expect(p.sim.now_ns < deadline);
    }
}

test "stream reset: random transfers with resets free every ended stream" {
    for ([_]u8{ 0, 10, 20 }, 0..) |loss_pct, i| {
        for (0..5) |n| {
            const seed = 9000 + 1000 * i + n;
            resetTransfer(testing.io, seed, loss_pct) catch |err| {
                std.debug.print("loss {d}%, seed {d}: {t}\n", .{ loss_pct, seed, err });
                return err;
            };
        }
    }
}

test "timer: a packet that cannot be decrypted does not run the timer early" {
    const io = testing.io;
    const r = try blockedServer(io, .nothing_in_flight);
    defer r.destroy();
    const c = &r.conn;
    _ = try wakeUps(r);
    try testing.expect(c.pto_held);
    const due = c.pto_deadline_ns.?;
    try testing.expect(due > r.now);
    var junk: [100]u8 = @splat(0x5a);
    junk[1..][0..cid_mod.len].* = c.local_cid.bytes;
    try c.receive(&junk, CLIENT_ADDR, r.now, 0, io);
    try testing.expectEqual(due, c.pto_deadline_ns.?);
    // The next packet from the peer still does.
    try r.deliver(1, &.{.ping}, io);
    try testing.expect(c.pto_deadline_ns.? <= r.now);
}

test "timer: a waiting PATH_CHALLENGE is repeated by the backoff only" {
    const io = testing.io;
    const r = try blockedServer(io, .path_challenge);
    defer r.destroy();
    const c = &r.conn;
    c.path_validated = false;
    const mask = conn_mod.SEND_QUEUE_DEPTH - 1;
    var out: [1500]u8 = undefined;
    var challenges: usize = 0;
    for (1..201) |pn| {
        r.now += 10_000_000;
        try r.deliver(@intCast(pn), &.{.ping}, io);
        if (c.nextTimeout().? <= r.now) c.tick(r.now);
        while (c.sq_head != c.sq_tail) {
            const is_challenge = c.sq_meta[c.sq_head & mask].path_frame == .challenge;
            if (c.send(&out, r.now) == 0) break;
            if (is_challenge) challenges += 1;
        }
    }
    errdefer std.debug.print("{d} challenges, pto_count {d}\n", .{ challenges, c.loss.pto_count });
    // 2 s of doubling intervals.
    try testing.expect(challenges >= 3 and challenges <= 12);
    try testing.expect(c.loss.pto_count <= 12);
}

test "loss: a transfer finishes when the path gets slower" {
    const io = testing.io;
    const total = 65536;
    // A 0.1 ms round trip first, so the time threshold is at its minimum of 1 ms.
    var sim = NetSim.init(.{ .delay_ns = 50_000 });
    const server = try testing.allocator.create(Conn);
    defer testing.allocator.destroy(server);
    try server.acceptInto(.{}, io);
    defer server.deinit();
    const client = try testing.allocator.create(Conn);
    defer testing.allocator.destroy(client);
    try client.connectInto(.{ .insecure_skip_server_verification = true }, io);
    defer client.deinit();
    try testing.expect(try sim.runPairHandshake(client, server, io));
    try client.streamSend(0, "GET", true);
    try sim.runPairFor(client, server, io, 10_000_000);

    sim.config.delay_ns = 1_500_000;
    const start_ns = sim.now_ns;
    const step_ns = 100_000;
    var queued: usize = 0;
    var received: usize = 0;
    var datagrams: usize = 0;
    var step: usize = 0;
    while (received < total and sim.now_ns < start_ns + 1_000_000_000) : (step += 1) {
        while (queued < total) {
            const n = @min(1200, total - queued);
            const data: [1200]u8 = @splat(0xab);
            server.streamSend(0, data[0..n], queued + n == total) catch break;
            queued += n;
        }
        // The client has packets of its own to send.
        if (step % 4 == 0) {
            try client.sendEncryptedAck(2);
            try client.queuePing();
        }
        sim.drainEndpointSend(client, .c2s);
        const sent_before = server.pkts_sent;
        sim.drainEndpointSend(server, .s2c);
        datagrams += server.pkts_sent - sent_before;
        const until = sim.now_ns + step_ns;
        while (sim.nextDeliveryTime()) |at| {
            if (at > until) break;
            const pkt = sim.deliver().?;
            switch (pkt.dir) {
                .c2s => try server.receive(pkt.data, CLIENT_ADDR, sim.now_ns, 0, io),
                .s2c => try client.receive(pkt.data, SERVER_ADDR, sim.now_ns, 0, io),
            }
        }
        sim.advanceTo(until);
        client.tick(sim.now_ns);
        server.tick(sim.now_ns);
        var buf: [4096]u8 = undefined;
        while (true) {
            const n = client.streamRecv(0, &buf);
            if (n == 0) break;
            received += n;
        }
    }
    try testing.expectEqual(@as(usize, total), received);
    // Nothing was lost, so little is sent twice.
    try testing.expect(datagrams < 200);
}

test "loss: a lost end of a stream is sent again by the PTO" {
    const io = testing.io;
    for (0..2) |i| {
        const p = try Pair.create(io, 1);
        defer p.destroy();
        const total = 5000;
        if (i == 1) try p.ends[0].streamSend(0, "", false); // the client opens the stream
        try p.sim.runPairFor(&p.ends[0], &p.ends[1], io, 100_000_000);
        for (0..3) |_| try testing.expect(p.queue(i, 0, 1000, total));
        p.flush();
        try testing.expectEqual(p.ends[i].sq_head, p.ends[i].sq_tail);

        // The last two packets and the FIN are lost.
        p.sim.advanceTo(p.sim.now_ns + 1_000_000);
        p.sim.config.outage_from_ns = p.sim.now_ns;
        p.sim.config.outage_until_ns = p.sim.now_ns + 1;
        for (0..2) |_| try testing.expect(p.queue(i, 0, 1000, total));
        p.flush();
        try testing.expectEqual(p.ends[i].sq_head, p.ends[i].sq_tail);

        const deadline = p.sim.now_ns + 1_000_000_000;
        while (!p.flows[i][0].ended) {
            try testing.expect(p.sim.now_ns < deadline);
            try p.step(io);
            try p.readAll(i, 0, total);
            p.flush();
        }
    }
}

test "loss: each flight of CRYPTO data is sent again when all of it is lost" {
    const io = testing.io;
    const ms = 1_000_000;
    const ticket_key: [32]u8 = @splat(0x31);
    // ClientHello at 0 ms, server flight at 10 ms, Finished at 20 ms, and
    // HANDSHAKE_DONE and NewSessionTicket at 30 ms.
    for (0..4) |flight| {
        errdefer std.debug.print("flight {d}\n", .{flight});
        var sim = NetSim.init(.{ .delay_ns = 10 * ms });
        sim.config.outage_from_ns = sim.now_ns + @as(i64, @intCast(flight)) * 10 * ms;
        sim.config.outage_until_ns = sim.config.outage_from_ns + 5 * ms;
        const server = try testing.allocator.create(Conn);
        defer testing.allocator.destroy(server);
        try server.acceptInto(.{ .ticket_key = &ticket_key }, io);
        defer server.deinit();
        server.current_time_ns = sim.now_ns;
        const client = try testing.allocator.create(Conn);
        defer testing.allocator.destroy(client);
        try client.connectInto(.{ .insecure_skip_server_verification = true }, io);
        defer client.deinit();
        client.current_time_ns = sim.now_ns;

        try testing.expect(try sim.runPairHandshake(client, server, io));
        server.tick(sim.now_ns); // queues the ticket
        try sim.runPairFor(client, server, io, 1000 * ms);
        try testing.expect(server.handshake_confirmed and client.handshake_confirmed);
        try testing.expect(client.getSessionTicket() != null);
        try testing.expectEqual(@as(?u64, null), server.handshake_done_pn);
    }
}

test "loss: probes without stream data go on, rarely once the budget is used up, and an ACK refills it" {
    for ([_]bool{ true, false }) |credit| {
        const r = try Receiver.create(testing.io);
        defer r.destroy();
        const c = &r.conn;
        c.pmtud_next_probe_ns = std.math.maxInt(i64);
        c.handshake_confirmed = true;
        var wire: [1500]u8 = undefined;
        if (credit) {
            c.pending_max_data = true;
            try c.flushControlFrames();
        } else try c.queuePing();
        try testing.expect(c.send(&wire, r.now) > 0);
        const idle = c.idle_deadline_ns.?;
        var last: i64 = r.now;
        var gap: i64 = 0;
        var sent: usize = 0;
        while (true) {
            r.now = c.nextTimeout().?;
            if (r.now >= idle) break;
            c.tick(r.now);
            const probe = c.sq_meta[c.sq_head & (conn_mod.SEND_QUEUE_DEPTH - 1)];
            if (c.send(&wire, r.now) == 0) continue;
            // With credit outstanding the probe is the credit, not only a PING.
            const kind: std.meta.Tag(@TypeOf(probe.frame_info.frames[0])) = if (credit) .max_data else .ping;
            try testing.expectEqual(kind, std.meta.activeTag(probe.frame_info.frames[0]));
            sent += 1;
            gap = r.now - last;
            last = r.now;
        }
        try testing.expect(sent > 30 and sent < 40);
        try testing.expect(gap >= 5_000_000_000 and gap < 5_100_000_000);
        try testing.expectEqual(idle, c.idle_deadline_ns.?);
        try testing.expectEqual(@as(u8, 30), c.idle_ping_count);
        try ackPacket(c, c.hot.tx_pn[2] - 1);
        try testing.expectEqual(@as(u8, 0), c.idle_ping_count);
    }
}

test "loss: a lost PING is not sent again" {
    const r = try Receiver.create(testing.io);
    defer r.destroy();
    const c = &r.conn;
    c.pmtud_next_probe_ns = std.math.maxInt(i64);
    c.handshake_confirmed = true;
    var wire: [1500]u8 = undefined;
    for (0..4) |_| {
        try c.queuePing();
        try testing.expect(c.send(&wire, r.now) > 0);
    }
    try ackPacket(c, c.hot.tx_pn[2] - 1);
    try testing.expectEqual(@as(usize, 0), c.sendQueueLen());
}

test "loss: unanswered probes do not fill the congestion window" {
    for ([_]bool{ true, false }) |credit| {
        const r = try Receiver.create(testing.io);
        defer r.destroy();
        const c = &r.conn;
        c.pmtud_next_probe_ns = std.math.maxInt(i64);
        c.handshake_confirmed = true;
        c.idle_timeout_i64 = 0;
        var wire: [1500]u8 = undefined;
        if (credit) {
            c.pending_max_data = true;
            try c.flushControlFrames();
        } else try c.queuePing();
        try testing.expect(c.send(&wire, r.now) > 0);
        const size = c.loss.bytes_in_flight;
        var sent: usize = 0;
        var bytes: usize = size;
        while (sent < 600) {
            r.now = c.nextTimeout().?;
            c.tick(r.now);
            while (true) {
                const n = c.send(&wire, r.now);
                if (n == 0) break;
                sent += 1;
                bytes += n;
            }
            // The first 30 probes all count, also the ones older than 5 s.
            if (c.idle_ping_count < 30) try testing.expectEqual(bytes, c.loss.bytes_in_flight);
        }
        try testing.expect(sent * size > c.congestion.cwnd);
        try testing.expect(c.loss.bytes_in_flight <= 2 * (size + 21));

        // New data goes out at once, and the ACK of it finds the lost frame.
        try c.streamSend(1, "abc", false);
        try testing.expect(c.send(&wire, r.now) > 0);
        try ackPacket(c, c.hot.tx_pn[2] - 1);
        try testing.expectEqual(credit, c.pending_max_data);
    }
}

test "loss: old probes stay in flight while the address limit holds back a new one" {
    const r = try Receiver.create(testing.io);
    defer r.destroy();
    const c = &r.conn;
    c.pmtud_next_probe_ns = std.math.maxInt(i64);
    c.handshake_confirmed = true;
    c.idle_timeout_i64 = 0;
    var wire: [1500]u8 = undefined;
    try c.queuePing();
    try testing.expect(c.send(&wire, r.now) > 0);
    while (c.idle_ping_count < 30) {
        r.now = c.nextTimeout().?;
        c.tick(r.now);
        _ = c.send(&wire, r.now);
    }
    c.path_validated = false;
    c.bytes_unvalidated_recv = 10;
    c.bytes_unvalidated_sent = 30;
    const before = c.loss.bytes_in_flight;
    const start = r.now;
    while (r.now < start + 20_000_000_000) {
        r.now = c.nextTimeout().?;
        c.tick(r.now);
        try testing.expectEqual(@as(usize, 0), c.send(&wire, r.now));
    }
    try testing.expectEqual(before, c.loss.bytes_in_flight);
}

/// The STREAM (S), RESET_STREAM (R) and PING (P) frames `send` puts on the wire.
fn sentKinds(r: *Receiver, out: []u8) []const u8 {
    const c = &r.conn;
    var wire: [1500]u8 = undefined;
    var n: usize = 0;
    while (c.sq_head != c.sq_tail) {
        if (c.send(&wire, r.now) == 0) {
            r.now += 1_000_000;
            continue;
        }
        const meta = c.sq_meta[(c.sq_head -% 1) & (conn_mod.SEND_QUEUE_DEPTH - 1)];
        for (meta.frame_info.frames[0..meta.frame_info.count]) |f| {
            if (n == out.len) break;
            out[n] = switch (f) {
                .stream => 'S',
                .reset_stream => 'R',
                .ping => 'P',
                else => continue,
            };
            n += 1;
        }
    }
    return out[0..n];
}

/// A server without path MTU probes whose handshake is confirmed.
fn quietServer(io: std.Io) !*Receiver {
    const r = try Receiver.create(io);
    r.conn.pmtud_next_probe_ns = std.math.maxInt(i64);
    r.conn.handshake_confirmed = true;
    return r;
}

fn fillSendQueue(c: *Conn) void {
    while (c.queuePing()) |_| {} else |_| {}
}

test "stream reset: nothing but the RESET_STREAM is sent, until it is acknowledged" {
    const io = testing.io;
    const flags = [_]bool{ false, true };
    for (flags) |fin| for (flags) |by_peer| for (flags) |waiting| {
        errdefer std.debug.print("fin {}, STOP_SENDING {}, data lost before the reset {}\n", .{ fin, by_peer, waiting });
        const r = try quietServer(io);
        defer r.destroy();
        const c = &r.conn;
        var kinds: [256]u8 = undefined;
        const first = c.hot.tx_pn[2];
        try c.streamSend(1, "abc", false);
        try c.streamSend(1, "def", fin);
        try testing.expectEqualStrings("SS", sentKinds(r, &kinds));
        if (waiting) {
            // The data is lost, and the send queue has no room for it until the reset.
            for (0..3) |_| try c.queuePing();
            try testing.expectEqualStrings("PPP", sentKinds(r, &kinds));
            fillSendQueue(c);
            try ackPacket(c, first + 4);
            try testing.expect(c.stream_pending_retx_count > 0);
            // Empty the queue without an ACK or a timer, which would send the data.
            _ = sentKinds(r, &kinds);
            c.loss.sent.discardEpochInflight(2, &c.loss.bytes_in_flight);
        }
        if (by_peer)
            try r.deliver(0, &.{.{ .stop_sending = .{ .stream_id = 1, .error_code = 7 } }}, io)
        else
            try c.resetStream(1, 7);
        try testing.expectEqualStrings("R", sentKinds(r, &kinds));
        // A second reset sends nothing: the content must not change.
        try c.resetStream(1, 8);
        c.tick(r.now);
        try testing.expectEqualStrings("", sentKinds(r, &kinds));

        // Lost twice, the second time with a full send queue.
        for (flags) |full| {
            for (0..3) |_| try c.queuePing();
            try testing.expectEqualStrings("PPP", sentKinds(r, &kinds));
            const newest = c.hot.tx_pn[2] - 1;
            if (full) fillSendQueue(c);
            try ackPacket(c, newest);
            if (full) {
                try testing.expectEqual(@as(u8, 1), c.pending_reset_count);
                _ = sentKinds(r, &kinds);
                c.tick(r.now);
            }
            try testing.expectEqualStrings("R", sentKinds(r, &kinds));
            const reset = c.findReset(1).?.*.?;
            try testing.expectEqual(@as(u62, 7), reset.error_code);
            try testing.expectEqual(@as(u62, 6), reset.final_size);
        }
        try ackPacket(c, c.hot.tx_pn[2] - 1);
        try testing.expect(c.findReset(1) == null);
        for (0..5) |_| {
            r.now += 1_000_000_000;
            c.tick(r.now);
            const sent = sentKinds(r, &kinds);
            try testing.expect(std.mem.indexOfAny(u8, sent, "SR") == null);
        }
    };
}

test "stream reset: a silent peer gets the RESET_STREAM from each probe, and no data" {
    for ([_]bool{ false, true }) |fin| {
        const r = try quietServer(testing.io);
        defer r.destroy();
        const c = &r.conn;
        var kinds: [64]u8 = undefined;
        try c.streamSend(1, "abc", fin);
        try c.resetStream(1, 7);
        try testing.expectEqualStrings("SR", sentKinds(r, &kinds));
        const first = c.hot.tx_pn[2] - 1;
        for (0..10) |_| {
            const probes = c.idle_ping_count;
            while (c.idle_ping_count == probes) {
                r.now = c.nextTimeout().?;
                c.tick(r.now);
            }
            try testing.expectEqualStrings("R", sentKinds(r, &kinds));
        }
        // An ACK of the first copy is enough.
        try ackPacket(c, first);
        try testing.expect(c.findReset(1) == null);
    }
}

test "stream reset: probes take outstanding RESET_STREAMs in turn" {
    const r = try quietServer(testing.io);
    defer r.destroy();
    const c = &r.conn;
    var kinds: [8]u8 = undefined;
    for ([_]u62{ 3, 7 }) |id| {
        try c.streamSend(id, "x", false);
        try c.resetStream(id, 7);
    }
    try testing.expectEqualStrings("SRSR", sentKinds(r, &kinds));
    for (0..4) |_| {
        r.now = c.nextTimeout().?;
        c.tick(r.now);
        try testing.expectEqualStrings("R", sentKinds(r, &kinds));
    }
    // Each of the two was in one of the last two packets.
    for ([_]u62{ 3, 7 }) |id| try testing.expect(c.findReset(id).?.*.?.packet_number.? + 2 >= c.hot.tx_pn[2]);
}

test "stream reset: copies of a RESET_STREAM that fall out of the sent table are not replaced" {
    const r = try quietServer(testing.io);
    defer r.destroy();
    const c = &r.conn;
    c.idle_timeout_i64 = 0;
    var kinds: [64]u8 = undefined;
    try c.streamSend(3, "x", false);
    try c.resetStream(3, 7);
    _ = sentKinds(r, &kinds);
    while (c.hot.tx_pn[2] < SentTable.EPOCH_SIZES[2] + 700) {
        r.now = c.nextTimeout().?;
        c.tick(r.now);
        try testing.expect(sentKinds(r, &kinds).len <= 1);
    }
    // Still one packet every 5 s.
    try testing.expect(r.now > 2400 * 5_000_000_000);
}

test "stream reset: the slot is free before the RESET_STREAM is acknowledged" {
    const r = try quietServer(testing.io);
    defer r.destroy();
    const c = &r.conn;
    var kinds: [8]u8 = undefined;
    try c.streamSend(3, "abc", false);
    try c.resetStream(3, 7);
    try testing.expectEqual(@as(usize, 0), c.streams.count);
    try testing.expectEqualStrings("SR", sentKinds(r, &kinds));
    // The packet is as large as a PING probe.
    const size = c.sq_meta[(c.sq_head -% 1) & (conn_mod.SEND_QUEUE_DEPTH - 1)].size;
    for (0..3) |_| try c.queuePing();
    try testing.expectEqual(c.sq_meta[c.sq_head & (conn_mod.SEND_QUEUE_DEPTH - 1)].size, size);
    _ = sentKinds(r, &kinds);
    try ackPacket(c, c.hot.tx_pn[2] - 1);
    try testing.expectEqualStrings("R", sentKinds(r, &kinds));
}

test "stream reset: a RESET_STREAM held back by the address limit is sent when the limit allows it" {
    const r = try quietServer(testing.io);
    defer r.destroy();
    const c = &r.conn;
    var kinds: [8]u8 = undefined;
    const first = c.hot.tx_pn[2];
    try c.streamSend(3, "abc", false);
    try ackAll(r, first);
    try testing.expectEqual(@as(?i64, null), c.pto_deadline_ns);
    c.path_validated = false;
    c.bytes_unvalidated_recv = 10;
    c.bytes_unvalidated_sent = 30;
    try testing.expectError(error.AmplificationLimitExceeded, c.resetStream(3, 7));
    try testing.expectEqual(@as(usize, 0), c.streams.count);
    // Nothing is in flight, so only the timer brings the connection back.
    try testing.expect(c.pto_deadline_ns != null);
    c.path_validated = true;
    r.now = c.nextTimeout().?;
    c.tick(r.now);
    try testing.expect(std.mem.endsWith(u8, sentKinds(r, &kinds), "R"));
}

test "stream reset: a RESET_STREAM whose ACK arrives after its slot in the sent table was reused" {
    for ([_]bool{ true, false }) |arrived| {
        errdefer std.debug.print("arrived {}\n", .{arrived});
        const r = try quietServer(testing.io);
        defer r.destroy();
        const c = &r.conn;
        var kinds: [64]u8 = undefined;
        try c.streamSend(3, "x", false);
        try c.resetStream(3, 7);
        const pn = c.hot.tx_pn[2] - 1;
        _ = sentKinds(r, &kinds);
        // Probes push it out.
        c.probing = true;
        for (0..SentTable.EPOCH_SIZES[2]) |_| {
            try c.queuePing();
            try testing.expectEqualStrings("P", sentKinds(r, &kinds));
        }
        c.probing = false;
        try testing.expect(c.loss.sent.get(pn, 2) == null and c.findReset(3) != null);
        // An ACK of an older packet says nothing about it.
        try ackPacket(c, pn - 1);
        try testing.expectEqual(@as(u8, 0), c.pending_reset_count);
        try ackPacket(c, if (arrived) pn else pn + 200);
        try testing.expectEqual(arrived, c.findReset(3) == null);
        try testing.expectEqualStrings(if (arrived) "" else "R", sentKinds(r, &kinds));
    }
}

test "stream reset: a PTO looks past the FIN of a reset stream for data to send" {
    const r = try quietServer(testing.io);
    defer r.destroy();
    const c = &r.conn;
    var kinds: [8]u8 = undefined;
    try c.streamSend(1, "abc", true);
    try c.streamSend(5, "abc", false);
    try c.resetStream(1, 7);
    try testing.expectEqualStrings("SSR", sentKinds(r, &kinds));
    r.now = c.nextTimeout().?;
    c.tick(r.now);
    try testing.expectEqualStrings("SS", sentKinds(r, &kinds));
}

test "stream table: with the table full a new stream of the peer waits for a slot" {
    const io = testing.io;
    const Full = enum { open, reset };
    for (std.enums.values(Full)) |full| for ([_]bool{ false, true }) |by_reset| {
        errdefer std.debug.print("streams of ours {t}, opened by a RESET_STREAM {}\n", .{ full, by_reset });
        const r = try quietServer(io);
        defer r.destroy();
        const c = &r.conn;
        c.congestion.cwnd = 1 << 20;
        var kinds: [64]u8 = undefined;
        const first = c.hot.tx_pn[2];
        const n: u62 = if (full == .open) 16 else 32;
        for (0..n) |i| {
            try c.streamSend(@intCast(4 * i + 3), "x", false);
            if (full == .reset) try c.resetStream(@intCast(4 * i + 3), 7);
        }
        _ = sentKinds(r, &kinds);
        const last = c.hot.tx_pn[2] - 1;
        try testing.expectEqual(@as(usize, 16), c.streams.count);
        const f = if (by_reset) resetFrame(0, 0) else streamFrame(0, 0, "abc", true);
        c.idle_ping_count = 5;
        for (0..3) |pn| {
            try r.deliver(@intCast(pn), &.{f}, io);
            try testing.expect(!try r.acked(pn));
            try testing.expect(c.streams.get(0) == null);
        }
        // Data that is refused counts neither for the window nor as progress.
        try testing.expectEqual(@as(u64, 0), c.conn_flow.recv_total);
        try testing.expectEqual(@as(u8, 5), c.idle_ping_count);

        // One slot gets free, and the data that comes again takes it.
        if (full == .open) try c.resetStream(3, 7) else for (first..last + 1) |pn| try ackPacket(c, pn);
        try testing.expect(c.streams.count < 16);
        try r.deliver(3, &.{f}, io);
        try testing.expect(try r.acked(3));
        try testing.expect(c.streams.get(0) != null);
        if (!by_reset) try expectUnread(c, 0, "abc");
    };
}

test "stream reset: a reset after the connection was closed sends nothing and sets no timer" {
    for ([_]bool{ false, true }) |by_peer| for ([_]bool{ false, true }) |full| {
        errdefer std.debug.print("closed by the peer {}, full send queue {}\n", .{ by_peer, full });
        const r = try quietServer(testing.io);
        defer r.destroy();
        const c = &r.conn;
        try c.streamSend(3, "abc", false);
        if (by_peer)
            try r.deliverAny(0, &.{.{ .connection_close = .{ .error_code = 0, .frame_type = 0, .reason = "", .is_app = false } }}, testing.io)
        else
            try c.close(0, false, "");
        try testing.expect(c.isClosed());
        if (full) fillSendQueue(c);
        const queued = c.sq_tail;
        c.resetStream(3, 7) catch {};
        try testing.expectEqual(queued, c.sq_tail);
        try testing.expectEqual(@as(?i64, null), c.pto_deadline_ns);
        c.tick(r.now); // the closing period starts
        r.now = c.nextTimeout().?;
        c.tick(r.now);
        if (c.nextTimeout()) |due| try testing.expect(due > r.now);
    };
}

test "stream reset: with no room for another reset the stream waits for an ACK" {
    const r = try quietServer(testing.io);
    defer r.destroy();
    const c = &r.conn;
    var kinds: [64]u8 = undefined;
    var id: u62 = 3;
    for (0..c.resets.len) |_| {
        try c.streamSend(id, "x", false);
        try c.resetStream(id, 7);
        id += 4;
    }
    const oldest = c.hot.tx_pn[2];
    try testing.expectEqual(@as(usize, 0), c.streams.count);
    _ = sentKinds(r, &kinds);

    try c.streamSend(id, "x", false);
    try c.resetStream(id, 7);
    try testing.expectEqual(@as(usize, 1), c.streams.count);
    try testing.expectEqualStrings("S", sentKinds(r, &kinds));
    try ackPacket(c, oldest - 1);
    try testing.expectEqual(@as(usize, 0), c.streams.count);
    try testing.expect(c.findReset(id) != null);
}

test "stream reset: a RESET_STREAM acknowledged together with the loss of an older copy is not sent again" {
    const r = try quietServer(testing.io);
    defer r.destroy();
    const c = &r.conn;
    var kinds: [8]u8 = undefined;
    try c.streamSend(3, "x", false);
    try c.resetStream(3, 7);
    try testing.expectEqualStrings("SR", sentKinds(r, &kinds));
    try testing.expect(c.probeControl());
    for (0..2) |_| try c.queuePing();
    try testing.expectEqualStrings("RPP", sentKinds(r, &kinds));
    const last = c.hot.tx_pn[2] - 1;
    var ranges: [32]frame.AckRange = @splat(.{ .gap = 0, .ack_range = 0 });
    ranges[0].ack_range = 2; // the probe and both PINGs
    try c.processAck(.{
        .largest_acked = @intCast(last),
        .ack_delay = 0,
        .ranges = ranges,
        .range_count = 1,
        .ect0 = 0,
        .ect1 = 0,
        .ecn_ce = 0,
        .has_ecn = false,
    }, 2);
    try testing.expectEqual(@as(u8, 0), c.pending_reset_count);
    try testing.expectEqualStrings("", sentKinds(r, &kinds));
}

/// Frames that a PTO or an ACK can have to send again, other than STREAM frames.
const Control = enum {
    max_data,
    max_stream_data,
    max_streams_bidi,
    max_streams_uni,
    handshake_done,
    session_ticket,
    retire_connection_id,
    reset_stream,
    ping,

    /// A server whose sent table is full of packets with this frame, which the peer
    /// has not acknowledged.
    fn fullTable(kind: Control) !*Receiver {
        const r = try quietServer(testing.io);
        errdefer r.destroy();
        const c = &r.conn;
        c.idle_timeout_i64 = 60_000_000_000;
        try r.deliver(0, &.{streamFrame(0, 0, "x", false)}, testing.io);
        var byte: [1]u8 = undefined;
        try testing.expectEqual(@as(usize, 1), c.streamRecv(0, &byte));
        // More than the peer knows of.
        c.conn_flow.recv_max += 1000;
        c.local_max_streams_bidi += 1;
        c.local_max_streams_uni += 1;
        c.nst_saved_len = 50;
        while (c.loss.sent.valid_per_epoch[2] < TABLE) {
            const before = c.hot.tx_pn[2];
            try kind.request(c);
            c.tick(r.now);
            try testing.expect(c.hot.tx_pn[2] > before);
            while (c.sendQueueLen() > 0) {
                _ = try drain(r);
                r.now += 1_000_000;
            }
        }
        return r;
    }

    /// Have the frame sent (again).
    fn request(kind: Control, c: *Conn) !void {
        switch (kind) {
            .max_data => c.pending_max_data = true,
            .max_stream_data => c.streams.get(0).?.last_sent_max_stream_data = 0,
            .max_streams_bidi => c.pending_max_streams_bidi = c.local_max_streams_bidi,
            .max_streams_uni => c.pending_max_streams_uni = c.local_max_streams_uni,
            .handshake_done => c.pending_handshake_done = true,
            .session_ticket => c.pending_new_session_ticket = true,
            .retire_connection_id => c.cid_retirements[0] = .{ .seq = @intCast(c.hot.tx_pn[2]) },
            .reset_stream => {
                c.resets[0] = .{ .stream_id = @intCast(4 * c.hot.tx_pn[2] + 1), .error_code = 7, .final_size = 0 };
                c.pending_reset_count = 1;
            },
            .ping => try c.queuePing(),
        }
    }

    const TABLE = SentTable.EPOCH_SIZES[2];

    /// Call send() until it returns 0. Returns the number of datagrams.
    fn drain(r: *Receiver) !usize {
        var wire: [1500]u8 = undefined;
        for (0..100) |n| if (r.conn.send(&wire, r.now) == 0) return n;
        return error.SendsWithoutEnd;
    }
};

test "sent table: with a silent peer control frames wait, and only probes are sent until the idle timeout" {
    for (std.enums.values(Control)) |kind| {
        errdefer std.debug.print("frame: {s}\n", .{@tagName(kind)});
        // tick() only when a timer is due, and also every 20 ms.
        for ([_]i64{ std.math.maxInt(i64), 20_000_000 }) |interval| {
            const r = try kind.fullTable();
            defer r.destroy();
            const c = &r.conn;
            kind.request(c) catch |err| try testing.expectEqual(error.SentTableFull, err);
            const start = r.now;
            var sent: usize = 0;
            var timers: usize = 0;
            while (c.hot.state != .closed) {
                const due = c.nextTimeout().?;
                if (due <= r.now +| interval) timers += 1;
                r.now = @max(r.now, @min(due, r.now +| interval));
                c.tick(r.now);
                sent += try Control.drain(r);
                try testing.expect(timers < 500);
            }
            try testing.expect(sent > 0 and sent < 200);
            try testing.expect(r.now - start <= 60_000_000_000);
            var idle = false;
            while (c.pollEvent()) |ev| idle = idle or ev == .idle_timed_out;
            try testing.expect(idle);
        }
    }
}

/// Whether a packet with `kind` is sent within 5 s. tick() is called only when
/// nextTimeout() is due.
fn sentWithin5s(r: *Receiver, kind: FrameKind) !bool {
    const c = &r.conn;
    const end = r.now + 5_000_000_000;
    while (true) {
        const first = c.sq_head;
        _ = try Control.drain(r);
        var i = first;
        while (i != c.sq_head) : (i +%= 1) {
            const info = c.sq_meta[i & (conn_mod.SEND_QUEUE_DEPTH - 1)].frame_info;
            for (info.frames[0..info.count]) |f| if (f == kind) return true;
        }
        r.now = @max(r.now, c.nextTimeout() orelse return false);
        if (r.now > end) return false;
        c.tick(r.now);
    }
}

const FrameKind = std.meta.Tag(@import("loss_recovery.zig").FrameInfo);

/// Deliver an ACK of `low` to the newest packet.
fn deliverAckFrom(r: *Receiver, pn: u32, low: u64) !void {
    const largest = r.conn.hot.tx_pn[2] - 1;
    var ack: frame.AckFrame = .{
        .largest_acked = @intCast(largest),
        .ack_delay = 0,
        .ranges = @splat(.{ .gap = 0, .ack_range = 0 }),
        .range_count = 1,
        .ect0 = 0,
        .ect1 = 0,
        .ecn_ce = 0,
        .has_ecn = false,
    };
    ack.ranges[0].ack_range = @intCast(largest - low);
    try r.deliver(pn, &.{.{ .ack = ack }}, testing.io);
}

test "sent table: what is due together with a PTO pushes nothing out, except HANDSHAKE_DONE" {
    for ([_]bool{ false, true }) |handshake_done| {
        const r = try Control.fullTable(.ping);
        defer r.destroy();
        const c = &r.conn;
        const first = c.loss.sent.slots[c.loss.sent.oldestIfFull(2).?].pn;
        c.pmtud_next_probe_ns = 0;
        c.peer_max_udp_payload = 1452;
        c.pending_new_session_ticket = true;
        for (&c.cid_retirements, 10..) |*slot, seq| slot.* = .{ .seq = @intCast(seq) };
        c.pending_handshake_done = handshake_done;
        r.now = @max(r.now, c.pto_deadline_ns.?);
        c.tick(r.now);
        while (c.sendQueueLen() > 0) : (r.now += 1_000_000) _ = try Control.drain(r);
        // The PING of the PTO, and HANDSHAKE_DONE.
        const probes = @as(u64, 1) + @intFromBool(handshake_done);
        try testing.expectEqual(first + probes, c.loss.sent.slots[c.loss.sent.oldestIfFull(2).?].pn);
        try testing.expect(!c.pending_handshake_done and c.pending_new_session_ticket);
    }
}

test "sent table: an ACK sends the control frames that waited" {
    for (std.enums.values(Control)) |kind| {
        errdefer std.debug.print("frame: {s}\n", .{@tagName(kind)});
        // The ACK covers a HANDSHAKE_DONE as well. See the next test.
        if (kind == .handshake_done) continue;
        const r = try kind.fullTable();
        defer r.destroy();
        const c = &r.conn;
        kind.request(c) catch |err| try testing.expectEqual(error.SentTableFull, err);
        try testing.expectEqual(@as(usize, 0), try Control.drain(r));

        try deliverAckFrom(r, 1, 0);
        if (kind == .ping) try c.queuePing();
        try testing.expect(try sentWithin5s(r, switch (kind) {
            .session_ticket => .crypto_frame,
            inline else => |k| @field(FrameKind, @tagName(k)),
        }));
        try c.streamSend(5, "data", false);
        try testing.expectEqual(@as(usize, 1), try Control.drain(r));
    }
}

test "loss: a lost HANDSHAKE_DONE is sent again at once, also when nothing else is in flight" {
    const TABLE = Control.TABLE;
    // Lost by the ACK of three later packets; or pushed out of a full table by a probe.
    for ([_]usize{ 3, TABLE }) |later| {
        errdefer std.debug.print("later packets: {d}\n", .{later});
        const r = try quietServer(testing.io);
        defer r.destroy();
        const c = &r.conn;
        c.idle_timeout_i64 = 60_000_000_000;
        try r.deliver(0, &.{streamFrame(0, 0, "x", false)}, testing.io);
        _ = try Control.drain(r);
        c.pending_handshake_done = true;
        c.tick(r.now);
        try testing.expectEqual(@as(usize, 1), try Control.drain(r));
        const done = c.handshake_done_pn.?;

        for (1..later) |_| {
            try c.queuePing();
            while (c.sendQueueLen() > 0) {
                _ = try Control.drain(r);
                r.now += 1_000_000;
            }
        }
        c.congestion.cwnd = 1_000_000;
        if (later == TABLE) {
            c.probing = true;
            try c.queuePing();
            c.probing = false;
        } else try c.streamSend(1, "data", false);
        while (c.sendQueueLen() > 0) : (r.now += 1_000_000) _ = try Control.drain(r);
        try testing.expectEqual(later != 3, c.pending_handshake_done);
        if (later == TABLE) try testing.expectEqual(@as(u32, TABLE), c.loss.sent.valid_per_epoch[2]);

        r.now += 20_000_000;
        try deliverAckFrom(r, 1, done + 1);
        try testing.expectEqual(@as(u64, 0), c.loss.bytes_in_flight);
        const at = r.now;
        try testing.expect(try sentWithin5s(r, .handshake_done));
        try testing.expectEqual(at, r.now); // no timer needed
    }
}

test "loss: an acknowledged HANDSHAKE_DONE is not sent again when a copy of it still waits" {
    const r = try quietServer(testing.io);
    defer r.destroy();
    const c = &r.conn;
    c.pending_handshake_done = true;
    c.tick(r.now);
    _ = try Control.drain(r);
    const done = c.handshake_done_pn.?;
    c.pending_handshake_done = true;
    r.now += 20_000_000;
    try deliverAckFrom(r, 1, done);
    try testing.expect(!c.pending_handshake_done and c.handshake_done_pn == null);
    try testing.expect(!try sentWithin5s(r, .handshake_done));
}

test "sent table: a queued PING that must be built again is dropped while the table is full" {
    const r = try Control.fullTable(.max_data);
    defer r.destroy();
    const c = &r.conn;
    c.probing = true;
    try c.queuePing();
    c.probing = false;
    // The peer retires the ID that the packet is addressed to.
    c.sq_meta[c.sq_head & (conn_mod.SEND_QUEUE_DEPTH - 1)].dcid_sequence = 0;
    c.peer_cid_retire_prior = 1;
    try testing.expectEqual(@as(usize, 0), try Control.drain(r));
    try testing.expectEqual(@as(usize, 0), c.sendQueueLen());
    try testing.expectEqual(@as(u64, 0), c.bytes_queued);
}

test "close: tick() queues no HANDSHAKE_DONE and no session ticket after CONNECTION_CLOSE" {
    const r = try quietServer(testing.io);
    defer r.destroy();
    const c = &r.conn;
    c.pending_handshake_done = true;
    c.tick(r.now);
    _ = try Control.drain(r);
    c.pending_handshake_done = true;
    c.pending_new_session_ticket = true;
    c.nst_saved_len = 50;
    c.hsdone_retransmit_deadline_ns = r.now; // due before the closing period ends
    try c.close(0, false, "");
    try testing.expectEqual(@as(usize, 1), try Control.drain(r));
    for (0..10) |_| {
        r.now = @max(r.now, c.nextTimeout() orelse break);
        c.tick(r.now);
        try testing.expectEqual(@as(usize, 0), try Control.drain(r));
    } else return error.TimerStaysDue;
    try testing.expectEqual(conn_mod.ConnState.closed, c.hot.state);
}

test "sent table: stream data, new or lost, leaves room for control frames" {
    const r = try quietServer(testing.io);
    defer r.destroy();
    const c = &r.conn;
    c.congestion.cwnd = 1 << 30;
    try r.deliver(0, &.{streamFrame(0, 0, "x", false)}, testing.io);
    var byte: [1]u8 = undefined;
    _ = c.streamRecv(0, &byte);
    _ = try Control.drain(r);
    const first = c.hot.tx_pn[2];
    while (c.streamSend(1, "0123456789", false)) |_| {
        c.congestion.pacing.tokens = 1 << 30;
        _ = try Control.drain(r);
    } else |err| try testing.expectEqual(error.CongestionWindowFull, err);
    // The oldest packet is open, and all after it that are acknowledged or lost still
    // take a slot.
    try ackPacket(c, first + 1);
    try ackSpan(c, first + 50, first + 60);
    c.congestion.pacing.tokens = 1 << 30;
    while (c.sendQueueLen() > 0) : (r.now += 1_000_000) _ = try Control.drain(r);
    while (c.streamSend(1, "0123456789", false)) |_| {
        c.congestion.pacing.tokens = 1 << 30;
        _ = try Control.drain(r);
    } else |_| {}
    try testing.expect(c.loss.sent.used(2) <= SentTable.DATA_LIMIT);

    c.local_max_streams_bidi += 1;
    for ([_]Control{ .max_data, .max_stream_data, .max_streams_bidi, .handshake_done }) |kind| {
        try kind.request(c);
        const at = r.now;
        try testing.expect(try sentWithin5s(r, switch (kind) {
            inline else => |k| if (@hasField(FrameKind, @tagName(k))) @field(FrameKind, @tagName(k)) else unreachable,
        }));
        try testing.expectEqual(at, r.now);
    }
}

test "sent table: with the table full a PATH_RESPONSE is sent and pushes nothing out" {
    const r = try Control.fullTable(.max_data);
    defer r.destroy();
    const c = &r.conn;
    const oldest = c.loss.sent.slots[c.loss.sent.oldestIfFull(2).?].pn;
    const in_flight = c.loss.bytes_in_flight;
    try r.deliver(1, &.{.{ .path_challenge = .{ .data = @splat(3) } }}, testing.io);
    var sent: usize = 0;
    const from = c.sq_head;
    while (c.sendQueueLen() > 0) : (r.now += 1_000_000) _ = try Control.drain(r);
    var i = from;
    while (i != c.sq_head) : (i +%= 1) {
        if (c.sq_meta[i & (conn_mod.SEND_QUEUE_DEPTH - 1)].path_frame == .response) sent += 1;
    }
    try testing.expectEqual(@as(usize, 1), sent);
    try testing.expect(c.loss.sent.get(oldest, 2) != null);
    try testing.expectEqual(in_flight, c.loss.bytes_in_flight);
}

test "close: nothing but CONNECTION_CLOSE is sent, and only the drain timer is left" {
    const io = testing.io;
    for ([_]bool{ false, true }) |paced| {
        const r = try quietServer(io);
        defer r.destroy();
        const c = &r.conn;
        var out: [1500]u8 = undefined;
        try c.streamSend(1, "abc", false);
        try testing.expect(c.send(&out, r.now) > 0);
        try c.streamSend(1, "def", false);
        if (paced) {
            c.congestion.pacing.rate = 1;
            c.congestion.pacing.tokens = 0;
            if (@hasField(@TypeOf(c.congestion), "filled_pipe")) c.congestion.filled_pipe = true;
        }
        fillSendQueue(c);
        try testing.expect(c.sendQueueLen() > 200);
        c.current_time_ns = r.now;
        try c.close(5, true, "bye");
        try testing.expectEqual(@as(u64, 0), c.bytes_queued);
        const only_close = c.closing_frame_len;
        const n = c.send(&out, r.now);
        try testing.expect(n > 0 and n < only_close + 40);
        try testing.expectEqual(@as(usize, 0), c.send(&out, r.now));

        c.zero_rtt_keys = Receiver.keys;
        try testing.expectError(error.StreamNotWritable, c.streamSend(1, "ghi", false));
        c.pending_max_data = true;
        try testing.expectError(error.ConnectionClosed, c.flushControlFrames());
        try testing.expectError(error.ConnectionClosed, c.queuePing());
        try testing.expectError(error.ConnectionClosed, c.queuePmtudProbe(1200));
        try c.resetStream(1, 0);
        try c.sendPathChallenge(@splat(1));
        try testing.expectEqual(@as(usize, 0), c.send(&out, r.now));

        // The first datagram after it is answered, and the timer stays in the future.
        try testing.expectEqual(c.drain_deadline_ns, c.nextTimeout());
        try testing.expect(c.nextTimeout().? > r.now);
        c.tick(r.now + 1_000_000);
        try testing.expectEqual(c.drain_deadline_ns, c.nextTimeout());
        try r.deliverAny(1, &.{.{ .ping = {} }}, io);
        try testing.expect(c.send(&out, r.now) > 0);
        try testing.expectEqual(@as(usize, 0), c.send(&out, r.now));
        c.tick(c.drain_deadline_ns.?);
        try testing.expectEqual(@as(?i64, null), c.nextTimeout());
    }
}

/// A server with a full send queue that pacing holds back, and every timer armed.
fn busyServer() !*Receiver {
    const r = try quietServer(testing.io);
    errdefer r.destroy();
    const c = &r.conn;
    var out: [1500]u8 = undefined;
    c.current_time_ns = r.now;
    try c.streamSend(1, "abc", false);
    try testing.expect(c.send(&out, r.now) > 0);
    try c.streamSend(1, "def", true);
    fillSendQueue(c);
    try testing.expect(c.sendQueueLen() > 200);
    c.congestion.pacing = .{ .rate = 1_000_000, .tokens = 0, .last_refill_ns = r.now - 1_000_000_000 };
    c.pto_deadline_ns = r.now - 1;
    c.time_loss_alarm_ns = r.now - 1;
    c.hsdone_retransmit_deadline_ns = r.now - 1;
    return r;
}

/// The connection of `r` has just ended. It sends `closes` datagrams, and nothing more
/// until its last timer has fired, at which no timer is left.
fn expectEnded(r: *Receiver, closes: usize) !void {
    const c = &r.conn;
    var out: [1500]u8 = undefined;
    try testing.expect(c.isClosed());
    try testing.expectEqual(closes, c.sendQueueLen());
    try testing.expectEqual(@as(u64, 0), c.bytes_queued);
    for (0..closes) |_| try testing.expect(c.send(&out, r.now) > 0);
    for (0..3) |_| {
        try testing.expectEqual(@as(usize, 0), c.send(&out, r.now));
        try c.close(0, true, ""); // has no effect any more
        try testing.expectEqual(@as(usize, 0), c.send(&out, r.now));
        const next = c.nextTimeout() orelse break;
        try testing.expect(next > r.now);
        r.now = next;
        c.tick(r.now);
    }
    try testing.expectEqual(conn_mod.ConnState.closed, c.hot.state);
    try testing.expectEqual(@as(?i64, null), c.nextTimeout());
}

test "end: close() drops the queue and leaves no timer due" {
    const r = try busyServer();
    defer r.destroy();
    try r.conn.close(0, true, "");
    try expectEnded(r, 1);
}

test "end: the closing period drops a CONNECTION_CLOSE that was not sent in time" {
    const r = try busyServer();
    defer r.destroy();
    try r.conn.close(0, true, "");
    r.now += 1_000_000_000;
    r.conn.tick(r.now); // the period starts
    try testing.expectEqual(conn_mod.ConnState.closing, r.conn.hot.state);
    try testing.expectEqual(@as(usize, 1), r.conn.sendQueueLen());
    r.now = r.conn.nextTimeout().?; // and nobody calls send() until its end
    r.conn.tick(r.now);
    try testing.expectEqual(conn_mod.ConnState.closed, r.conn.hot.state);
    try expectEnded(r, 0);
}

test "end: close() after a quiet time still sends CONNECTION_CLOSE, and the period starts then" {
    const Call = enum { send, tick, receive };
    for ([_]enum { short, long, past_idle_timeout }{ .short, .long, .past_idle_timeout }) |quiet| {
        for ([_]Call{ .send, .tick, .receive }) |first| {
            errdefer std.debug.print("{s} quiet time, then {s}()\n", .{ @tagName(quiet), @tagName(first) });
            const r = try quietServer(testing.io);
            defer r.destroy();
            const c = &r.conn;
            var out: [1500]u8 = undefined;
            try r.deliverAny(0, &.{.ping}, testing.io);
            while (c.send(&out, r.now) > 0) {}
            switch (quiet) {
                .short => r.now += 10_000_000,
                .long => r.now += 5_000_000_000,
                .past_idle_timeout => r.now = c.idle_deadline_ns.? + 1,
            }
            try c.close(0, true, "");
            // Due at once: the period has not started.
            try testing.expectEqual(@as(?i64, c.current_time_ns), c.nextTimeout());
            try testing.expect(c.nextTimeout().? <= r.now);
            switch (first) {
                .send => {},
                .tick => c.tick(r.now),
                .receive => try r.deliverAny(1, &.{.ping}, testing.io),
            }
            const period: i64 = @intCast(3 * c.loss.rtt.ptoBase(c.cached_max_ack_delay_ns));
            const end = r.now + period;
            if (first != .send) try testing.expectEqual(@as(?i64, end), c.nextTimeout());
            try testing.expect(c.send(&out, r.now) > 0);
            try testing.expectEqual(@as(?i64, end), c.nextTimeout());
            // Later calls do not move it.
            c.tick(end - 1);
            while (c.send(&out, end - 1) > 0) {}
            try testing.expectEqual(conn_mod.ConnState.closing, c.hot.state);
            try testing.expectEqual(@as(?i64, end), c.nextTimeout());
            while (c.pollEvent()) |_| {}
            c.tick(end);
            try testing.expectEqual(conn_mod.ConnState.closed, c.hot.state);
            try testing.expectEqual(@as(?i64, null), c.nextTimeout());
            try testing.expect(c.pollEvent().? == .connection_closed);
            c.tick(end + 60_000_000_000);
            try testing.expectEqual(null, c.pollEvent());
        }
    }
}

test "end: a loop that wakes only for nextTimeout() sends CONNECTION_CLOSE and gets to the end" {
    // Both end the connection in a call that is not told the time.
    for ([_]enum { close, error_in_stream_send }{ .close, .error_in_stream_send }) |how| {
        errdefer std.debug.print("{s}\n", .{@tagName(how)});
        const r = try quietServer(testing.io);
        defer r.destroy();
        const c = &r.conn;
        var out: [1500]u8 = undefined;
        try r.deliverAny(0, &.{.ping}, testing.io);
        while (c.send(&out, r.now) > 0) {}
        r.now += 1_000_000_000;
        switch (how) {
            .close => try c.close(0, true, ""),
            .error_in_stream_send => {
                // The last packet that the key may encrypt, with a key update under way.
                c.key_update_pending = true;
                c.app_tx_pkts = crypto.confidentialityLimit(c.tls_state.negotiatedCipher()) - 1;
                try c.streamSend(1, "abc", false);
            },
        }
        try testing.expectEqual(conn_mod.ConnState.closing, c.hot.state);
        while (c.pollEvent()) |_| {}

        var wakes: usize = 0;
        var datagrams: usize = 0;
        while (c.nextTimeout()) |due| {
            wakes += 1;
            try testing.expect(wakes <= 2);
            r.now = @max(r.now, due);
            c.tick(r.now);
            if (c.nextTimeout()) |next| try testing.expect(next > r.now);
            while (c.send(&out, r.now) > 0) datagrams += 1;
        }
        try testing.expectEqual(@as(usize, 2), wakes);
        try testing.expectEqual(@as(usize, 1), datagrams);
        try testing.expectEqual(conn_mod.ConnState.closed, c.hot.state);
        try testing.expect(c.pollEvent().? == .connection_closed);
    }
}

test "end: a client that closes before its first receive() or tick() still sends CONNECTION_CLOSE" {
    const c = try testing.allocator.create(Conn);
    defer testing.allocator.destroy(c);
    try c.connectInto(.{ .insecure_skip_server_verification = true }, testing.io);
    defer c.deinit();
    var out: [1500]u8 = undefined;
    const now: i64 = 5_000_000_000_000;
    while (c.send(&out, now) > 0) {}
    try c.close(0, true, "");
    c.tick(now + 1_000_000);
    try testing.expect(c.send(&out, now + 1_000_000) > 0);
}

test "end: a close from the peer drops the queue and leaves no timer due" {
    const r = try busyServer();
    defer r.destroy();
    try r.deliverAny(0, &.{.{ .connection_close = .{ .error_code = 0, .frame_type = 0, .reason = "", .is_app = false } }}, testing.io);
    try testing.expect(r.conn.isDraining());
    try expectEnded(r, 0);
}

test "end: an error drops the queue and leaves no timer due" {
    const r = try busyServer();
    defer r.destroy();
    // Only a server sends HANDSHAKE_DONE: PROTOCOL_VIOLATION.
    try r.deliverBad(0, 0x0a, &.{.handshake_done}, testing.io);
    try expectEnded(r, 1);
}

test "end: HANDSHAKE_DONE behind a CONNECTION_CLOSE in the same packet does not reopen the connection" {
    const r = try Receiver.createAs(.client, testing.io);
    defer r.destroy();
    r.conn.hot.state = .handshake;
    try r.deliverAny(0, &.{ .{ .connection_close = .{ .error_code = 0, .frame_type = 0, .reason = "", .is_app = false } }, .handshake_done }, testing.io);
    try testing.expect(r.conn.isDraining());
    try expectEnded(r, 0);
}

test "end: the idle timeout drops the queue and leaves no timer due" {
    const r = try busyServer();
    defer r.destroy();
    r.now += 1_000_000;
    r.conn.idle_deadline_ns = r.now;
    r.conn.tick(r.now);
    try testing.expectEqual(conn_mod.ConnState.closed, r.conn.hot.state);
    try expectEnded(r, 0);
}

test "end: a stateless reset drops the queue and leaves no timer due" {
    // The reset is random bytes: it can look like a packet with either key phase, or like
    // one that was already received.
    for ([_]enum { same_phase, other_phase, duplicate }{ .same_phase, .other_phase, .duplicate }) |looks_like| {
        errdefer std.debug.print("{s}\n", .{@tagName(looks_like)});
        const r = try busyServer();
        defer r.destroy();
        const c = &r.conn;
        const token: [16]u8 = @splat(0x77);
        c.peer_cid_table[0] = .{ .cid = .{}, .seq = 0, .reset_token = token, .valid = true, .used = true };
        var wire: [60]u8 = @splat(0x33);
        const hdr = packet.encodeShortHeader(&wire, &c.local_cid.bytes, 5, looks_like == .other_phase);
        crypto.applyHeaderProtection(Receiver.keys, &wire[0], wire[hdr - 4 ..][0..4], wire[hdr..][0..16]);
        wire[wire.len - 16 ..].* = token;
        if (looks_like == .duplicate) c.markPnReceived(2, 5);
        try c.receive(&wire, CLIENT_ADDR, r.now, 0, testing.io);
        try testing.expectEqual(conn_mod.ConnState.closed, c.hot.state);
        try expectEnded(r, 0);
    }
}

test "end: the handshake time limit drops the queue and leaves no timer due" {
    const r = try busyServer();
    defer r.destroy();
    r.conn.handshake_confirmed = false;
    r.now += 1_000_000;
    r.conn.handshake_deadline_ns = r.now;
    r.conn.tick(r.now);
    try testing.expectEqual(conn_mod.ConnState.closed, r.conn.hot.state);
    try expectEnded(r, 0);
}
