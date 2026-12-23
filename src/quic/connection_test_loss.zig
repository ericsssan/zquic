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

    /// Advance to the next event. The caller has flushed both ends.
    fn step(p: *Pair, io: std.Io) !void {
        var next = p.sim.nextDeliveryTime();
        for (&p.ends) |*c| {
            if (c.nextTimeout()) |t| next = @min(next orelse t, t);
        }
        p.sim.advanceTo(next orelse return error.NoTimer);
        for (&p.ends) |*c| {
            if (c.nextTimeout()) |t| if (t <= p.sim.now_ns) c.tick(p.sim.now_ns);
        }
        const due = p.sim.nextDeliveryTime() orelse return;
        if (due > p.sim.now_ns) return;
        const pkt = p.sim.deliver().?;
        const to: usize = if (pkt.dir == .c2s) 1 else 0;
        try p.ends[to].receive(pkt.data, if (to == 1) CLIENT_ADDR else SERVER_ADDR, p.sim.now_ns, 0, io);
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
};

/// A connection with fixed 1-RTT keys, for packets built by the test.
const Receiver = struct {
    const keys: crypto.PacketKeys = .{ .key = @splat(0xaa), .iv = @splat(0xbb), .hp = @splat(0xcc), .suite = .aes_128_gcm };

    conn: Conn,
    /// Receive buffers, used in turn. A slice borrowed from one packet has to be
    /// saved when the next packet arrives.
    wire: [2][1500]u8 = undefined,

    fn create(io: std.Io) !*Receiver {
        const r = try testing.allocator.create(Receiver);
        errdefer testing.allocator.destroy(r);
        r.conn = try Conn.accept(.{}, io);
        r.conn.hot.state = .established;
        r.conn.app_keys = .{ .client = keys, .server = keys };
        r.conn.path_validated = true;
        r.conn.peer_addr = CLIENT_ADDR;
        return r;
    }

    fn destroy(r: *Receiver) void {
        r.conn.deinit();
        testing.allocator.destroy(r);
    }

    fn deliver(r: *Receiver, pn: u32, frames: []const frame.Frame, io: std.Io) !void {
        var plain: [1400]u8 = undefined;
        var len: usize = 0;
        for (frames) |f| len += frame.encodeFrame(plain[len..], f);
        while (len < 8) len += frame.encodeFrame(plain[len..], .{ .padding = 1 });
        const wire = &r.wire[pn % 2];
        const hdr = packet.encodeShortHeader(wire, &r.conn.local_cid.bytes, pn, false);
        crypto.encryptPayload(keys, pn, wire[0..hdr], plain[0..len], wire[hdr..][0 .. len + 16]);
        crypto.applyHeaderProtection(keys, &wire[0], wire[hdr - 4 ..][0..4], wire[hdr..][0..16]);
        try r.conn.receive(wire[0 .. hdr + len + 16], CLIENT_ADDR, 1_000_000_000, 0, io);
        try testing.expect(!r.conn.isClosed());
    }

    /// Whether the newest ACK in the send queue covers `pn`.
    fn acked(r: *Receiver, pn: u64) !bool {
        var out: [1500]u8 = undefined;
        var covered = false;
        while (true) {
            const n = r.conn.send(&out, 1_000_000_000);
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

test "loss: data is sent again when the sent table reuses its slot" {
    const r = try Receiver.create(testing.io);
    defer r.destroy();
    const c = &r.conn;
    try c.streamSend(0, "data", false);
    var out: [1500]u8 = undefined;
    try testing.expect(c.send(&out, 1_000_000_000) > 0);
    c.hot.tx_pn[2] += @import("loss_recovery.zig").SentPacketTable.EPOCH_SIZES[2] - 1;
    try c.queuePing();
    try testing.expect(c.send(&out, 1_000_000_000) > 0);
    try testing.expectEqual(@as(u8, 1), c.stream_pending_retx_count);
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
    try testing.expect(c.streams.get(0).?.pending_reset != null);
    try testing.expectEqual(@as(u8, 1), c.pending_reset_count);
    c.sq_head = c.sq_tail;
    c.tick(1_000_000_001);
    try testing.expect(c.streams.get(0).?.pending_reset == null);
    try testing.expectEqual(@as(u8, 0), c.pending_reset_count);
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

fn transfer(io: std.Io, seed: u64, loss_pct: u8, total: usize) !void {
    const p = try Pair.create(io, seed);
    defer p.destroy();
    p.sim.config.loss_pct = loss_pct;
    p.sim.config.reorder_pct = 5;
    var prng = std.Random.DefaultPrng.init(seed ^ 0x5eed);
    const rnd = prng.random();
    const deadline = p.sim.now_ns + 120_000_000_000;
    while (true) {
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
            transfer(testing.io, seed, loss_pct, 48 * 1024) catch |err| {
                std.debug.print("loss {d}%, seed {d}: {t}\n", .{ loss_pct, seed, err });
                return err;
            };
        }
    }
}
