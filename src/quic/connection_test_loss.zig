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
        const r = try testing.allocator.create(Receiver);
        errdefer testing.allocator.destroy(r);
        r.* = .{ .conn = try Conn.accept(.{}, io) };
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

test "timer: a connection that cannot send is woken a few times, not all the time" {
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
