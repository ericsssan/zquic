//! When the peer address, the idle timer, the ECN counters and the amplification
//! budget change (RFC 9000 §8, §9.1-§9.4, §10.1, §13.4.1).

const std = @import("std");
const testing = std.testing;
const conn_mod = @import("connection.zig");
const frame = @import("frame.zig");
const packet = @import("packet.zig");
const varint = @import("varint.zig");
const NetSim = @import("netsim.zig").NetSim;
const Conn = conn_mod.Connection(16);
const SocketAddr = conn_mod.SocketAddr;

const CLIENT_ADDR: SocketAddr = .{ .v4 = .{ .addr = .{ 127, 0, 0, 1 }, .port = 12345 } };
const SERVER_ADDR: SocketAddr = .{ .v4 = .{ .addr = .{ 127, 0, 0, 1 }, .port = 4433 } };
const NEW_ADDR: SocketAddr = .{ .v4 = .{ .addr = .{ 10, 0, 0, 7 }, .port = 5555 } };
const OTHER_ADDR: SocketAddr = .{ .v4 = .{ .addr = .{ 10, 9, 9, 9 }, .port = 6666 } };

const ECT0 = 2;
const CE = 3;
const MS = 1_000_000;

const Role = enum { server, client };
const ROLES = [_]Role{ .server, .client };
const CHALLENGE: frame.Frame = .{ .path_challenge = .{ .data = @splat(0x5a) } };

/// Everything a datagram that is not accepted must leave alone.
const State = struct {
    addr: SocketAddr,
    path_validated: bool,
    queued: usize,
    challenge: ?[8]u8,
    idle: ?i64,
    ect0: [3]u64,
    ce: [3]u64,
    budget: [2]u64,

    fn of(c: *const Conn) State {
        return .{
            .addr = c.peer_addr,
            .path_validated = c.path_validated,
            .queued = c.sendQueueLen(),
            .challenge = c.pending_path_challenge,
            .idle = c.idle_deadline_ns,
            .ect0 = c.ecn_ect0_recv,
            .ce = c.ecn_ce_recv,
            .budget = .{ c.bytes_unvalidated_recv, c.bytes_unvalidated_sent },
        };
    }
};

/// A client and a server. `rx` is the endpoint under test, `tx` its peer.
const Pair = struct {
    sim: NetSim,
    server: Conn,
    client: Conn,
    role: Role,
    now: i64 = 0,
    buf: [1500]u8 = undefined,

    fn create(role: Role, server_config: conn_mod.Config, io: std.Io) !*Pair {
        const p = try testing.allocator.create(Pair);
        errdefer testing.allocator.destroy(p);
        p.* = .{ .sim = NetSim.init(.{ .seed = 9000 }), .server = undefined, .client = undefined, .role = role };
        p.server = try Conn.accept(server_config, io);
        p.client = try Conn.connect(.{ .insecure_skip_server_verification = true }, io);
        return p;
    }

    fn established(role: Role, io: std.Io) !*Pair {
        const p = try create(role, .{}, io);
        errdefer p.destroy();
        try testing.expect(try p.sim.runPairHandshake(&p.client, &p.server, io));
        try p.sim.runPairIdle(&p.client, &p.server, io);
        p.now = p.sim.now_ns;
        while (p.rx().pollEvent()) |_| {}
        try testing.expectEqual(@as(usize, 0), p.rx().sendQueueLen());
        try testing.expectEqual(@as(usize, 0), p.tx().sendQueueLen());
        return p;
    }

    fn destroy(p: *Pair) void {
        p.client.deinit();
        p.server.deinit();
        testing.allocator.destroy(p);
    }

    fn rx(p: *Pair) *Conn {
        return if (p.role == .server) &p.server else &p.client;
    }

    fn tx(p: *Pair) *Conn {
        return if (p.role == .server) &p.client else &p.server;
    }

    fn txAddr(p: *Pair) SocketAddr {
        return if (p.role == .server) CLIENT_ADDR else SERVER_ADDR;
    }

    /// One 1-RTT packet from the peer with `frames`.
    fn build(p: *Pair, buf: []u8, frames: []const frame.Frame) ![]u8 {
        const t = p.tx();
        var pos: usize = 0;
        for (frames) |f| pos += frame.encodeFrame(t.pkt_scratch[pos..], f);
        _ = try t.sendShortHeaderPacket(pos, null, false);
        const n = t.send(buf, p.now);
        try testing.expect(n > 0);
        try testing.expectEqual(@as(usize, 0), t.sendQueueLen());
        return buf[0..n];
    }

    fn deliver(p: *Pair, data: []u8, src: SocketAddr, ecn: u2, io: std.Io) !void {
        p.now += MS;
        try p.rx().receive(data, src, p.now, ecn, io);
    }

    fn sendFrames(p: *Pair, frames: []const frame.Frame, src: SocketAddr, ecn: u2, io: std.Io) !usize {
        const data = try p.build(&p.buf, frames);
        try p.deliver(data, src, ecn, io);
        return data.len;
    }

    fn idleFromNow(p: *Pair) ?i64 {
        return p.now + p.rx().idle_timeout_i64;
    }

    /// Discard what the endpoint under test has queued.
    fn drain(p: *Pair) void {
        var buf: [1500]u8 = undefined;
        while (p.rx().send(&buf, p.now) > 0) {}
    }

    /// Hand the queued datagrams that go to `addr` to the peer, and return its
    /// answers from `addr`. Datagrams to other addresses are lost.
    fn exchange(p: *Pair, addr: SocketAddr, io: std.Io) !void {
        var buf: [1500]u8 = undefined;
        while (true) {
            const n = p.rx().send(&buf, p.now);
            if (n == 0) break;
            if (!p.rx().sendAddr().eql(addr)) continue;
            const from = if (p.role == .server) SERVER_ADDR else CLIENT_ADDR;
            try p.tx().receive(buf[0..n], from, p.now, 0, io);
        }
        while (true) {
            const n = p.tx().send(&buf, p.now);
            if (n == 0) return;
            try p.deliver(buf[0..n], addr, 0, io);
        }
    }
};

fn junk(c: *const Conn, buf: *[60]u8, long: bool) []u8 {
    for (buf, 0..) |*b, i| b.* = @truncate(i *% 37 +% 11);
    if (long) {
        buf[0] = 0xe0; // Handshake
        std.mem.writeInt(u32, buf[1..5], packet.QUIC_VERSION_1, .big);
        buf[5] = 8;
        buf[6..14].* = c.local_cid.bytes;
        buf[14] = 0;
        buf[15] = 44;
    } else {
        buf[0] = 0x43;
        buf[1..9].* = c.local_cid.bytes;
    }
    return buf;
}

test "path: the address changes only with an accepted packet" {
    const io = testing.io;
    for (ROLES) |role| {
        const p = try Pair.established(role, io);
        defer p.destroy();
        const before = State.of(p.rx());
        var buf: [60]u8 = undefined;
        for ([_]bool{ false, true }) |long| {
            p.deliver(junk(p.rx(), &buf, long), NEW_ADDR, ECT0, io) catch {};
            try testing.expectEqualDeep(before, State.of(p.rx()));
        }
        // A real packet with one changed bit, and one from the peer address.
        for ([_]SocketAddr{ NEW_ADDR, p.txAddr() }) |src| {
            const data = try p.build(&p.buf, &.{.ping});
            data[data.len - 1] ^= 1;
            try p.deliver(data, src, CE, io);
            try testing.expectEqualDeep(before, State.of(p.rx()));
        }
        try testing.expectEqual(@as(?conn_mod.Event, null), p.rx().pollEvent());
    }
}

test "path: a duplicate does not change the address" {
    const io = testing.io;
    for (ROLES) |role| {
        const p = try Pair.established(role, io);
        defer p.destroy();
        const data = try p.build(&p.buf, &.{.ping});
        var copy: [1500]u8 = undefined;
        @memcpy(copy[0..data.len], data);
        try p.deliver(data, p.txAddr(), ECT0, io);
        try testing.expectEqual([3]u64{ 0, 0, 1 }, p.rx().ecn_ect0_recv);
        p.drain();
        const before = State.of(p.rx());
        try p.deliver(copy[0..data.len], NEW_ADDR, ECT0, io);
        try testing.expectEqualDeep(before, State.of(p.rx()));
    }
}

test "path: a reordered older packet from a new address does not change the address" {
    const io = testing.io;
    for (ROLES) |role| {
        const p = try Pair.established(role, io);
        defer p.destroy();
        var old_buf: [1500]u8 = undefined;
        const old = try p.build(&old_buf, &.{.ping});
        _ = try p.sendFrames(&.{.ping}, p.txAddr(), 0, io);
        p.drain();
        try p.deliver(old, NEW_ADDR, CE, io);
        const r = p.rx();
        try testing.expect(r.peer_addr.eql(p.txAddr()));
        try testing.expect(r.path_validated);
        try testing.expectEqual(@as(?[8]u8, null), r.pending_path_challenge);
        try testing.expectEqual(@as(usize, 1), r.sendQueueLen()); // the ACK
        // It was still a new packet.
        try testing.expectEqual(p.idleFromNow(), r.idle_deadline_ns);
        try testing.expectEqual([3]u64{ 0, 0, 1 }, r.ecn_ce_recv);
    }
}

test "path: a probing packet is answered at its source without an address change" {
    const io = testing.io;
    for (ROLES) |role| {
        const p = try Pair.established(role, io);
        defer p.destroy();
        const r = p.rx();
        _ = try p.sendFrames(&.{ CHALLENGE, .{ .padding = 20 } }, NEW_ADDR, ECT0, io);
        try testing.expect(r.peer_addr.eql(p.txAddr()));
        try testing.expect(r.path_validated);
        try testing.expectEqual(@as(?[8]u8, null), r.pending_path_challenge);
        try testing.expectEqual(p.idleFromNow(), r.idle_deadline_ns);
        try testing.expectEqual([3]u64{ 0, 0, 1 }, r.ecn_ect0_recv);
        try testing.expectEqual(@as(?conn_mod.Event, null), r.pollEvent());

        // PATH_RESPONSE to the source, ACK to the peer address.
        try testing.expectEqual(@as(usize, 2), r.sendQueueLen());
        var buf: [1500]u8 = undefined;
        try testing.expect(r.send(&buf, p.now) > 0);
        try testing.expect(r.sendAddr().eql(NEW_ADDR));
        try testing.expect(r.send(&buf, p.now) > 0);
        try testing.expect(r.sendAddr().eql(p.txAddr()));

        // A later packet that is not probing completes the move.
        const before = r.largest_nonprobing_pn;
        _ = try p.sendFrames(&.{CHALLENGE}, NEW_ADDR, 0, io);
        try testing.expectEqual(before, r.largest_nonprobing_pn);
        p.drain();
        _ = try p.sendFrames(&.{ CHALLENGE, .ping }, NEW_ADDR, 0, io);
        try testing.expect(r.largest_nonprobing_pn.? > before.?);
        try testing.expect(r.peer_addr.eql(NEW_ADDR));
    }
}

test "path: a probing packet that arrives first does not hold back the address change" {
    const io = testing.io;
    for (ROLES) |role| {
        const p = try Pair.established(role, io);
        defer p.destroy();
        var normal_buf: [1500]u8 = undefined;
        const normal = try p.build(&normal_buf, &.{.ping});
        _ = try p.sendFrames(&.{CHALLENGE}, NEW_ADDR, 0, io);
        try testing.expect(p.rx().peer_addr.eql(p.txAddr()));
        try p.deliver(normal, NEW_ADDR, 0, io);
        try testing.expect(p.rx().peer_addr.eql(NEW_ADDR));
    }
}

test "path: a queued PATH_RESPONSE keeps its destination when the address changes" {
    const io = testing.io;
    for (ROLES) |role| for ([_]bool{ false, true }) |retire| {
        const p = try Pair.established(role, io);
        defer p.destroy();
        const r = p.rx();
        _ = try p.sendFrames(&.{CHALLENGE}, p.txAddr(), 0, io);
        _ = try p.sendFrames(&.{.ping}, NEW_ADDR, 0, io);
        try testing.expect(r.peer_addr.eql(NEW_ADDR));
        var buf: [1500]u8 = undefined;
        try testing.expect(r.send(&buf, p.now) > 0); // the PATH_CHALLENGE
        try testing.expect(r.sendAddr().eql(NEW_ADDR));
        // The budget of the new address has no room left.
        r.bytes_unvalidated_sent = 3 * r.bytes_unvalidated_recv;
        const sent = r.bytes_unvalidated_sent;
        if (retire) {
            // Queued packets for the old connection ID are built again.
            const seq = r.peer_dcid_sequence + 20; // not one that the handshake issued
            r.processNewConnectionId(.{
                .sequence_number = seq,
                .retire_prior_to = seq,
                .cid = @splat(0x42),
                .cid_len = 8,
                .stateless_reset_token = @splat(0x24),
            });
            try testing.expect(!r.isClosed());
        }
        var responses: usize = 0;
        while (r.send(&buf, p.now) > 0) {
            if (r.last_send_addr) |to| {
                try testing.expect(to.eql(p.txAddr()));
                responses += 1;
            }
        }
        try testing.expectEqual(@as(usize, 1), responses);
        try testing.expectEqual(sent, r.bytes_unvalidated_sent);
    };
}

test "path: replies to a probe stay within three times its size" {
    const io = testing.io;
    const p = try Pair.established(.server, io);
    defer p.destroy();
    for ([_]usize{ 0, 370, 1200 }) |padding| {
        const len = try p.sendFrames(&.{ CHALLENGE, .{ .padding = padding } }, NEW_ADDR, 0, io);
        var buf: [1500]u8 = undefined;
        var replied: usize = 0;
        while (true) {
            const n = p.server.send(&buf, p.now);
            if (n == 0) break;
            if (p.server.sendAddr().eql(NEW_ADDR)) replied += n;
        }
        try testing.expect(replied > 0);
        try testing.expect(replied <= 3 * len);
    }
}

test "path: one datagram gets one PATH_RESPONSE, for its first PATH_CHALLENGE" {
    const io = testing.io;
    const second: frame.Frame = .{ .path_challenge = .{ .data = @splat(0x6b) } };
    for (ROLES) |role| for ([_]bool{ false, true }) |other| {
        const p = try Pair.established(role, io);
        defer p.destroy();
        const r = p.rx();
        const addr = if (other) OTHER_ADDR else p.txAddr();
        var frames: [21]frame.Frame = @splat(second);
        frames[0] = CHALLENGE;
        for (0..2) |_| {
            _ = try p.sendFrames(&frames, addr, 0, io);
            var responses: usize = 0;
            var i = r.sq_head;
            while (i != r.sq_tail) : (i +%= 1) {
                const path_frame = r.sq_meta[i & (conn_mod.SEND_QUEUE_DEPTH - 1)].path_frame;
                if (path_frame != .response) continue;
                try testing.expectEqualSlices(u8, &CHALLENGE.path_challenge.data, &path_frame.response);
                responses += 1;
            }
            try testing.expectEqual(@as(usize, 1), responses);
            p.drain();
        }
    };
}

test "path: a normal packet from a new address changes the address" {
    const io = testing.io;
    for (ROLES) |role| {
        const p = try Pair.established(role, io);
        defer p.destroy();
        const r = p.rx();
        // Bytes that are not accepted at the new address do not count for it.
        var bad: [60]u8 = undefined;
        try p.deliver(junk(r, &bad, false), NEW_ADDR, ECT0, io);
        const cwnd = r.congestion.cwnd;
        r.loss.rtt.initialized = true;
        const len = try p.sendFrames(&.{.ping}, NEW_ADDR, ECT0, io);
        try testing.expect(r.peer_addr.eql(NEW_ADDR));
        try testing.expect(!r.loss.rtt.initialized);
        try testing.expectEqual(cwnd, r.congestion.cwnd);
        try testing.expect(r.pto_deadline_ns.? > p.now);
        try testing.expect(!r.path_validated);
        try testing.expect(r.pending_path_challenge != null);
        try testing.expectEqual(@as(u64, len), r.bytes_unvalidated_recv);
        try testing.expect(r.bytes_unvalidated_sent <= 3 * len);
        try testing.expectEqual(p.idleFromNow(), r.idle_deadline_ns);
        try testing.expectEqual([3]u64{ 0, 0, 1 }, r.ecn_ect0_recv);
        try testing.expect(r.sq_meta[r.sq_head & (conn_mod.SEND_QUEUE_DEPTH - 1)].path_frame == .challenge);
        try testing.expect(r.pollEvent().? == .path_migrated);
        try testing.expectEqual(@as(?conn_mod.Event, null), r.pollEvent());

        try p.exchange(NEW_ADDR, io);
        try testing.expect(r.path_validated);
        try testing.expect(r.validated_peer_addr.?.eql(NEW_ADDR));
        try p.exchange(NEW_ADDR, io); // the MTU check
        try testing.expectEqual(@as(?i64, null), r.path_validation_deadline_ns);
        try testing.expect(r.peer_addr.eql(NEW_ADDR));
    }
}

test "path: back to the old address" {
    const io = testing.io;
    for (ROLES) |role| {
        const p = try Pair.established(role, io);
        defer p.destroy();
        const r = p.rx();
        var late_buf: [1500]u8 = undefined;
        const late = try p.build(&late_buf, &.{.ping});
        _ = try p.sendFrames(&.{.ping}, NEW_ADDR, 0, io);
        try testing.expect(r.peer_addr.eql(NEW_ADDR));

        // Neither an older packet nor a probe from the old address switches back.
        try p.deliver(late, p.txAddr(), 0, io);
        try testing.expect(r.peer_addr.eql(NEW_ADDR));
        _ = try p.sendFrames(&.{CHALLENGE}, p.txAddr(), 0, io);
        try testing.expect(r.peer_addr.eql(NEW_ADDR));
        try testing.expect(!r.path_validated);

        // The next packet does, and that address is validated already.
        _ = try p.sendFrames(&.{.ping}, p.txAddr(), CE, io);
        try testing.expect(r.peer_addr.eql(p.txAddr()));
        try testing.expect(r.path_validated);
        try testing.expectEqual(@as(?[8]u8, null), r.pending_path_challenge);
        try testing.expectEqual(@as(?i64, null), r.path_validation_deadline_ns);
        try testing.expectEqual(p.idleFromNow(), r.idle_deadline_ns);
        try testing.expectEqual([3]u64{ 0, 0, 1 }, r.ecn_ce_recv);
        p.drain();

        // Once the new address is validated, the old one needs validation again.
        _ = try p.sendFrames(&.{.ping}, NEW_ADDR, 0, io);
        try p.exchange(NEW_ADDR, io);
        try testing.expect(r.path_validated);
        _ = try p.sendFrames(&.{.ping}, p.txAddr(), 0, io);
        try testing.expect(r.peer_addr.eql(p.txAddr()));
        try testing.expect(!r.path_validated);
        try testing.expect(r.pending_path_challenge != null);
    }
}

test "path: failed validation returns to the last validated address" {
    const io = testing.io;
    const rebound: SocketAddr = .{ .v4 = .{ .addr = CLIENT_ADDR.v4.addr, .port = 999 } };
    for (ROLES) |role| for ([_]SocketAddr{ NEW_ADDR, rebound }) |addr| {
        const p = try Pair.established(role, io);
        defer p.destroy();
        const r = p.rx();
        _ = try p.sendFrames(&.{.ping}, OTHER_ADDR, 0, io);
        _ = try p.sendFrames(&.{.ping}, addr, 0, io);
        const deadline = r.path_validation_deadline_ns.?;
        var buf: [1500]u8 = undefined;
        var challenges: usize = 0;
        var ticks: usize = 0;
        while (p.now < deadline) : (ticks += 1) {
            while (r.sendQueueLen() > 0) {
                if (r.sq_meta[r.sq_head & (conn_mod.SEND_QUEUE_DEPTH - 1)].path_frame == .challenge) challenges += 1;
                try testing.expect(r.send(&buf, p.now) > 0);
            }
            try testing.expect(r.peer_addr.eql(addr));
            const next = r.nextTimeout().?;
            try testing.expect(next > p.now and next <= deadline);
            p.now = next;
            r.tick(p.now);
        }
        try testing.expect(challenges >= 2);
        try testing.expect(ticks < 20);
        try testing.expect(r.peer_addr.eql(p.txAddr()));
        try testing.expect(r.path_validated);
        try testing.expectEqual(@as(?[8]u8, null), r.pending_path_challenge);
        try testing.expectEqual(@as(?i64, null), r.path_validation_deadline_ns);
        var migrated: usize = 0;
        while (r.pollEvent()) |ev| {
            if (ev == .path_migrated) migrated += 1;
        }
        try testing.expectEqual(@as(usize, 3), migrated);
    };
}

test "path: probes resume as soon as a resent challenge is answered" {
    const io = testing.io;
    const p = try Pair.established(.server, io);
    defer p.destroy();
    _ = try p.sendFrames(&.{ .ping, .{ .padding = 200 } }, NEW_ADDR, 0, io);
    p.drain(); // the first challenge is lost
    p.now = p.server.pto_deadline_ns.?;
    p.server.tick(p.now);
    try testing.expect(p.server.pto_deadline_ns.? > p.now);
    var buf: [1500]u8 = undefined;
    const n = p.server.send(&buf, p.now);
    try p.client.receive(buf[0..n], SERVER_ADDR, p.now, 0, io);
    // Only the PATH_RESPONSE, not the ACK behind it.
    try p.deliver(buf[0..p.client.send(&buf, p.now)], NEW_ADDR, 0, io);
    try testing.expect(p.server.path_validated);
    try testing.expect(p.server.nextTimeout().? <= p.now);
}

test "path: a port-only change takes a single packet and keeps the recovery state" {
    const io = testing.io;
    for (ROLES) |role| {
        const p = try Pair.established(role, io);
        defer p.destroy();
        const r = p.rx();
        const rtt = r.loss.rtt;
        var rebound = p.txAddr();
        rebound.v4.port += 1;
        const len = try p.sendFrames(&.{.ping}, rebound, 0, io);
        try testing.expect(r.peer_addr.eql(rebound));
        try testing.expect(!r.path_validated);
        try testing.expect(r.pending_path_challenge != null);
        try testing.expectEqual(rtt.smoothed_rtt, r.loss.rtt.smoothed_rtt);
        try testing.expectEqual(@as(u64, len), r.bytes_unvalidated_recv);
        try p.exchange(rebound, io);
        try testing.expect(r.path_validated);
        try testing.expect(r.validated_peer_addr.?.eql(rebound));
    }
}

test "path: the peer's disable_active_migration does not stop its own address change" {
    // RFC 9000 §18.2: the parameter restricts its receiver, not its sender.
    const io = testing.io;
    for (ROLES) |role| {
        const p = try Pair.established(role, io);
        defer p.destroy();
        p.rx().peer_disable_migration = true;
        _ = try p.sendFrames(&.{.ping}, NEW_ADDR, ECT0, io);
        try testing.expect(p.rx().peer_addr.eql(NEW_ADDR));
        try p.exchange(NEW_ADDR, io);
        try testing.expect(p.rx().path_validated);
        try p.exchange(NEW_ADDR, io); // the MTU check
        try testing.expectEqual(@as(?[8]u8, null), p.rx().pending_path_challenge);
    }
}

test "path: validation waits three PTOs of a new path and resends the challenge on its own timer" {
    const io = testing.io;
    for ([_]SocketAddr{ NEW_ADDR, .{ .v4 = .{ .addr = CLIENT_ADDR.v4.addr, .port = 40_000 } } }) |addr| {
        const p = try Pair.established(.server, io);
        defer p.destroy();
        const r = p.rx();
        _ = try p.sendFrames(&.{.ping}, addr, 0, io);
        r.bytes_unvalidated_recv = 1200; // room for a second challenge
        // RFC 9000 §8.2.4 with the initial RTT of RFC 9002 §6.2.2.
        try testing.expect(r.path_validation_deadline_ns.? - p.now >= 3 * 999 * MS);
        p.drain();
        // Data that is acknowledged keeps the PTO in the future.
        r.pto_deadline_ns = p.now + 60_000 * MS;
        // Another timer (HANDSHAKE_DONE) can be due first.
        while (r.sendQueueLen() == 0 or r.sq_meta[r.sq_head & (r.sq_meta.len - 1)].path_frame != .challenge) {
            p.drain();
            p.now = r.nextTimeout().?;
            try testing.expect(p.now < r.path_validation_deadline_ns.?);
            r.tick(p.now);
            r.pto_deadline_ns = p.now + 60_000 * MS;
        }
        try p.exchange(addr, io);
        try testing.expect(r.path_validated);
        try testing.expectEqual(@as(?i64, null), r.path_validation_deadline_ns);
        try testing.expect(r.peer_addr.eql(addr));
    }
}

test "path: Retry and Version Negotiation go to the source of the Initial" {
    const io = testing.io;
    for ([_]bool{ false, true }) |retry| {
        const p = try Pair.create(.server, .{ .validate_addr = retry, .token_secret = @splat(9) }, io);
        defer p.destroy();
        var buf: [1500]u8 = undefined;
        const n = p.client.send(&buf, 0);
        if (!retry) std.mem.writeInt(u32, buf[1..5], 0x1a2a3a4a, .big);
        try p.server.receive(buf[0..n], CLIENT_ADDR, 1, 0, io);
        try testing.expect(p.server.send(&buf, 1) > 0);
        try testing.expect(p.server.hot.state == .idle);
        try testing.expect(p.server.sendAddr().eql(CLIENT_ADDR));
    }
}

test "path: a stateless reset is recognised from any address" {
    const io = testing.io;
    for (ROLES) |role| {
        const p = try Pair.established(role, io);
        defer p.destroy();
        const r = p.rx();
        r.peer_cid_table[0].used = true;
        r.peer_cid_table[0].reset_token = @splat(0x77);
        var buf: [60]u8 = undefined;
        _ = junk(r, &buf, false);
        @memset(buf[44..], 0x77);
        try p.deliver(&buf, NEW_ADDR, ECT0, io);
        try testing.expect(r.hot.state == .closed);
        try testing.expect(r.peer_addr.eql(p.txAddr()));
        try testing.expectEqual([3]u64{ 0, 0, 0 }, r.ecn_ect0_recv);
    }
}

test "path: only the good packet of a coalesced datagram counts" {
    const io = testing.io;
    for (ROLES) |role| {
        const p = try Pair.established(role, io);
        defer p.destroy();
        const r = p.rx();
        // A late Initial, discarded in this state, then a 1-RTT packet.
        var buf: [1500]u8 = @splat(0x33);
        const head = packet.encodeLongHeader(&buf, .initial, packet.QUIC_VERSION_1, &r.local_cid.bytes, "", "", 7, 40) + 40;
        const good = try p.build(buf[head..], &.{.ping});
        try p.deliver(buf[0 .. head + good.len], NEW_ADDR, ECT0, io);
        try testing.expect(r.peer_addr.eql(NEW_ADDR));
        try testing.expect(!r.path_validated);
        try testing.expectEqual(@as(u64, head + good.len), r.bytes_unvalidated_recv);
        try testing.expectEqual(p.idleFromNow(), r.idle_deadline_ns);
        try testing.expectEqual([3]u64{ 0, 0, 1 }, r.ecn_ect0_recv);
    }
}

fn longPacketLen(d: []const u8) usize {
    const pn_off = packet.longHeaderPnOffset(d, packet.QUIC_VERSION_1) catch unreachable;
    // The Length field is a 1, 2 or 4 byte varint that ends at the packet number.
    for ([_]usize{ 1, 2, 4 }) |n| {
        const v = varint.decode(d[pn_off - n ..]).?;
        if (v.len == n and pn_off + v.value <= d.len and v.value >= 20) return pn_off + @as(usize, @intCast(v.value));
    }
    unreachable;
}

test "path: Handshake state" {
    const io = testing.io;
    for (ROLES) |role| {
        const p = try Pair.create(role, .{}, io);
        defer p.destroy();
        const r = p.rx();
        var buf: [1500]u8 = undefined;
        var first: [1500]u8 = undefined;
        var n = p.client.send(&buf, 0);
        if (role == .client) {
            try p.server.receive(buf[0..n], CLIENT_ADDR, p.now, 0, io);
            n = p.server.send(&buf, p.now);
        }
        @memcpy(first[0..n], buf[0..n]);
        // Only the Initial: the client stays in the handshake.
        n = longPacketLen(buf[0..n]);
        if (role == .server) n = 1200;
        try p.deliver(buf[0..n], p.txAddr(), ECT0, io);
        try testing.expect(r.hot.state == .handshake);
        try testing.expect(r.peer_addr.eql(p.txAddr()));
        try testing.expectEqual([3]u64{ 1, 0, 0 }, r.ecn_ect0_recv);
        try testing.expectEqual(p.idleFromNow(), r.idle_deadline_ns);
        if (role == .server) try testing.expectEqual(@as(u64, n), r.bytes_unvalidated_recv);
        p.drain();

        // Only an accepted packet changes the state.
        const before = State.of(r);
        var bad: [60]u8 = undefined;
        for ([_]bool{ false, true }) |long| {
            p.deliver(junk(r, &bad, long), NEW_ADDR, ECT0, io) catch {};
            try testing.expectEqualDeep(before, State.of(r));
        }
        @memcpy(buf[0..n], first[0..n]);
        p.deliver(buf[0..n], NEW_ADDR, ECT0, io) catch {};
        try testing.expectEqualDeep(before, State.of(r));

        // From the peer address they add to its budget only (§8.1).
        if (role == .server) {
            p.deliver(junk(r, &bad, true), p.txAddr(), ECT0, io) catch {};
            var after = State.of(r);
            try testing.expectEqual(before.budget[0] + 60, after.budget[0]);
            after.budget = before.budget;
            after.queued = before.queued;
            try testing.expectEqualDeep(before, after);
        }
    }
}

test "path: coalesced good and bad packets during the handshake" {
    const io = testing.io;
    // Client: a good Initial with a bad Handshake packet behind it.
    {
        const p = try Pair.create(.client, .{}, io);
        defer p.destroy();
        var buf: [1500]u8 = undefined;
        var n = p.client.send(&buf, 0);
        try p.server.receive(buf[0..n], CLIENT_ADDR, 0, 0, io);
        n = p.server.send(&buf, 0);
        const head = longPacketLen(buf[0..n]);
        const end = head + longPacketLen(buf[head..n]);
        buf[end - 1] ^= 1;
        p.deliver(buf[0..n], SERVER_ADDR, ECT0, io) catch {};
        try testing.expect(p.client.hot.state == .handshake);
        try testing.expectEqual([3]u64{ 1, 0, 0 }, p.client.ecn_ect0_recv);
        try testing.expectEqual(p.idleFromNow(), p.client.idle_deadline_ns);
        try testing.expect(p.client.peer_addr.eql(SERVER_ADDR));
    }
    // Server: the client's Finished from a new address, and a bad 1-RTT packet.
    {
        const p = try Pair.create(.server, .{}, io);
        defer p.destroy();
        var buf: [1600]u8 = undefined;
        var n = p.client.send(&buf, 0);
        try p.server.receive(buf[0..n], CLIENT_ADDR, 0, 0, io);
        while (true) {
            n = p.server.send(&buf, 0);
            if (n == 0) break;
            try p.client.receive(buf[0..n], SERVER_ADDR, 0, 0, io);
        }
        try testing.expect(p.client.hot.state == .established);
        while (p.server.hot.state == .handshake) {
            n = p.client.send(&buf, p.now);
            try testing.expect(n > 0);
            var bad: [60]u8 = undefined;
            @memcpy(buf[n..][0..60], junk(&p.server, &bad, false));
            try p.deliver(buf[0 .. n + 60], NEW_ADDR, CE, io);
        }
        try testing.expect(p.server.hot.state == .established);
        try testing.expect(p.server.peer_addr.eql(CLIENT_ADDR));
        try testing.expect(p.server.path_validated);
        try testing.expectEqual(@as(?[8]u8, null), p.server.pending_path_challenge);
        try testing.expect(p.server.ecn_ce_recv[1] > 0);
        try testing.expectEqual(@as(u64, 0), p.server.ecn_ce_recv[2]);
        try testing.expectEqual(p.idleFromNow(), p.server.idle_deadline_ns);
    }
}

test "path: a Retry token is used only once its Initial decrypts" {
    const io = testing.io;
    const p = try Pair.create(.server, .{ .validate_addr = true, .token_secret = @splat(9) }, io);
    defer p.destroy();
    var buf: [1500]u8 = undefined;
    var n = p.client.send(&buf, 0);
    try p.server.receive(buf[0..n], CLIENT_ADDR, 1, 0, io);
    n = p.server.send(&buf, 1);
    try p.client.receive(buf[0..n], SERVER_ADDR, 2, 0, io);
    n = p.client.send(&buf, 2);
    var copy = buf;
    copy[longPacketLen(copy[0..n]) - 1] ^= 1;
    p.server.receive(copy[0..n], CLIENT_ADDR, 3, 0, io) catch {};
    try testing.expect(p.server.original_dcid == null);
    try testing.expect(p.server.hot.state == .idle);
    try p.server.receive(buf[0..n], CLIENT_ADDR, 4, 0, io);
    try testing.expect(p.server.original_dcid != null);
    try testing.expect(p.server.hot.state == .handshake);
}

test "path: a first datagram that is not accepted still times out" {
    const io = testing.io;
    const p = try Pair.create(.server, .{}, io);
    defer p.destroy();
    var buf: [60]u8 = undefined;
    p.deliver(junk(&p.server, &buf, false), NEW_ADDR, ECT0, io) catch {};
    const first = p.idleFromNow();
    try testing.expectEqual(first, p.server.idle_deadline_ns);
    p.deliver(junk(&p.server, &buf, false), NEW_ADDR, ECT0, io) catch {};
    try testing.expectEqual(first, p.server.idle_deadline_ns);
    try testing.expectEqual([3]u64{ 0, 0, 0 }, p.server.ecn_ect0_recv);
}

// ---------------------------------------------------------------------------
// Random transfers
// ---------------------------------------------------------------------------

const TRANSFER = 96 * 1024;

fn pattern(i: usize) u8 {
    return @truncate(i *% 31 +% i / 251);
}

const Flight = struct {
    at: i64,
    to_server: bool,
    src: SocketAddr,
    dest: SocketAddr,
    len: usize,
    data: [1500]u8,
};

const Net = struct {
    p: *Pair,
    rng: std.Random,
    flights: std.ArrayList(Flight) = .empty,
    client_addr: SocketAddr = CLIENT_ADDR,
    ports: u16 = 20_000,
    datagrams: usize = 0,
    moves: usize = 0,
    /// One-way delay.
    delay: i64 = 5 * MS,
    /// Reorder some datagrams and add changed or repeated copies.
    noise: bool = true,
    /// PATH_CHALLENGE datagrams from the server still to be lost.
    lose_challenges: usize = 0,
    /// Stream data is borrowed from the receive buffer until the next receive().
    rx: [2][2][1500]u8 = undefined,
    turn: [2]usize = .{ 0, 0 },

    fn buffer(net: *Net, f: *const Flight) []u8 {
        const end = @intFromBool(f.to_server);
        net.turn[end] ^= 1;
        const buf = &net.rx[end][net.turn[end]];
        @memcpy(buf[0..f.len], f.data[0..f.len]);
        return buf[0..f.len];
    }

    fn put(net: *Net, f: Flight) !void {
        try net.flights.append(testing.allocator, f);
    }

    fn move(net: *Net) void {
        net.moves += 1;
        net.ports += 1;
        // Every other change is port-only.
        if (net.moves % 2 == 0) net.client_addr.v4.addr[3] +%= 1;
        net.client_addr.v4.port = net.ports;
    }

    fn collect(net: *Net) !void {
        const p = net.p;
        for ([_]bool{ true, false }) |to_server| {
            const from = if (to_server) &p.client else &p.server;
            while (true) {
                var f: Flight = undefined;
                const challenge = from.sendQueueLen() > 0 and
                    from.sq_meta[from.sq_head & (conn_mod.SEND_QUEUE_DEPTH - 1)].path_frame == .challenge;
                f.len = from.send(&f.data, p.now);
                if (f.len == 0) break;
                net.datagrams += 1;
                if (!to_server and challenge and net.lose_challenges > 0) {
                    net.lose_challenges -= 1;
                    continue;
                }
                f.to_server = to_server;
                f.src = if (to_server) net.client_addr else SERVER_ADDR;
                f.dest = if (to_server) SERVER_ADDR else from.sendAddr();
                f.at = p.now + net.delay;
                if (!net.noise) {
                    try net.put(f);
                    continue;
                }
                // Up to 4 ms more for one in ten.
                if (net.rng.uintLessThan(u8, 10) == 0) f.at += net.rng.intRangeLessThan(i64, 0, 4 * MS);
                try net.put(f);
                // Changed copies at any time, exact copies after the original.
                if (net.rng.uintLessThan(u8, 8) == 0) {
                    f.src = OTHER_ADDR;
                    if (net.rng.boolean()) {
                        f.at += 5 * MS;
                    } else {
                        f.data[9 + net.rng.uintLessThan(usize, f.len - 9)] ^= 0x10;
                        f.at -= 2 * MS;
                    }
                    try net.put(f);
                }
            }
        }
    }

    fn deliver(net: *Net, io: std.Io) !void {
        const p = net.p;
        while (true) {
            var next: ?usize = null;
            for (net.flights.items, 0..) |f, i| {
                if (f.at <= p.now and (next == null or f.at < net.flights.items[next.?].at)) next = i;
            }
            const f = net.flights.orderedRemove(next orelse return);
            if (f.to_server) {
                try p.server.receive(net.buffer(&f), f.src, p.now, 0, io);
                try testing.expect(!p.server.peer_addr.eql(OTHER_ADDR));
            } else {
                // The client only receives at its current address.
                if (!f.dest.eql(net.client_addr)) continue;
                try p.client.receive(net.buffer(&f), f.src, p.now, 0, io);
                try testing.expect(p.client.peer_addr.eql(SERVER_ADDR));
            }
        }
    }
};

const Half = struct {
    from: *Conn,
    to: *Conn,
    stream: u62,
    sent: usize = 0,
    got: usize = 0,

    fn pump(h: *Half) !void {
        var buf: [4096]u8 = undefined;
        while (h.sent < TRANSFER) {
            const n = @min(1024, TRANSFER - h.sent);
            for (buf[0..n], h.sent..) |*b, i| b.* = pattern(i);
            h.from.streamSend(h.stream, buf[0..n], h.sent + n == TRANSFER) catch break;
            h.sent += n;
        }
        while (true) {
            const n = h.to.streamRecv(h.stream, &buf);
            if (n == 0) return;
            for (buf[0..n], h.got..) |b, i| try testing.expectEqual(pattern(i), b);
            h.got += n;
        }
    }
};

test "path: random transfers with address changes and reordering" {
    const io = testing.io;
    for (0..20) |seed| {
        const p = try Pair.established(.server, io);
        defer p.destroy();
        var prng = std.Random.DefaultPrng.init(seed);
        var net: Net = .{ .p = p, .rng = prng.random() };
        defer net.flights.deinit(testing.allocator);
        var halves = [_]Half{
            .{ .from = &p.client, .to = &p.server, .stream = 0 },
            .{ .from = &p.server, .to = &p.client, .stream = 1 },
        };
        const limit = p.now + 60_000 * MS;
        var next_move = net.datagrams + 40;
        while (halves[0].got < TRANSFER or halves[1].got < TRANSFER) {
            errdefer std.debug.print("seed {d}: got {d} and {d} bytes after {d} moves\n", .{ seed, halves[0].got, halves[1].got, net.moves });
            try testing.expect(p.now < limit);
            for (&halves) |*h| try h.pump();
            try net.collect();
            if (net.datagrams >= next_move) {
                net.move();
                next_move = net.datagrams + 20 + net.rng.uintLessThan(usize, 60);
            }
            p.now += MS;
            // Keep-alive: a client with nothing to send cannot show its new address.
            if (@mod(p.now, 50 * MS) < MS) try p.client.queuePing();
            try net.deliver(io);
            for ([_]*Conn{ &p.client, &p.server }) |c| {
                if ((c.nextTimeout() orelse continue) <= p.now) c.tick(p.now);
                try testing.expect(!c.isClosed());
            }
        }
        try testing.expect(net.moves >= 2);

        // The server ends up with the address the client has now.
        try p.client.queuePing();
        for (0..200) |_| {
            try net.collect();
            p.now += MS;
            try net.deliver(io);
        }
        try testing.expect(p.server.peer_addr.eql(net.client_addr));
        try testing.expect(p.server.path_validated);
    }
}

/// The server sends `chunks` pieces of `size` bytes, one every `interval` ms (as fast
/// as it can for 0). The client's address changes to `addr` halfway, and from then on
/// the round trip is `rtt[1]` ms instead of `rtt[0]`. The transfer must complete with
/// one address change.
fn moveOnce(rtt: [2]i64, addr: SocketAddr, chunks: usize, size: usize, interval: i64, lose_challenges: usize, io: std.Io) !void {
    errdefer std.debug.print("rtt {any} ms, interval {d} ms\n", .{ rtt, interval });
    const p = try Pair.established(.server, io);
    defer p.destroy();
    var prng = std.Random.DefaultPrng.init(1);
    var net: Net = .{ .p = p, .rng = prng.random(), .noise = false, .delay = @divExact(rtt[0] * MS, 2) };
    defer net.flights.deinit(testing.allocator);
    const start = p.now;
    const total = chunks * size;
    var sent: usize = 0;
    var got: usize = 0;
    var migrated: usize = 0;
    var buf: [4096]u8 = undefined;
    while (got < total or !p.server.path_validated or p.server.pending_path_challenge != null) {
        try testing.expect(p.now < start + 120_000 * MS);
        while (sent < total and p.now >= start + @as(i64, @intCast(sent / size)) * interval * MS) {
            for (buf[0..size], sent..) |*b, i| b.* = pattern(i);
            p.server.streamSend(1, buf[0..size], sent + size == total) catch break;
            sent += size;
        }
        try net.collect();
        p.now += MS;
        try net.deliver(io);
        for ([_]*Conn{ &p.client, &p.server }) |c| {
            if ((c.nextTimeout() orelse continue) <= p.now) c.tick(p.now);
            try testing.expect(!c.isClosed());
        }
        while (true) {
            const n = p.client.streamRecv(1, &buf);
            if (n == 0) break;
            for (buf[0..n], got..) |b, i| try testing.expectEqual(pattern(i), b);
            got += n;
        }
        if (net.moves == 0 and got >= total / 2) {
            net.moves = 1;
            net.client_addr = addr;
            net.delay = @divExact(rtt[1] * MS, 2);
            net.lose_challenges = lose_challenges;
        }
        while (p.server.pollEvent()) |ev| migrated += @intFromBool(ev == .path_migrated);
    }
    try testing.expectEqual(@as(usize, 1), migrated);
    try testing.expectEqual(@as(usize, 0), net.lose_challenges);
    try testing.expect(p.server.peer_addr.eql(addr));
    try testing.expect(p.server.validated_peer_addr.?.eql(addr));
}

test "path: a transfer continues when the round trip grows with the address change" {
    for ([_][2]i64{ .{ 20, 180 }, .{ 20, 250 }, .{ 20, 600 }, .{ 200, 200 } }) |rtt| {
        try moveOnce(rtt, NEW_ADDR, 256, 1024, 0, 0, testing.io);
    }
}

test "path: a lost PATH_CHALLENGE is resent while data flows" {
    const rebound: SocketAddr = .{ .v4 = .{ .addr = CLIENT_ADDR.v4.addr, .port = 40_000 } };
    for ([_]i64{ 10, 20, 50, 100 }) |rtt| {
        for ([_]i64{ 5, 10, 22, 30, 40 }) |interval| {
            // Data for 12 s, longer than the validation deadline.
            const chunks: usize = @intCast(@divTrunc(12_000, interval));
            try moveOnce(.{ rtt, rtt }, rebound, chunks, 300, interval, 1, testing.io);
        }
    }
}

/// Queue `count` STREAM packets of `size` bytes on the server.
fn queueData(c: *Conn, count: usize, size: usize) !void {
    c.congestion.cwnd = 1 << 24;
    var data: [1000]u8 = @splat(0x61);
    for (0..count) |_| try c.streamSend(1, data[0..size], false);
}

/// Call send() for a second and add up what goes to `addr`. The datagrams are lost.
fn sentTo(p: *Pair, addr: SocketAddr) usize {
    var buf: [1500]u8 = undefined;
    var total: usize = 0;
    for (0..1000) |_| {
        p.now += MS;
        const n = p.rx().send(&buf, p.now);
        if (n > 0 and p.rx().sendAddr().eql(addr)) total += n;
    }
    return total;
}

/// Run both ends, the client at `addr`, until it has read `total` bytes of stream 1.
fn deliverAll(p: *Pair, addr: SocketAddr, total: usize, io: std.Io) !void {
    var got: usize = 0;
    var buf: [4096]u8 = undefined;
    for (0..4000) |i| {
        p.now += 5 * MS;
        // Keep-alive: what the client sends is what the address limit grows with.
        if (i % 10 == 0) try p.tx().queuePing();
        try p.exchange(addr, io);
        for ([_]*Conn{ p.rx(), p.tx() }) |c| {
            if ((c.nextTimeout() orelse continue) <= p.now) c.tick(p.now);
            try testing.expect(!c.isClosed());
        }
        while (true) {
            const n = p.tx().streamRecv(1, &buf);
            if (n == 0) break;
            got += n;
        }
        if (got == total and p.rx().sendQueueLen() == 0) return;
    }
    return error.TransferStalled;
}

/// The peer moves to `addr` and sends a 5-byte request, and the endpoint under test
/// answers with `size` bytes. Bit n of a mask loses the nth datagram of that side.
/// No keep-alive: the peer sends only what recovery makes it send.
fn lossyRebind(role: Role, addr: SocketAddr, size: usize, drop_out: u64, drop_in: u64, io: std.Io) !bool {
    const p = try Pair.established(role, io);
    defer p.destroy();
    const r = p.rx();
    const t = p.tx();
    const from = if (role == .server) SERVER_ADDR else CLIENT_ADDR;
    if (role == .client) {
        try r.streamSend(0, "x", false);
        try p.sim.runPairIdle(&p.client, &p.server, io);
        var one: [1]u8 = undefined;
        try testing.expectEqual(@as(usize, 1), t.streamRecv(0, &one));
        p.now = p.sim.now_ns;
    }
    r.congestion.cwnd = 1 << 24;
    try t.streamSend(0, "GET /", false);
    const data: [1000]u8 = @splat(0x61);
    var asked = false;
    var queued: usize = 0;
    var got: usize = 0;
    var out: usize = 0;
    var in: usize = 0;
    var buf: [4096]u8 = undefined;
    const end = p.now + 40_000 * MS;
    while (p.now < end) {
        var moved = false;
        while (true) {
            const n = r.send(&buf, p.now);
            if (n == 0) break;
            moved = true;
            const lost = out < 64 and (drop_out >> @intCast(out)) & 1 != 0;
            out += 1;
            if (!lost and r.sendAddr().eql(addr)) try t.receive(buf[0..n], from, p.now, 0, io);
        }
        while (true) {
            const n = t.send(&buf, p.now);
            if (n == 0) break;
            moved = true;
            const lost = in < 64 and (drop_in >> @intCast(in)) & 1 != 0;
            in += 1;
            if (!lost) try p.deliver(buf[0..n], addr, 0, io);
        }
        while (r.streamRecv(0, &buf) > 0) asked = true;
        while (asked and queued < size) {
            const len = @min(size - queued, data.len);
            r.streamSend(0, data[0..len], false) catch break;
            queued += len;
            moved = true;
        }
        while (true) {
            const n = t.streamRecv(0, &buf);
            if (n == 0) break;
            got += n;
        }
        if (got == size) return true;
        if (r.isClosed() or t.isClosed()) return false;
        var next = end;
        for ([_]*Conn{ r, t }) |c| {
            if (c.nextTimeout()) |d| next = @min(next, d);
        }
        p.now = if (moved) p.now + MS else @max(p.now + MS, next);
        for ([_]*Conn{ r, t }) |c| c.tick(p.now);
    }
    return false;
}

test "path: a transfer survives lost datagrams after an address change" {
    const io = testing.io;
    for (ROLES) |role| {
        var rebound = if (role == .server) CLIENT_ADDR else SERVER_ADDR;
        rebound.v4.port += 1;
        for ([_]SocketAddr{ rebound, NEW_ADDR }) |addr| {
            for ([_]usize{ 500, 20_000 }) |size| {
                for (0..64) |mask| {
                    errdefer std.debug.print("{s} port {} size {} mask {b}\n", .{ @tagName(role), addr.v4.port, size, mask });
                    try testing.expect(try lossyRebind(role, addr, size, mask, 0, io));
                    try testing.expect(try lossyRebind(role, addr, size, 0, mask, io));
                }
            }
        }
    }
}

test "path: data that is not recorded stays unacknowledged when it arrives from a new port" {
    const io = testing.io;
    for (ROLES) |role| {
        const p = try Pair.established(role, io);
        defer p.destroy();
        const r = p.rx();
        const t = p.tx();
        const id: u62 = if (role == .server) 0 else 1;
        // One byte at every other offset fills the list of gaps of the stream.
        var holes: [64]frame.Frame = undefined;
        for (&holes, 0..) |*f, i| f.* = .{ .stream = .{ .stream_id = id, .offset = @intCast(2 * i + 1), .data = "a", .fin = false } };
        _ = try p.sendFrames(&holes, p.txAddr(), 0, io);
        try p.exchange(p.txAddr(), io);
        try testing.expectEqual(@as(u64, 0), t.loss.bytes_in_flight);

        var rebound = p.txAddr();
        rebound.v4.port += 1;
        const len = frame.encodeFrame(&t.pkt_scratch, .{ .stream = .{ .stream_id = id, .offset = 2 * holes.len + 1, .data = "b", .fin = false } });
        const pn = try t.sendShortHeaderPacket(len, null, true);
        const n = t.send(&p.buf, p.now);
        try testing.expect(t.loss.sent.get(pn, 2) != null);
        try p.deliver(p.buf[0..n], rebound, 0, io);
        try p.exchange(rebound, io);
        try testing.expect(r.path_validated);
        // No ACK has taken it out of the peer's record of what is unacknowledged.
        try testing.expect(t.loss.sent.get(pn, 2) != null);
    }
}

test "path: an unanswered PATH_CHALLENGE is not repeated for every datagram" {
    const io = testing.io;
    for (ROLES) |role| {
        const p = try Pair.established(role, io);
        defer p.destroy();
        const r = p.rx();
        var rebound = p.txAddr();
        rebound.v4.port += 1;
        var challenges: usize = 0;
        var buf: [1500]u8 = undefined;
        for (0..100) |_| {
            _ = try p.sendFrames(&.{.ping}, rebound, 0, io);
            p.now += 9 * MS;
            r.tick(p.now);
            while (r.sq_head != r.sq_tail) {
                const is_challenge = r.sq_meta[r.sq_head & (r.sq_meta.len - 1)].path_frame == .challenge;
                if (r.send(&buf, p.now) == 0) break;
                challenges += @intFromBool(is_challenge);
            }
        }
        try testing.expect(challenges >= 2);
        try testing.expect(challenges <= 12);
    }
}

test "path: queued packets count against the limit of a new address" {
    const io = testing.io;
    const p = try Pair.established(.server, io);
    defer p.destroy();
    try queueData(p.rx(), 30, 1000);
    const len = try p.sendFrames(&.{.ping}, NEW_ADDR, 0, io);
    const sent = sentTo(p, NEW_ADDR);
    try testing.expect(sent > 0);
    try testing.expect(sent <= 3 * len);
}

test "path: queued packets count against the limit of a new port" {
    const io = testing.io;
    const p = try Pair.established(.server, io);
    defer p.destroy();
    const r = p.rx();
    try queueData(r, 30, 1000);
    var rebound = CLIENT_ADDR;
    rebound.v4.port += 1;
    const len = try p.sendFrames(&.{.ping}, rebound, 0, io);
    const sent = sentTo(p, rebound);
    try testing.expect(sent > 0);
    try testing.expect(sent <= 3 * len);
    try testing.expectError(error.AmplificationLimitExceeded, r.streamSend(1, &@as([1000]u8, @splat(0)), false));
    try deliverAll(p, rebound, 30 * 1000, io);
    try testing.expect(r.path_validated);
}

test "path: the PATH_CHALLENGE goes out when the send queue is full" {
    const io = testing.io;
    const p = try Pair.established(.server, io);
    defer p.destroy();
    const r = p.rx();
    try queueData(r, conn_mod.SEND_QUEUE_DEPTH, 100);
    try testing.expectEqual(conn_mod.SEND_QUEUE_DEPTH, r.sendQueueLen());
    _ = try p.sendFrames(&.{.ping}, NEW_ADDR, 0, io);
    // No timer runs: the challenge queued with the change is the one answered.
    try p.exchange(NEW_ADDR, io);
    try testing.expect(r.path_validated);
    // The packet it displaced is sent as well.
    try deliverAll(p, NEW_ADDR, conn_mod.SEND_QUEUE_DEPTH * 100, io);
}

test "path: queued data is delivered once the new address is validated" {
    const io = testing.io;
    const p = try Pair.established(.server, io);
    defer p.destroy();
    const r = p.rx();
    try queueData(r, conn_mod.SEND_QUEUE_DEPTH, 100);
    const len = try p.sendFrames(&.{.ping}, NEW_ADDR, 0, io);
    try testing.expect(sentTo(p, NEW_ADDR) <= 3 * len);
    try testing.expect(!r.path_validated);
    try testing.expect(r.nextTimeout() != null);
    try deliverAll(p, NEW_ADDR, conn_mod.SEND_QUEUE_DEPTH * 100, io);
    try testing.expect(r.path_validated);
}

test "path: a return to the old address releases the queued packets" {
    const io = testing.io;
    const p = try Pair.established(.server, io);
    defer p.destroy();
    const r = p.rx();
    try queueData(r, 30, 1000);
    const len = try p.sendFrames(&.{.ping}, NEW_ADDR, 0, io);
    try testing.expect(sentTo(p, NEW_ADDR) <= 3 * len);
    _ = try p.sendFrames(&.{.ping}, CLIENT_ADDR, 0, io);
    try testing.expect(r.path_validated);
    try deliverAll(p, CLIENT_ADDR, 30 * 1000, io);
}

test "path: a second address change counts the queued packets again" {
    const io = testing.io;
    const p = try Pair.established(.server, io);
    defer p.destroy();
    const r = p.rx();
    _ = try p.sendFrames(&.{.ping}, NEW_ADDR, 0, io);
    p.drain();
    // Room for the data at the first new address, where it is then queued.
    _ = try p.sendFrames(&.{ .ping, .{ .padding = 1100 } }, NEW_ADDR, 0, io);
    try queueData(r, 3, 1000);
    const len = try p.sendFrames(&.{.ping}, OTHER_ADDR, 0, io);
    try testing.expect(sentTo(p, OTHER_ADDR) <= 3 * len);
    try testing.expect(!r.path_validated);
    try deliverAll(p, OTHER_ADDR, 3 * 1000, io);
}

test "path: a queued PATH_RESPONSE counts after the peer moves to its destination" {
    const io = testing.io;
    const p = try Pair.established(.server, io);
    defer p.destroy();
    for (0..10) |_| _ = try p.sendFrames(&.{CHALLENGE}, NEW_ADDR, 0, io);
    const len = try p.sendFrames(&.{.ping}, NEW_ADDR, 0, io);
    try testing.expect(sentTo(p, NEW_ADDR) <= 3 * len);
}

test "path: queued packets count after a preferred address migration" {
    const io = testing.io;
    const p = try Pair.established(.server, io);
    defer p.destroy();
    const r = p.rx();
    try queueData(r, 30, 1000);
    try r.notePreferredAddressMigration(100, io);
    const sent = sentTo(p, CLIENT_ADDR);
    try testing.expect(sent > 0);
    try testing.expect(sent <= 300);
}

test "path: a preferred address migration with nothing received allows nothing" {
    const io = testing.io;
    const p = try Pair.established(.server, io);
    defer p.destroy();
    const r = p.rx();
    try queueData(r, 30, 1000);
    try r.notePreferredAddressMigration(0, io);
    try testing.expectEqual(@as(usize, 0), sentTo(p, CLIENT_ADDR));
    // The next datagram of the peer gives a budget, and the transfer goes on.
    const len = try p.sendFrames(&.{.ping}, CLIENT_ADDR, 0, io);
    const sent = sentTo(p, CLIENT_ADDR);
    try testing.expect(sent > 0);
    try testing.expect(sent <= 3 * len);
    try deliverAll(p, CLIENT_ADDR, 30 * 1000, io);
    try testing.expect(r.path_validated);
}

test "path: a lost PATH_CHALLENGE is resent after a preferred address migration" {
    const io = testing.io;
    for ([_]bool{ true, false }) |send_first| {
        const p = try Pair.established(.server, io);
        defer p.destroy();
        const r = p.rx();
        try queueData(r, 30, 1000);
        try r.notePreferredAddressMigration(100, io);
        p.drain(); // the first challenge is lost

        // The peer sends only in answer, and the endpoint wakes on its timers.
        const end = p.now + 20_000 * MS;
        var got: usize = 0;
        var buf: [4096]u8 = undefined;
        while (got < 30 * 1000 and p.now < end) {
            p.now = @max(p.now + MS, r.nextTimeout() orelse end);
            if (send_first) try p.exchange(CLIENT_ADDR, io);
            r.tick(p.now);
            if (!send_first) try p.exchange(CLIENT_ADDR, io);
            p.tx().tick(p.now);
            while (true) {
                const n = p.tx().streamRecv(1, &buf);
                if (n == 0) break;
                got += n;
            }
        }
        try testing.expect(r.path_validated);
        try testing.expectEqual(@as(usize, 30 * 1000), got);
    }
}

test "path: an expired PTO fires when the address limit blocks the send queue" {
    const io = testing.io;
    const p = try Pair.established(.server, io);
    defer p.destroy();
    const r = p.rx();
    try queueData(r, 30, 1000);
    try r.notePreferredAddressMigration(100, io);

    // Everything sent up to the validation deadline is lost. The peer sends a PING
    // every 500 ms, and send() runs before tick().
    const start = p.now;
    var got: usize = 0;
    var buf: [4096]u8 = undefined;
    var i: usize = 0;
    while (got < 30 * 1000 and p.now < start + 20_000 * MS) : (i += 1) {
        p.now += 5 * MS;
        if (i % 100 == 0) try p.tx().queuePing();
        if (r.path_validation_deadline_ns != null) p.drain();
        try p.exchange(CLIENT_ADDR, io);
        r.tick(p.now);
        p.tx().tick(p.now);
        while (true) {
            const n = p.tx().streamRecv(1, &buf);
            if (n == 0) break;
            got += n;
        }
    }
    try testing.expect(r.path_validated);
    try testing.expectEqual(@as(usize, 30 * 1000), got);
}

test "path: queued long header packets count before they are coalesced" {
    const io = testing.io;
    const p = try Pair.create(.client, .{}, io);
    defer p.destroy();
    const c = &p.client;
    const s = &p.server;
    var up: [1500]u8 = undefined;
    var down: [1500]u8 = undefined;
    for (0..10) |_| {
        while (true) {
            const n = c.send(&up, p.now);
            if (n == 0) break;
            try s.receive(up[0..n], CLIENT_ADDR, p.now, 0, io);
        }
        if (c.isEstablished()) break;
        while (true) {
            const n = s.send(&down, p.now);
            if (n == 0) break;
            try c.receive(down[0..n], SERVER_ADDR, p.now, 0, io);
        }
        p.now += MS;
    }
    // The server's HANDSHAKE_DONE is lost, so the client keeps its Handshake keys.
    while (s.send(&down, p.now) > 0) {}
    try testing.expect(c.isEstablished() and s.isEstablished());
    try testing.expect(!c.handshake_confirmed);
    try testing.expectEqual(@as(usize, 0), c.sendQueueLen());
    for (0..20) |_| try c.sendEncryptedAck(1);

    const len = try p.sendFrames(&.{ .ping, .{ .padding = 100 } }, OTHER_ADDR, 0, io);
    try testing.expect(!c.handshake_confirmed);
    const sent = sentTo(p, OTHER_ADDR);
    try testing.expect(sent > 0);
    try testing.expect(sent <= 3 * len);
}

const inter_der = @embedFile("testdata/pki/inter.der");
const leaf_der = @embedFile("testdata/pki/leaf.der");
const leaf_scalar = @embedFile("testdata/pki/leaf.scalar");

/// A certificate_list larger than three datagrams.
fn longChain(buf: []u8) []const u8 {
    var n: usize = 0;
    var i: usize = 0;
    while (i < 12) : (i += 1) {
        const der: []const u8 = if (i == 0) leaf_der else inter_der;
        std.mem.writeInt(u24, buf[n..][0..3], @intCast(der.len), .big);
        @memcpy(buf[n + 3 ..][0..der.len], der);
        @memset(buf[n + 3 + der.len ..][0..2], 0);
        n += 5 + der.len;
    }
    return buf[0..n];
}

fn longChainConfig(chain: []const u8) conn_mod.Config {
    return .{ .cert_der = leaf_der, .cert_seed = leaf_scalar.*, .cert_key_algorithm = .p256, .cert_chain = chain };
}

test "address limit: one Initial is answered with at most three times its size" {
    const io = testing.io;
    var chain: [8192]u8 = undefined;
    for ([_]conn_mod.Config{ .{}, longChainConfig(longChain(&chain)) }) |config| {
        const p = try Pair.create(.server, config, io);
        defer p.destroy();
        var buf: [1500]u8 = undefined;
        const len = p.client.send(&buf, 0);
        try p.server.receive(buf[0..len], CLIENT_ADDR, 0, 0, io);
        // Nothing else arrives: the probes of the server count too.
        var total: usize = 0;
        var now: i64 = 0;
        for (0..20) |_| {
            while (true) {
                const n = p.server.send(&buf, now);
                if (n == 0) break;
                if (total == 0) {
                    // The Handshake packet shares the datagram of the Initial.
                    try testing.expectEqual(@as(usize, 1200), n);
                    try testing.expectEqual(@as(u8, 0xe0), buf[longPacketLen(&buf)] & 0xf0);
                }
                total += n;
                try testing.expect(total <= p.server.bytes_unvalidated_sent);
            }
            now = p.server.nextTimeout() orelse break;
            p.server.tick(now);
        }
        try testing.expect(total >= 1200);
        try testing.expect(total <= 3 * len);
        try testing.expect(p.server.bytes_unvalidated_sent <= 3 * len);
    }
}

/// leaf.der and one certificate_list entry of `len` bytes.
fn filledChain(buf: []u8, len: usize) conn_mod.Config {
    var n: usize = 0;
    for ([_]usize{ leaf_der.len, len }, 0..) |size, i| {
        std.mem.writeInt(u24, buf[n..][0..3], @intCast(size), .big);
        if (i == 0) @memcpy(buf[n + 3 ..][0..size], leaf_der) else @memset(buf[n + 3 ..][0..size], 0x5a);
        @memset(buf[n + 3 + size ..][0..2], 0);
        n += 5 + size;
    }
    return longChainConfig(buf[0..n]);
}

/// Runs a handshake over a path with a one-way `delay`. `drop` has the bit of
/// each datagram of an endpoint that is lost, in the order it is sent. Returns
/// when both sides are done, or null if that takes 30 seconds or longer.
fn lossyHandshake(config: conn_mod.Config, delay: i64, drop: [2]u64, within: *bool, io: std.Io) !?i64 {
    const Datagram = struct { at: i64, from: Role, len: usize, data: [1500]u8 };
    const p = try Pair.create(.server, config, io);
    defer p.destroy();
    const wire = try testing.allocator.create([128]Datagram);
    defer testing.allocator.destroy(wire);
    var head: usize = 0;
    var tail: usize = 0;
    var now: i64 = 0;
    var count = [2]u6{ 0, 0 };
    var received: usize = 0;
    var sent: usize = 0;
    within.* = true;
    while (now < 30_000 * MS) {
        for (ROLES) |from| {
            const c = if (from == .server) &p.server else &p.client;
            while (true) {
                const d = &wire[tail % wire.len];
                d.len = c.send(&d.data, now);
                if (d.len == 0) break;
                if (from == .server and !p.server.path_validated) {
                    sent += d.len;
                    if (sent > 3 * received) within.* = false;
                }
                const index = count[@backingInt(from)];
                count[@backingInt(from)] +|= 1;
                if (index < 63 and drop[@backingInt(from)] >> index & 1 == 1) continue;
                d.at = now + delay;
                d.from = from;
                tail += 1;
                try testing.expect(tail - head < wire.len);
            }
        }
        if (p.client.handshake_confirmed and p.server.hot.state == .established) return now;
        var next: i64 = if (head != tail) wire[head % wire.len].at else std.math.maxInt(i64);
        if (p.client.nextTimeout()) |t| next = @min(next, t);
        if (p.server.nextTimeout()) |t| next = @min(next, t);
        if (next == std.math.maxInt(i64) or p.client.isClosed() or p.server.isClosed()) break;
        now = @max(now + MS / 10, next);
        while (head != tail and wire[head % wire.len].at <= now) : (head += 1) {
            const d = &wire[head % wire.len];
            if (d.from == .server) {
                try p.client.receive(d.data[0..d.len], SERVER_ADDR, now, 0, io);
            } else {
                received += d.len;
                try p.server.receive(d.data[0..d.len], CLIENT_ADDR, now, 0, io);
            }
        }
        for ([_]*Conn{ &p.client, &p.server }) |c| {
            if (c.nextTimeout()) |t| if (t <= now) c.tick(now);
        }
    }
    return null;
}

fn expectHandshake(config: conn_mod.Config, delay: i64, drop: [2]u64, limit: i64, io: std.Io) !void {
    var within = true;
    const done = try lossyHandshake(config, delay, drop, &within, io);
    try testing.expect(within);
    try testing.expect(done != null and done.? < limit);
}

test "address limit: the handshake completes when datagrams are lost" {
    const io = testing.io;
    var chain: [8192]u8 = undefined;
    for (0..7) |lost| {
        const bit = @as(u64, 1) << @intCast(lost);
        try expectHandshake(.{}, MS, .{ bit, 0 }, 30_000 * MS, io);
        try expectHandshake(.{}, MS, .{ 0, bit }, 30_000 * MS, io);
    }
    try expectHandshake(longChainConfig(longChain(&chain)), MS, .{ 0, 0 }, 1000 * MS, io);
}

test "address limit: the second and third datagrams of the server are lost" {
    var chain: [8192]u8 = undefined;
    for ([_]usize{ 1200, 1300, 1400, 1500, 1600 }) |len| {
        try expectHandshake(filledChain(&chain, len), 10 * MS, .{ 0b110, 0 }, 200 * MS, testing.io);
    }
}

test "address limit: a long certificate chain with losses on both sides" {
    const io = testing.io;
    var chain: [8192]u8 = undefined;
    const config = longChainConfig(longChain(&chain));
    // Each needs a probe of the client while its ClientHello is in flight.
    for ([_][2]u64{ .{ 0, 0b101 }, .{ 0, 0b1010 }, .{ 0, 0b10010 }, .{ 0b10000, 0b10 } }) |drop| {
        try expectHandshake(config, 10 * MS, drop, 5000 * MS, io);
    }
    // The server is validated while part of its flight waits to be sent again.
    try expectHandshake(filledChain(&chain, 4000), MS, .{ 0b11, 0b100100 }, 5000 * MS, io);
}

test "address limit: the PTO backoff starts again in the Handshake space" {
    var chain: [8192]u8 = undefined;
    // The first datagram of the server and the seventh of the client are lost.
    try expectHandshake(filledChain(&chain, 2500), 500 * MS, .{ 0b1, 1 << 6 }, 10_000 * MS, testing.io);
}

test "address limit: a Handshake packet that decrypts lifts it" {
    const io = testing.io;
    var chain: [8192]u8 = undefined;
    const p = try Pair.create(.server, longChainConfig(longChain(&chain)), io);
    defer p.destroy();
    var buf: [1500]u8 = undefined;
    var n = p.client.send(&buf, 0);
    try p.server.receive(buf[0..n], CLIENT_ADDR, 0, 0, io);
    while (true) {
        n = p.server.send(&buf, 0);
        if (n == 0) break;
        try p.client.receive(buf[0..n], SERVER_ADDR, 0, 0, io);
    }
    try testing.expect(p.server.tls_pending_hs_len > 0);
    n = p.client.send(&buf, 0);
    const initial = longPacketLen(&buf);
    try testing.expectEqual(@as(u8, 0xe0), buf[initial] & 0xf0);
    // Up to the first Handshake packet, then with its tag damaged.
    const end = initial + longPacketLen(buf[initial..n]);
    var damaged = buf;
    damaged[end - 1] ^= 1;
    p.server.receive(damaged[0..end], CLIENT_ADDR, 0, 0, io) catch {};
    try testing.expect(!p.server.path_validated);
    try p.server.receive(buf[0..end], CLIENT_ADDR, 0, 0, io);
    try testing.expect(p.server.path_validated);
    try testing.expect(p.server.hot.state == .handshake);
    try testing.expectEqual(@as(usize, 0), p.server.tls_pending_hs_len);
}

test "address limit: the client probes until the handshake is confirmed" {
    const io = testing.io;
    var chain: [8192]u8 = undefined;
    const p = try Pair.create(.server, longChainConfig(longChain(&chain)), io);
    defer p.destroy();
    var buf: [1500]u8 = undefined;
    var n = p.client.send(&buf, 0);
    try p.server.receive(buf[0..n], CLIENT_ADDR, 0, 0, io);
    n = p.server.send(&buf, 0);
    // Only the Handshake packet behind the Initial arrives: the ClientHello
    // stays in flight.
    const initial = longPacketLen(&buf);
    const c = &p.client;
    try c.receive(buf[0..initial], SERVER_ADDR, 0, 0, io);
    while (c.send(&buf, 0) > 0) {}
    // With nothing in flight the PTO is armed too.
    for ([_]bool{ false, true }) |empty| {
        if (empty) {
            c.loss.bytes_in_flight = 0;
            c.pto_deadline_ns = null;
            c.tick(c.current_time_ns);
        }
        c.tick(c.pto_deadline_ns.?);
        var handshake = false;
        while (true) {
            n = c.send(&buf, c.current_time_ns);
            if (n == 0) break;
            var at: usize = 0;
            while (at < n and buf[at] & 0x80 != 0) : (at += longPacketLen(buf[at..n])) {
                if (buf[at] & 0xf0 == 0xe0) handshake = true;
            }
        }
        try testing.expect(handshake);
    }
}

test "address limit: a ServerHello without room is sent when there is room" {
    const io = testing.io;
    const p = try Pair.create(.server, .{}, io);
    defer p.destroy();
    var buf: [1500]u8 = undefined;
    _ = p.client.send(&buf, 0);
    // Without its PADDING the datagram leaves room for less than 1200 bytes.
    const len = longPacketLen(&buf);
    try testing.expect(3 * len < 1200);
    try p.server.receive(buf[0..len], CLIENT_ADDR, 0, 0, io);
    while (true) {
        const n = p.server.send(&buf, 0);
        if (n == 0) break;
        try testing.expect(n < 1200);
        try p.client.receive(buf[0..n], SERVER_ADDR, 0, 0, io);
    }
    // The probe of the client raises the limit.
    const now = p.client.nextTimeout().?;
    p.client.tick(now);
    try testing.expect(try p.sim.runPairHandshake(&p.client, &p.server, io));
}

test "address limit: a datagram that does not fit stays queued" {
    const io = testing.io;
    const p = try Pair.create(.server, .{}, io);
    defer p.destroy();
    var buf: [1500]u8 = undefined;
    const len = p.client.send(&buf, 0);
    try p.server.receive(buf[0..len], CLIENT_ADDR, 0, 0, io);
    const s = &p.server;
    // Only the packet itself is counted, not the PADDING of its datagram.
    const head = s.sq_head & (conn_mod.SEND_QUEUE_DEPTH - 1);
    s.sq_meta[head].charged = @intCast(s.sq[head].len);
    s.bytes_unvalidated_sent = 3 * len - 100;
    const queued = s.sendQueueLen();
    try testing.expectEqual(@as(usize, 0), s.send(&buf, 0));
    try testing.expectEqual(queued, s.sendQueueLen());
    try testing.expect(s.pto_deadline_ns != null);
    s.bytes_unvalidated_recv += 1200;
    try testing.expectEqual(@as(usize, 1200), s.send(&buf, 0));
    try testing.expect(s.bytes_unvalidated_sent <= 3 * s.bytes_unvalidated_recv);
}

const Stopped = struct {
    /// Sent by the server after the Handshake packet of the client.
    bytes: usize = 0,
    datagrams: usize = 0,
    /// The most datagrams between two inputs or timers, after the first.
    burst: usize = 0,
    received: usize = 0,
    closed_at: ?i64 = null,
};

/// The client reads `read` datagrams of the first flight, sends one Handshake
/// packet and then nothing but that packet again every `keepalive`.
fn stoppedClient(config: conn_mod.Config, read: usize, keepalive: ?i64, until: i64, io: std.Io) !Stopped {
    const p = try Pair.create(.server, config, io);
    defer p.destroy();
    var buf: [1500]u8 = undefined;
    var n = p.client.send(&buf, 0);
    var out = Stopped{ .received = n };
    try p.server.receive(buf[0..n], CLIENT_ADDR, 0, 0, io);
    var i: usize = 0;
    while (true) : (i += 1) {
        n = p.server.send(&buf, 0);
        if (n == 0) break;
        if (i < read) try p.client.receive(buf[0..n], SERVER_ADDR, 0, 0, io);
    }
    while (p.client.send(&buf, 0) > 0) {}

    var now: i64 = MS;
    var next_ack: i64 = now;
    var first = true;
    while (now < until and !p.server.isClosed()) {
        if (now >= next_ack) {
            try p.client.sendEncryptedAck(1);
            n = p.client.send(&buf, now);
            out.received += n;
            try p.server.receive(buf[0..n], CLIENT_ADDR, now, 0, io);
            next_ack = if (keepalive) |k| now + k else std.math.maxInt(i64);
        }
        p.server.tick(now);
        var burst: usize = 0;
        // Pacing can hold a datagram back: ask until the queue is empty.
        while (true) {
            n = p.server.send(&buf, now);
            if (n == 0) break;
            out.bytes += n;
            out.datagrams += 1;
            burst += 1;
        }
        if (!first) out.burst = @max(out.burst, burst);
        first = false;
        if (p.server.isClosed()) out.closed_at = now;
        now = @max(now + MS, @min(next_ack, p.server.nextTimeout() orelse next_ack));
    }
    return out;
}

test "handshake: a client that stops gets little and is closed" {
    const io = testing.io;
    var chain: [8192]u8 = undefined;
    for ([_]usize{ 0, 4000, 6500 }) |extra| {
        const config = if (extra == 0) conn_mod.Config{} else filledChain(&chain, extra);
        for ([_]usize{ 1, 100 }) |read| {
            for ([_]?i64{ null, 10_000 * MS, 20_000 * MS }) |keepalive| {
                const r = try stoppedClient(config, read, keepalive, 300_000 * MS, io);
                try testing.expect(r.closed_at != null);
                try testing.expect(r.closed_at.? <= 61_000 * MS);
                try testing.expect(r.burst <= 2);
                try testing.expect(r.datagrams <= 600);
                try testing.expect(r.bytes <= 800_000);
            }
        }
    }
}

test "handshake: a PTO sends at most two datagrams, also without a time limit" {
    var chain: [8192]u8 = undefined;
    var config = filledChain(&chain, 4000);
    config.handshake_timeout_ns = 0;
    // More probes than the sent table of the Handshake space holds.
    const r = try stoppedClient(config, 100, 10_000 * MS, 200_000 * MS, testing.io);
    try testing.expectEqual(@as(?i64, null), r.closed_at);
    try testing.expect(r.burst <= 2);
    try testing.expect(r.datagrams <= 2000);
}

test "handshake: a client without an answer sends little and is closed" {
    const io = testing.io;
    for ([_]bool{ false, true }) |server_hello| {
        const p = try Pair.create(.server, .{}, io);
        defer p.destroy();
        const c = &p.client;
        var buf: [1500]u8 = undefined;
        var n = c.send(&buf, 0);
        if (server_hello) {
            try p.server.receive(buf[0..n], CLIENT_ADDR, 0, 0, io);
            n = p.server.send(&buf, 0);
            try c.receive(buf[0..n], SERVER_ADDR, 0, 0, io);
        }
        while (c.send(&buf, 0) > 0) {}
        // Isolate the handshake timer after the optional flight can negotiate idle timeout.
        c.idle_timeout_i64 = 0;
        c.idle_deadline_ns = null;
        var now: i64 = 0;
        var datagrams: usize = 0;
        while (c.nextTimeout()) |t| {
            now = @max(now + MS, t);
            try testing.expect(now <= 61_000 * MS);
            c.tick(now);
            var burst: usize = 0;
            while (c.send(&buf, now) > 0) burst += 1;
            try testing.expect(burst <= 2);
            datagrams += burst;
        }
        try testing.expect(c.hot.state == .closed);
        try testing.expect(now >= 60_000 * MS);
        try testing.expect(datagrams <= 600);
    }
}

test "handshake: lost CRYPTO data is sent again within the congestion window" {
    const io = testing.io;
    const p = try Pair.create(.server, .{}, io);
    defer p.destroy();
    var buf: [1500]u8 = undefined;
    const n = p.client.send(&buf, 0);
    try p.server.receive(buf[0..n], CLIENT_ADDR, 0, 0, io);
    const s = &p.server;
    while (s.send(&buf, 0) > 0) {}
    s.crypto_pending_retx[0] = .{ .epoch = 1, .offset = 0, .len = 100 };
    s.crypto_pending_retx_count = 1;
    s.loss.bytes_in_flight = s.congestion.cwnd;
    s.drainPendingCryptoRetx();
    try testing.expectEqual(@as(usize, 0), s.sendQueueLen());
    try testing.expectEqual(@as(u8, 1), s.crypto_pending_retx_count);
    s.loss.bytes_in_flight = 0;
    s.drainPendingCryptoRetx();
    try testing.expectEqual(@as(usize, 1), s.sendQueueLen());
    try testing.expectEqual(@as(u8, 0), s.crypto_pending_retx_count);
}

test "path: CONNECTION_CLOSE reaches a new port once the peer adds to its limit" {
    const io = testing.io;
    for ([_]usize{ 0, 30 }) |queued| {
        const p = try Pair.established(.server, io);
        defer p.destroy();
        const r = p.rx();
        try queueData(r, queued, 1000);
        var rebound = CLIENT_ADDR;
        rebound.v4.port += 1;
        _ = try p.sendFrames(&.{.ping}, rebound, 0, io);
        _ = sentTo(p, rebound); // the limit is used up
        try r.close(0, true, "a reason that does not fit in what is left of the limit");
        var buf: [1500]u8 = undefined;
        for (0..3) |_| {
            if (p.tx().hot.state == .draining) break;
            _ = try p.sendFrames(&.{.ping}, rebound, 0, io);
            while (true) {
                const n = r.send(&buf, p.now);
                if (n == 0) break;
                try p.tx().receive(buf[0..n], SERVER_ADDR, p.now, 0, io);
            }
        }
        try testing.expectEqual(.draining, p.tx().hot.state);
    }
}

test "path: close() gives back only what the dropped packets counted against the limit of the peer" {
    const io = testing.io;
    for ([_]enum { counted, uncounted, other_address }{ .counted, .uncounted, .other_address }) |kind| {
        errdefer std.debug.print("{s}\n", .{@tagName(kind)});
        const p = try Pair.established(.server, io);
        defer p.destroy();
        const r = p.rx();
        _ = try p.sendFrames(&.{.ping}, NEW_ADDR, 0, io);
        _ = sentTo(p, NEW_ADDR);
        r.bytes_unvalidated_recv = 10_000;
        try r.queuePing();
        try testing.expectEqual(@as(usize, 1), r.sendQueueLen());
        const meta = &r.sq_meta[r.sq_head & (conn_mod.SEND_QUEUE_DEPTH - 1)];
        try testing.expect(meta.charged > 0);
        switch (kind) {
            .counted => {},
            .uncounted => meta.uncounted = true,
            .other_address => meta.dest = OTHER_ADDR,
        }
        // The limit is used up: CONNECTION_CLOSE fits only in what is given back.
        r.bytes_unvalidated_sent = 3 * r.bytes_unvalidated_recv;
        try r.close(0, true, "");
        var buf: [1500]u8 = undefined;
        try testing.expectEqual(kind == .counted, r.send(&buf, p.now) > 0);
        try testing.expect(r.bytes_unvalidated_sent <= 3 * r.bytes_unvalidated_recv);
    }
}

/// The PATH_CHALLENGE data of the queued datagram that goes out next, and its size.
fn sendChallenge(p: *Pair, buf: *[1500]u8) !struct { data: [8]u8, len: usize } {
    const r = p.rx();
    const meta = r.sq_meta[r.sq_head & (conn_mod.SEND_QUEUE_DEPTH - 1)];
    try testing.expect(meta.path_frame == .challenge);
    const n = r.send(buf, p.now);
    try testing.expect(n > 0);
    return .{ .data = meta.path_frame.challenge, .len = n };
}

test "path: datagrams with PATH_CHALLENGE and PATH_RESPONSE are 1200 bytes" {
    const io = testing.io;
    for (ROLES) |role| {
        const p = try Pair.established(role, io);
        defer p.destroy();
        const r = p.rx();
        // A response to a probe of 1200 bytes, to another address.
        var data = try p.build(&p.buf, &.{ CHALLENGE, .{ .padding = 1200 } });
        try p.deliver(data, OTHER_ADDR, 0, io);
        var out: [1500]u8 = undefined;
        try testing.expectEqual(@as(usize, 1200), r.send(&out, p.now));
        try testing.expect(r.sendAddr().eql(OTHER_ADDR));
        p.drain();
        // The challenge to a new address whose first datagram allows 1200 bytes.
        data = try p.build(&p.buf, &.{ .ping, .{ .padding = 500 } });
        try p.deliver(data, NEW_ADDR, 0, io);
        try testing.expectEqual(@as(usize, 1200), (try sendChallenge(p, &out)).len);
    }
}

test "path: the limit keeps a datagram below 1200 bytes, then the MTU is checked" {
    const io = testing.io;
    for (ROLES) |role| {
        const p = try Pair.established(role, io);
        defer p.destroy();
        const r = p.rx();
        const len = try p.sendFrames(&.{CHALLENGE}, OTHER_ADDR, 0, io);
        var out: [1500]u8 = undefined;
        var n = r.send(&out, p.now);
        try testing.expect(n > 0 and n <= 3 * len);
        p.drain();

        _ = try p.sendFrames(&.{.ping}, NEW_ADDR, 0, io);
        const first = try sendChallenge(p, &out);
        try testing.expect(first.len < 1200);
        _ = try p.sendFrames(&.{.{ .path_response = .{ .data = first.data } }}, NEW_ADDR, 0, io);
        try testing.expect(r.path_validated);
        // A repeated response does not count for the second challenge.
        _ = try p.sendFrames(&.{.{ .path_response = .{ .data = first.data } }}, NEW_ADDR, 0, io);
        const second = try sendChallenge(p, &out);
        n = second.len;
        try testing.expectEqual(@as(usize, 1200), n);
        try testing.expect(!std.mem.eql(u8, &first.data, &second.data));
        try testing.expect(r.pending_path_challenge != null);
        _ = try p.sendFrames(&.{.{ .path_response = .{ .data = second.data } }}, NEW_ADDR, 0, io);
        try testing.expectEqual(@as(?[8]u8, null), r.pending_path_challenge);
        try testing.expectEqual(@as(?i64, null), r.path_validation_deadline_ns);
    }
}

test "path: an unanswered MTU check keeps the validated address" {
    const io = testing.io;
    for (ROLES) |role| {
        const p = try Pair.established(role, io);
        defer p.destroy();
        const r = p.rx();
        _ = try p.sendFrames(&.{.ping}, NEW_ADDR, 0, io);
        var out: [1500]u8 = undefined;
        const first = try sendChallenge(p, &out);
        _ = try p.sendFrames(&.{.{ .path_response = .{ .data = first.data } }}, NEW_ADDR, 0, io);
        p.now = r.path_validation_deadline_ns.?;
        r.tick(p.now);
        try testing.expect(r.path_validated);
        try testing.expect(r.peer_addr.eql(NEW_ADDR));
        try testing.expectEqual(@as(?[8]u8, null), r.pending_path_challenge);
    }
}

test "path: each PATH_CHALLENGE sent has new data and any of them validates" {
    const io = testing.io;
    for (ROLES) |role| {
        const p = try Pair.established(role, io);
        defer p.destroy();
        const r = p.rx();
        _ = try p.sendFrames(&.{ .ping, .{ .padding = 1100 } }, NEW_ADDR, 0, io);
        var out: [1500]u8 = undefined;
        var sent: [3][8]u8 = undefined;
        for (&sent, 0..) |*data, i| {
            if (i > 0) {
                p.now = r.path_challenge_resend_ns;
                r.tick(p.now);
            }
            data.* = (try sendChallenge(p, &out)).data;
            p.drain();
            for (sent[0..i]) |old| try testing.expect(!std.mem.eql(u8, &old, data));
        }
        _ = try p.sendFrames(&.{.{ .path_response = .{ .data = sent[0] } }}, NEW_ADDR, 0, io);
        try testing.expect(r.path_validated);
        try testing.expectEqual(@as(?[8]u8, null), r.pending_path_challenge);
    }
}

test "path: a PATH_CHALLENGE is resent at least every second" {
    const io = testing.io;
    const p = try Pair.established(.server, io);
    defer p.destroy();
    const r = p.rx();
    _ = try p.sendFrames(&.{ .ping, .{ .padding = 1100 } }, NEW_ADDR, 0, io);
    var resends: usize = 0;
    while (r.path_validation_deadline_ns) |deadline| {
        const at = r.path_challenge_resend_ns;
        if (at >= deadline) break;
        try testing.expect(at - p.now <= 1000 * MS);
        p.now = at;
        r.tick(p.now);
        p.drain();
        resends += 1;
    }
    try testing.expect(resends >= 3);
}

test "path: resent PATH_CHALLENGE data differs between connections" {
    const io = testing.io;
    for (ROLES) |role| {
        var data: [2][8]u8 = undefined;
        for (&data) |*resent| {
            const p = try Pair.established(role, io);
            defer p.destroy();
            const r = p.rx();
            _ = try p.sendFrames(&.{ .ping, .{ .padding = 1100 } }, NEW_ADDR, 0, io);
            var out: [1500]u8 = undefined;
            _ = try sendChallenge(p, &out);
            p.drain();
            p.now = r.path_challenge_resend_ns;
            r.tick(p.now);
            resent.* = (try sendChallenge(p, &out)).data;
        }
        try testing.expect(!std.mem.eql(u8, &data[0], &data[1]));
    }
}

test "path: a PATH_RESPONSE to the first PATH_CHALLENGE validates late in the period" {
    const io = testing.io;
    const p = try Pair.established(.server, io);
    defer p.destroy();
    const r = p.rx();
    // A small RTT, so PTOs resend the challenge often.
    r.loss.rtt.smoothed_rtt = 100_000;
    r.loss.rtt.rtt_var = 0;
    r.loss.rtt.min_rtt = 100_000;
    r.cached_max_ack_delay_ns = 0;
    var rebound = CLIENT_ADDR;
    rebound.v4.port += 1;
    _ = try p.sendFrames(&.{ .ping, .{ .padding = 1100 } }, rebound, 0, io);
    var out: [1500]u8 = undefined;
    const first = try sendChallenge(p, &out);
    const deadline = r.path_validation_deadline_ns.?;
    while (true) {
        p.drain();
        // The peer keeps sending, which raises the limit.
        r.bytes_unvalidated_recv += 1200;
        const next = @max(p.now + 1, r.nextTimeout().?);
        if (next >= deadline - MS) break;
        p.now = next;
        r.tick(p.now);
    }
    try testing.expect(r.sent_challenge_count > 16);
    _ = try p.sendFrames(&.{.{ .path_response = .{ .data = first.data } }}, rebound, 0, io);
    try testing.expect(r.path_validated);
}

test "path: a small datagram from a new address leaves room for a resend or CONNECTION_CLOSE" {
    const io = testing.io;
    for (ROLES) |role| for ([_]usize{ 1, 40, 300, 450 }) |padding| for ([_]bool{ false, true }) |do_close| {
        const p = try Pair.established(role, io);
        defer p.destroy();
        const r = p.rx();
        const len = try p.sendFrames(&.{ .ping, .{ .padding = padding } }, NEW_ADDR, 0, io);
        var out: [1500]u8 = undefined;
        const first = try sendChallenge(p, &out);
        p.drain();
        var sent = first.len;
        if (do_close) {
            try r.close(0, true, "");
            const n = r.send(&out, p.now);
            try testing.expect(n > 0);
            sent += n;
        } else {
            // The first challenge is lost, and the peer sends nothing more.
            p.now = r.path_challenge_resend_ns;
            r.tick(p.now);
            const second = try sendChallenge(p, &out);
            sent += second.len;
            _ = try p.sendFrames(&.{.{ .path_response = .{ .data = second.data } }}, NEW_ADDR, 0, io);
            try testing.expect(r.path_validated);
        }
        try testing.expect(sent <= 3 * len);
    };
}

// ---------------------------------------------------------------------------
// The idle timer restarts when an ack-eliciting packet is sent (RFC 9000 §10.1)
// ---------------------------------------------------------------------------

const SECOND: i64 = 1000 * MS;

test "idle: the first ack-eliciting send after a receive restarts the timer" {
    const io = testing.io;
    const p = try Pair.established(.client, io);
    defer p.destroy();
    const c = &p.client;
    var buf: [1500]u8 = undefined;

    // A PING of the peer is acknowledged. The ACK does not restart the timer.
    _ = try p.sendFrames(&.{.ping}, SERVER_ADDR, ECT0, io);
    const received = p.idleFromNow();
    p.now += SECOND;
    try testing.expect(c.send(&buf, p.now) > 0);
    try testing.expectEqual(received, c.idle_deadline_ns);

    // The data does, with the time at which it leaves.
    try c.streamSend(0, "hello", false);
    try testing.expectEqual(received, c.idle_deadline_ns);
    p.now += 20 * SECOND;
    try testing.expect(c.send(&buf, p.now) > 0);
    const restarted = p.idleFromNow();
    try testing.expectEqual(restarted, c.idle_deadline_ns);

    // The peer stays silent: neither a probe nor new data moves the deadline.
    p.now = c.pto_deadline_ns.?;
    c.tick(p.now);
    try testing.expect(c.send(&buf, p.now) > 0);
    try c.streamSend(0, "again", false);
    p.now += SECOND;
    while (c.send(&buf, p.now) > 0) {}
    try testing.expectEqual(restarted, c.idle_deadline_ns);
}

test "idle: a packet held back by pacing restarts the timer when it leaves" {
    const io = testing.io;
    const p = try Pair.established(.client, io);
    defer p.destroy();
    const c = &p.client;
    var buf: [1500]u8 = undefined;
    _ = try p.sendFrames(&.{.ping}, SERVER_ADDR, ECT0, io);
    while (c.send(&buf, p.now) > 0) {}
    const received = c.idle_deadline_ns;

    try c.streamSend(0, "hello", false);
    // Ten bytes per second, no credit left, and something in flight.
    c.congestion.pacing.rate = 10;
    c.congestion.pacing.tokens = 0;
    c.congestion.pacing.last_refill_ns = p.now;
    c.loss.bytes_in_flight = 1;
    // BBR paces only once it has filled the pipe; CUBIC always does.
    if (@hasField(@TypeOf(c.congestion), "filled_pipe")) c.congestion.filled_pipe = true;
    try testing.expect(c.congestion.shouldPace());
    try testing.expectEqual(@as(usize, 0), c.send(&buf, p.now));
    try testing.expectEqual(received, c.idle_deadline_ns);

    p.now += 10 * SECOND;
    try testing.expect(c.send(&buf, p.now) > 0);
    try testing.expectEqual(p.idleFromNow(), c.idle_deadline_ns);
}

test "idle: a send after the deadline does not revive the connection" {
    const io = testing.io;
    const p = try Pair.established(.client, io);
    defer p.destroy();
    const c = &p.client;
    var buf: [1500]u8 = undefined;
    _ = try p.sendFrames(&.{.ping}, SERVER_ADDR, ECT0, io);
    while (c.send(&buf, p.now) > 0) {}
    const deadline = c.idle_deadline_ns.?;

    try c.streamSend(0, "late", false);
    try testing.expect(c.send(&buf, deadline) > 0);
    try testing.expectEqual(@as(?i64, deadline), c.idle_deadline_ns);
    c.tick(deadline);
    try testing.expect(c.isClosed());
}

test "idle: a new client times out from its first Initial" {
    const io = testing.io;
    const c = try testing.allocator.create(Conn);
    defer testing.allocator.destroy(c);
    c.* = try Conn.connect(.{ .insecure_skip_server_verification = true }, io);
    defer c.deinit();
    // Without a send() too.
    try testing.expectEqual(@as(?i64, c.current_time_ns + c.idle_timeout_i64), c.idle_deadline_ns);
    const sent = c.current_time_ns + SECOND;
    var buf: [1500]u8 = undefined;
    try testing.expect(c.send(&buf, sent) > 0);
    try testing.expectEqual(@as(?i64, sent + c.idle_timeout_i64), c.idle_deadline_ns);
}

test "idle: a timeout of zero sets no deadline" {
    const io = testing.io;
    const c = try testing.allocator.create(Conn);
    defer testing.allocator.destroy(c);
    c.* = try Conn.connect(.{ .insecure_skip_server_verification = true, .idle_timeout_ns = 0 }, io);
    defer c.deinit();
    var buf: [1500]u8 = undefined;
    try testing.expect(c.send(&buf, c.current_time_ns) > 0);
    try testing.expectEqual(@as(?i64, null), c.idle_deadline_ns);
}
