//! No datagram is larger than the peer's max_udp_payload_size (RFC 9000 §14, §18.2).

const std = @import("std");
const testing = std.testing;
const conn_mod = @import("connection.zig");
const frame = @import("frame.zig");
const packet = @import("packet.zig");
const crypto = @import("crypto.zig");
const tls = @import("tls.zig");
const ConnectionId = @import("connection_id.zig").ConnectionId;
const Conn = conn_mod.Connection(16);
const SocketAddr = conn_mod.SocketAddr;

const CLIENT_ADDR: SocketAddr = .{ .v4 = .{ .addr = .{ 127, 0, 0, 1 }, .port = 12345 } };
const SERVER_ADDR: SocketAddr = .{ .v4 = .{ .addr = .{ 127, 0, 0, 1 }, .port = 4433 } };
const NEW_ADDR: SocketAddr = .{ .v4 = .{ .addr = .{ 10, 0, 0, 7 }, .port = 5555 } };
const MS = 1_000_000;
const NO_LIMIT = 65527;

const Role = enum { server, client };
const ROLES = [_]Role{ .server, .client };

const inter_der = @embedFile("testdata/pki/inter.der");
const leaf_der = @embedFile("testdata/pki/leaf.der");
const leaf_scalar = @embedFile("testdata/pki/leaf.scalar");

/// A certificate_list that takes several datagrams.
fn longChain(buf: []u8) []const u8 {
    var n: usize = 0;
    for (0..12) |i| {
        const der: []const u8 = if (i == 0) leaf_der else inter_der;
        std.mem.writeInt(u24, buf[n..][0..3], @intCast(der.len), .big);
        @memcpy(buf[n + 3 ..][0..der.len], der);
        @memset(buf[n + 3 + der.len ..][0..2], 0);
        n += 5 + der.len;
    }
    return buf[0..n];
}

/// Byte of the test data at `offset`.
fn pattern(offset: usize) u8 {
    return @truncate(offset % 251);
}

/// Build the ClientHello again with `limit` as max_udp_payload_size.
fn advertiseFromClient(c: *Conn, limit: u64, io: std.Io) !void {
    var fresh = tls.TlsClient.init(io);
    fresh.carryConfig(&c.tls_state.client);
    fresh.our_transport_params.max_udp_payload_size = limit;
    fresh.current_time_ns = c.current_time_ns;
    c.tls_state = .{ .client = fresh };
    c.sq_head = c.sq_tail;
    c.bytes_queued = 0;
    c.crypto_send_offset[0] = 0;
    c.crypto_send_saved_len[0] = 0;
    var hello: [4096]u8 = undefined;
    const n = try c.tls_state.client.processCrypto(&.{}, &hello, io);
    try c.queueTlsOutput(hello[0..n]);
}

/// A client and a server. `rx` is the endpoint under test; its peer accepts
/// datagrams of `limit` bytes.
const Pair = struct {
    server: Conn,
    client: Conn,
    role: Role,
    limit: u64,
    now: i64 = 0,
    chain: [8192]u8 = undefined,
    /// Source address the endpoint under test sees.
    tx_addr: SocketAddr,
    /// Lose every nth datagram of the endpoint under test. 0 = none.
    lose_every: usize = 0,
    sent: usize = 0,
    /// Largest datagram of the endpoint under test since the parameters are applied.
    largest: usize = 0,

    fn create(role: Role, limit: u64, io: std.Io) !*Pair {
        const p = try testing.allocator.create(Pair);
        errdefer testing.allocator.destroy(p);
        p.* = .{
            .server = undefined,
            .client = undefined,
            .role = role,
            .limit = limit,
            .tx_addr = if (role == .server) CLIENT_ADDR else SERVER_ADDR,
        };
        p.server = try Conn.accept(.{
            .cert_der = leaf_der,
            .cert_seed = leaf_scalar.*,
            .cert_key_algorithm = .p256,
            .cert_chain = longChain(&p.chain),
        }, io);
        p.client = try Conn.connect(.{ .insecure_skip_server_verification = true }, io);
        p.now = p.client.current_time_ns;
        if (role == .server) try advertiseFromClient(&p.client, limit, io);
        return p;
    }

    fn established(role: Role, limit: u64, io: std.Io) !*Pair {
        const p = try create(role, limit, io);
        errdefer p.destroy();
        for (0..200) |_| {
            if (p.client.handshake_confirmed and p.server.handshake_confirmed) break;
            try p.step(io);
        }
        try testing.expect(p.client.handshake_confirmed and p.server.handshake_confirmed);
        try testing.expectEqual(limit, p.rx().tls_state.peerTransportParams().max_udp_payload_size);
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

    /// Deliver what is queued. False when nothing was.
    fn exchange(p: *Pair, io: std.Io) !bool {
        var buf: [1500]u8 = undefined;
        var moved = false;
        while (true) {
            const n = p.rx().send(&buf, p.now);
            if (n == 0) break;
            moved = true;
            p.sent += 1;
            if (p.rx().peer_tp_validated) {
                p.largest = @max(p.largest, n);
                try testing.expect(n <= p.limit);
            }
            if (p.lose_every > 0 and p.sent % p.lose_every == 0) continue;
            const from = if (p.role == .server) SERVER_ADDR else CLIENT_ADDR;
            try p.tx().receive(buf[0..n], from, p.now, 0, io);
        }
        while (true) {
            const n = p.tx().send(&buf, p.now);
            if (n == 0) break;
            moved = true;
            try p.rx().receive(buf[0..n], p.tx_addr, p.now, 0, io);
            // The long chain leaves the Finished for a later datagram than the
            // parameters of the server, which cannot be configured.
            if (p.role == .client and p.client.tls_state.client.has_peer_transport_params and !p.client.peer_tp_validated)
                p.client.tls_state.client.peer_transport_params.max_udp_payload_size = p.limit;
        }
        p.now += MS;
        return moved;
    }

    fn settle(p: *Pair, io: std.Io) !void {
        for (0..20) |_| if (!try p.exchange(io)) return;
        return error.TestNeverSettles;
    }

    /// Deliver what is queued, or go on to the next timer.
    fn step(p: *Pair, io: std.Io) !void {
        if (try p.exchange(io)) return;
        var next: i64 = std.math.maxInt(i64);
        for ([_]*Conn{ &p.client, &p.server }) |c| next = @min(next, c.nextTimeout() orelse next);
        if (next < std.math.maxInt(i64)) p.now = @max(p.now, next);
        p.client.tick(p.now);
        p.server.tick(p.now);
    }

    /// Send `total` bytes from the endpoint under test in writes of `chunk`.
    fn transfer(p: *Pair, stream_id: u62, total: usize, chunk: usize, io: std.Io) !void {
        var data: [1400]u8 = undefined;
        var got: [4096]u8 = undefined;
        var sent: usize = 0;
        var received: usize = 0;
        for (0..20_000) |_| {
            while (sent < total) {
                const n = @min(chunk, total - sent);
                for (data[0..n], sent..) |*b, offset| b.* = pattern(offset);
                p.rx().streamSend(stream_id, data[0..n], sent + n == total) catch |err| switch (err) {
                    error.StreamNotWritable, error.CongestionWindowFull, error.SendQueueFull, error.BufferFull => break,
                    else => return err,
                };
                sent += n;
            }
            try p.step(io);
            while (true) {
                const n = p.tx().streamRecv(stream_id, &got);
                if (n == 0) break;
                for (got[0..n], received..) |b, offset| try testing.expectEqual(pattern(offset), b);
                received += n;
            }
            if (received == total) break;
        }
        try testing.expectEqual(total, received);
        try testing.expect(p.tx().streamFinished(stream_id));
    }

    /// Run the timers of the endpoint under test for `probes` MTU probe intervals,
    /// with an answer to everything it sends.
    fn probeMtu(p: *Pair, probes: usize, io: std.Io) !void {
        const r = p.rx();
        for (0..probes) |_| {
            p.now = @max(p.now, r.pmtud_next_probe_ns);
            r.tick(p.now);
            if (r.pmtud_probing) |probe| try testing.expect(probe.target_size <= p.limit);
            try p.settle(io);
            try testing.expect(r.path_mtu <= p.limit);
            try testing.expect(r.getNextPmtudSize() <= p.limit);
        }
        try testing.expect(r.isEstablished());
    }
};

test "max_udp_payload_size: handshake, transfer, MTU probes and a path change stay within the limit" {
    const io = testing.io;
    for (ROLES) |role| for ([_]u16{ 1200, 1201, 1300 }) |limit| {
        const p = try Pair.established(role, limit, io);
        defer p.destroy();
        const id: u62 = if (role == .server) 1 else 0;
        // The first write alone does not fit one datagram.
        try p.transfer(id, 60_000, 1380, io);
        try testing.expectEqual(@as(usize, limit), p.largest);

        try p.probeMtu(4, io);
        try testing.expectEqual(limit, p.rx().path_mtu);

        // The peer moves: the new path is validated with 1200 bytes.
        p.tx_addr = NEW_ADDR;
        try p.tx().queuePing();
        try p.settle(io);
        try testing.expect(p.rx().peer_addr.eql(NEW_ADDR));
        try testing.expect(p.rx().path_validated);
        try testing.expectEqual(@as(?[8]u8, null), p.rx().pending_path_challenge);

        // Discovery from the start on the new path.
        p.rx().path_mtu = 1200;
        try p.probeMtu(4, io);
        try testing.expectEqual(limit, p.rx().path_mtu);
        try p.transfer(id + 4, 20_000, 1380, io);
    };
}

test "max_udp_payload_size: lost data is sent again within the limit" {
    const io = testing.io;
    for (ROLES) |role| for ([_]usize{ 1000, 1380 }) |chunk| {
        const p = try Pair.create(role, 1200, io);
        defer p.destroy();
        p.lose_every = 5;
        for (0..400) |_| {
            if (p.client.handshake_confirmed and p.server.handshake_confirmed) break;
            try p.step(io);
        }
        try p.transfer(if (role == .server) 1 else 0, 60_000, chunk, io);
    };
}

test "max_udp_payload_size: Initial and path validation datagrams have 1200 bytes at the smallest limit" {
    const io = testing.io;
    for (ROLES) |role| {
        const q = try Pair.create(role, 1200, io);
        defer q.destroy();
        var buf: [1500]u8 = undefined;
        const first = q.client.send(&buf, q.now);
        try testing.expectEqual(@as(usize, 1200), first);
        try q.server.receive(buf[0..first], CLIENT_ADDR, q.now, 0, io);
        try testing.expectEqual(@as(usize, 1200), q.server.send(&buf, q.now));

        const p = try Pair.established(role, 1200, io);
        defer p.destroy();
        try p.settle(io);
        const r = p.rx();
        try r.sendPathChallenge(@splat(7));
        try testing.expectEqual(@as(usize, 1200), r.send(&buf, p.now));

        var challenge: [1500]u8 = undefined;
        try p.tx().sendPathChallenge(@splat(9));
        const n = p.tx().send(&challenge, p.now);
        try r.receive(challenge[0..n], p.tx_addr, p.now, 0, io);
        try testing.expectEqual(@as(usize, 1200), r.send(&buf, p.now));
    }
}

test "max_udp_payload_size: without a smaller limit packets and probes keep their size" {
    const io = testing.io;
    for (ROLES) |role| {
        const p = try Pair.established(role, NO_LIMIT, io);
        defer p.destroy();
        const r = p.rx();
        try testing.expectEqual(@as(u16, 1500), r.getNextPmtudSize());
        const id: u62 = if (role == .server) 1 else 0;
        try p.transfer(id, 60_000, 1400, io);
        try testing.expect(p.largest > 1400);
        try p.settle(io);
        const queued = r.sendQueueLen();
        const data: [1400]u8 = @splat(1);
        try r.streamSend(id + 4, &data, false);
        try testing.expectEqual(queued + 1, r.sendQueueLen());
        const long: [1440]u8 = @splat(1);
        try testing.expectError(error.PacketTooLarge, r.streamSend(id + 4, &long, false));
    }
}

test "max_udp_payload_size: data too long for any packet is refused with a limit as well" {
    const io = testing.io;
    const p = try Pair.established(.server, 1200, io);
    defer p.destroy();
    const long: [1440]u8 = @splat(1);
    try testing.expectError(error.PacketTooLarge, p.server.streamSend(1, &long, false));
}

test "max_udp_payload_size: packets queued before the limit are built again" {
    const io = testing.io;
    for (ROLES) |role| {
        const p = try Pair.established(role, NO_LIMIT, io);
        defer p.destroy();
        const r = p.rx();
        try p.settle(io);
        const id: u62 = if (role == .server) 1 else 0;
        const data: [1400]u8 = @splat(3);
        try r.streamSend(id, &data, true);
        r.peer_max_udp_payload = 1200;
        p.limit = 1200;
        p.largest = 0;
        var got: [2000]u8 = undefined;
        var received: usize = 0;
        while (try p.exchange(io)) {
            received += p.tx().streamRecv(id, got[received..]);
        }
        try testing.expectEqualSlices(u8, &data, got[0..received]);
        try testing.expect(p.tx().streamFinished(id));
        try testing.expectEqual(@as(usize, 1200), p.largest);
    }
}

test "max_udp_payload_size: 0-RTT keeps to the limit of the earlier session" {
    const io = testing.io;
    const p = try Pair.established(.client, 1300, io);
    defer p.destroy();
    p.client.tls_state.client.has_ticket = true;
    try testing.expectEqual(@as(u64, 1300), p.client.getSessionTicket().?.max_udp_payload_size);

    for ([_]u64{ 1200, 1300, NO_LIMIT }) |limit| {
        var c = try Conn.connect(.{
            .insecure_skip_server_verification = true,
            .session_ticket = .{
                .identity = @splat(1),
                .identity_len = 16,
                .psk = @splat(2),
                .age_add = 0,
                .cipher = .aes_128_gcm,
                .received_ns = 0,
                .max_streams_bidi = 1,
                .max_data = 10_000,
                .max_stream_data_bidi_remote = 10_000,
                .max_udp_payload_size = limit,
            },
        }, io);
        defer c.deinit();
        try testing.expect(c.zero_rtt_keys != null);
        const data: [1380]u8 = @splat(5);
        try c.streamSend(0, &data, true);
        var buf: [1500]u8 = undefined;
        // The ClientHello leaves first.
        try testing.expectEqual(@as(usize, 1200), c.send(&buf, c.current_time_ns));
        try testing.expectEqual(@as(u8, 0xc0), buf[0] & 0xf0);
        var largest: usize = 0;
        var count: usize = 0;
        while (true) {
            const n = c.send(&buf, c.current_time_ns);
            if (n == 0) break;
            largest = @max(largest, n);
            count += 1;
        }
        try testing.expect(largest > 1380 or limit < NO_LIMIT);
        try testing.expect(largest <= limit);
        try testing.expectEqual(@as(usize, if (limit < NO_LIMIT) 2 else 1), count);
    }
}

test "max_udp_payload_size: after a Retry with a long token the whole ClientHello is sent" {
    const io = testing.io;
    const label = @as([60]u8, @splat('a')) ++ ".".*;
    const name = label ++ label ++ label ++ label ++ "test".*;
    const token: [conn_mod.MAX_RETRY_TOKEN_LEN]u8 = @splat(0x33);
    for ([_]bool{ false, true }) |lose_last| {
        const p = try Pair.create(.client, NO_LIMIT, io);
        defer p.destroy();
        var ticket: tls.SessionTicket = .{
            .identity = @splat(1),
            .identity_len = 256,
            .psk = @splat(2),
            .age_add = 0,
            .cipher = .aes_128_gcm,
            .received_ns = 0,
            .server_name_len = name.len,
            .max_udp_payload_size = 1200,
        };
        @memcpy(ticket.server_name[0..name.len], &name);
        p.client.deinit();
        p.client = try Conn.connect(.{
            .insecure_skip_server_verification = true,
            .server_name = &name,
            .session_ticket = ticket,
        }, io);
        p.now = p.client.current_time_ns;
        const c = &p.client;
        const s = &p.server;
        var buf: [1500]u8 = undefined;
        while (c.send(&buf, p.now) > 0) {}

        // The Retry comes from another server instance: this one starts after it.
        const odcid = c.first_initial_dcid;
        const odcid_len = c.first_initial_dcid_len;
        const scid: ConnectionId = .{ .bytes = @splat(0xb1) };
        const len = packet.encodeRetry(&buf, &c.local_cid.bytes, scid, &token, odcid[0..odcid_len], packet.QUIC_VERSION_1);
        s.original_dcid = odcid;
        s.original_dcid_len = odcid_len;
        s.retry_scid = scid;
        try c.receive(buf[0..len], SERVER_ADDR, p.now, 0, io);
        try testing.expect(c.client_got_retry);

        // Header and body of the ClientHello.
        const hello = c.crypto_send_saved[0][0..c.crypto_send_saved_len[0]];
        try testing.expectEqual(@as(usize, 4) + std.mem.readInt(u24, hello[1..4], .big), hello.len);
        const packets = c.sendQueueLen();
        try testing.expect(packets > 1);
        for (0..packets) |i| {
            const n = c.send(&buf, p.now);
            try testing.expectEqual(@as(usize, 1200), n);
            if (lose_last and i + 1 == packets) break;
            const before = s.crypto_recv_offset[0];
            try s.receive(buf[0..n], CLIENT_ADDR, p.now, 0, io);
            try testing.expect(s.crypto_recv_offset[0] > before);
        }
        try testing.expectEqual(!lose_last, s.crypto_recv_offset[0] == hello.len);
        for (0..200) |_| {
            if (c.handshake_confirmed and s.handshake_confirmed) break;
            try p.step(io);
        }
        try testing.expect(c.handshake_confirmed and s.handshake_confirmed);
        try testing.expectEqual(@as(u64, hello.len), s.crypto_recv_offset[0]);
    }
}

test "max_udp_payload_size: early data sent again after a Retry fits with a longer connection ID" {
    const io = testing.io;
    var c = try Conn.connect(.{
        .insecure_skip_server_verification = true,
        .session_ticket = .{
            .identity = @splat(1),
            .identity_len = 16,
            .psk = @splat(2),
            .age_add = 0,
            .cipher = .aes_128_gcm,
            .received_ns = 0,
            .max_streams_bidi = 1,
            .max_data = 10_000,
            .max_stream_data_bidi_remote = 10_000,
            .max_udp_payload_size = 1200,
        },
    }, io);
    defer c.deinit();
    // Each write fills a packet, so that none fits whole after the Retry.
    var data: [3435]u8 = undefined;
    for (&data, 0..) |*b, i| b.* = @truncate(i % 251);
    for (0..3) |i| try c.streamSend(0, data[i * 1145 ..][0..1145], i == 2);
    try testing.expectEqual(@as(u64, 3), c.hot.tx_pn[2]);
    var buf: [1500]u8 = undefined;
    for (0..2) |_| try testing.expect(c.send(&buf, c.current_time_ns) > 0);
    const next_pn = c.hot.tx_pn[2];

    // A Retry with a connection ID of 20 bytes, 12 more than before.
    const odcid = c.first_initial_dcid[0..c.first_initial_dcid_len];
    var retry: [256]u8 = undefined;
    var w = std.Io.Writer.fixed(&retry);
    try w.writeByte(@intCast(odcid.len));
    try w.writeAll(odcid);
    const start = w.end;
    try w.writeAll(&.{ 0xff, 0, 0, 0, 1, c.local_cid.bytes.len });
    try w.writeAll(&c.local_cid.bytes);
    try w.writeAll(&(.{20} ++ @as([20]u8, @splat(0xb7))));
    try w.writeAll("token");
    var tag: [16]u8 = undefined;
    // RFC 9001 §5.8.
    const retry_key = "\xbe\x0c\x69\x0b\x9f\x66\x57\x5a\x1d\x76\x6b\x54\xe3\x68\xc8\x4e".*;
    const retry_nonce = "\x46\x15\x99\xd3\x5d\x63\x2b\xf2\x23\x98\x25\xbb".*;
    std.crypto.aead.aes_gcm.Aes128Gcm.encrypt(&.{}, &tag, &.{}, w.buffered(), retry_nonce, retry_key);
    try w.writeAll(&tag);
    try c.receive(retry[start..w.end], SERVER_ADDR, c.current_time_ns, 0, io);
    try testing.expect(c.client_got_retry);

    var got: [data.len]u8 = @splat(0xff);
    var fin = false;
    var early: usize = 0;
    while (true) {
        const n = c.send(&buf, c.current_time_ns);
        if (n == 0) break;
        try testing.expect(n <= 1200);
        if (packet.longHeaderType(buf[0], packet.QUIC_VERSION_1) != .zero_rtt) continue;
        const keys = c.zero_rtt_keys.?;
        const pn_off = try packet.longHeaderPnOffset(buf[0..n], packet.QUIC_VERSION_1);
        _ = crypto.removeHeaderProtection(keys, &buf[0], buf[pn_off..][0..4], buf[pn_off + 4 ..][0..16]);
        const hdr = (try packet.parseLongHeader(buf[0..n])).header;
        // The numbers go on: with the same keys, one may not be used twice.
        try testing.expectEqual(next_pn + early, hdr.packet_number);
        const at = n - hdr.payload.len;
        const len = try crypto.decryptPayloadInPlace(keys, hdr.packet_number, buf[0..at], buf[at..n]);
        const f = (try frame.parseFrame(buf[at..][0..len])).frame.stream;
        @memcpy(got[@intCast(f.offset)..][0..f.data.len], f.data);
        fin = fin or (f.fin and f.offset + f.data.len == data.len);
        early += 1;
    }
    try testing.expect(early >= 3 and fin);
    try testing.expectEqualSlices(u8, &data, &got);
}
