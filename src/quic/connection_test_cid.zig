//! Connection ID rotation tests: what happens to packets that are still queued
//! when the peer retires the ID they are addressed to (RFC 9000 §5.1.2), and the
//! rules for retired IDs and stateless reset tokens.

const std = @import("std");
const testing = std.testing;
const conn_mod = @import("connection.zig");
const crypto = @import("crypto.zig");
const frame = @import("frame.zig");
const packet = @import("packet.zig");
const cid_mod = @import("connection_id.zig");
const NetSim = @import("netsim.zig").NetSim;
const Conn = conn_mod.Connection(16);
const SocketAddr = conn_mod.SocketAddr;

const CLIENT_ADDR: SocketAddr = .{ .v4 = .{ .addr = .{ 127, 0, 0, 1 }, .port = 12345 } };
const MOVED_ADDR: SocketAddr = .{ .v4 = .{ .addr = .{ 10, 0, 0, 7 }, .port = 12345 } };
const SERVER_ADDR: SocketAddr = .{ .v4 = .{ .addr = .{ 127, 0, 0, 1 }, .port = 4433 } };

const MAX_BYTES = 65536;
const MAX_IDS = 8;

fn patternByte(stream_id: u62, offset: usize) u8 {
    return @truncate(stream_id *% 41 +% offset *% 31 +% offset / 256);
}

fn rotationFrame(seq: u62, cid_len: u8) frame.NewConnectionIdFrame {
    var cid: [20]u8 = @splat(0xc0);
    std.mem.writeInt(u64, cid[0..8], seq, .big);
    return .{
        .sequence_number = seq,
        .retire_prior_to = seq,
        .cid = cid,
        .cid_len = cid_len,
        .stateless_reset_token = @splat(@truncate(seq +% 7)),
    };
}

/// A handshaken client and server, and a decoder for what the server sends.
const Pair = struct {
    sim: NetSim,
    server: Conn,
    client: Conn,
    now: i64 = 0,
    /// Frames seen in the server's 1-RTT packets.
    got: [MAX_IDS][MAX_BYTES]bool = @splat(@splat(false)),
    fin_at: [MAX_IDS]?usize = @splat(null),
    packets: usize = 0,
    acks: usize = 0,
    max_stream_data: usize = 0,
    retired: usize = 0,
    pings: usize = 0,
    /// Length of the 1-RTT CRYPTO data at offset 0.
    ticket_len: usize = 0,

    fn create(io: std.Io) !*Pair {
        const p = try testing.allocator.create(Pair);
        errdefer testing.allocator.destroy(p);
        p.* = .{ .sim = NetSim.init(.{ .seed = 152 }), .server = undefined, .client = undefined };
        p.server = try Conn.accept(.{ .ticket_key = &@as([32]u8, @splat(0x33)) }, io);
        p.client = try Conn.connect(.{ .insecure_skip_server_verification = true }, io);
        return p;
    }

    fn established(io: std.Io) !*Pair {
        const p = try create(io);
        errdefer p.destroy();
        try testing.expect(try p.sim.runPairHandshake(&p.client, &p.server, io));
        try p.sim.runPairIdle(&p.client, &p.server, io);
        p.now = p.sim.now_ns;
        // The tests decide how much is queued.
        p.server.congestion.cwnd = 1 << 20;
        p.server.streams.buf_cap = MAX_BYTES;
        return p;
    }

    fn destroy(p: *Pair) void {
        p.client.deinit();
        p.server.deinit();
        testing.allocator.destroy(p);
    }

    /// The client retires every earlier ID in favour of a new one of `cid_len`
    /// bytes. Only its own second ID (sequence 1, 8 bytes) routes back to it.
    fn rotate(p: *Pair, seq: u62, cid_len: u8, src: SocketAddr, io: std.Io) !void {
        var ncid = rotationFrame(seq, cid_len);
        if (seq == 1 and cid_len == cid_mod.len) {
            ncid.cid[0..cid_mod.len].* = p.client.alt_local_cid.bytes;
            p.client.alt_local_cid_issued = true;
        }
        var pos = frame.encodeFrame(&p.client.pkt_scratch, .{ .new_connection_id = ncid });
        // NEW_CONNECTION_ID is a probing frame; PING makes the server follow a move.
        if (!src.eql(CLIENT_ADDR)) pos += frame.encodeFrame(p.client.pkt_scratch[pos..], .ping);
        _ = try p.client.sendShortHeaderPacket(pos, null, true);
        try p.clientToServer(src, io);
        try testing.expect(!p.server.isClosed());
        try testing.expectEqualSlices(u8, ncid.cid[0..cid_len], p.server.peer_scid[0..p.server.peer_scid_len]);
    }

    fn clientToServer(p: *Pair, src: SocketAddr, io: std.Io) !void {
        var buf: [1500]u8 = undefined;
        while (true) {
            const n = p.client.send(&buf, p.now);
            if (n == 0) return;
            try p.server.receive(buf[0..n], src, p.now, 0, io);
        }
    }

    /// The challenges above did not fit in 1200 bytes, so a second one follows
    /// the validation (RFC 9000 §8.2.1).
    fn answerMtuCheck(p: *Pair, src: SocketAddr, io: std.Io) !void {
        try testing.expect(p.server.path_validated);
        var buf: [1500]u8 = undefined;
        while (true) {
            const n = p.server.send(&buf, p.now);
            if (n == 0) break;
            if (!try p.read(buf[0..n])) continue;
            try p.client.receive(buf[0..n], SERVER_ADDR, p.now, 0, io);
        }
        try p.clientToServer(src, io);
    }

    fn serverStream(p: *Pair, id: u62, len: usize, chunk: usize) !void {
        const st = (try p.server.streams.getOrCreate(id)).?;
        st.send_max = MAX_BYTES;
        var buf: [1452]u8 = undefined;
        var offset: usize = 0;
        while (offset < len) {
            const n = @min(chunk, len - offset);
            for (buf[0..n], offset..) |*b, i| b.* = patternByte(id, i);
            try p.server.streamSend(id, buf[0..n], offset + n == len);
            offset += n;
        }
    }

    /// Decode one server packet, which must be addressed to the current peer ID.
    /// Returns whether it validates a path.
    fn read(p: *Pair, wire: []const u8) !bool {
        try testing.expect(wire.len <= conn_mod.MAX_SEND_PACKET_SIZE);
        const cid = p.server.peer_scid[0..p.server.peer_scid_len];
        try testing.expect(!packet.isLongHeader(wire[0]));
        try testing.expectEqualSlices(u8, cid, wire[1..][0..cid.len]);
        var buf: [1500]u8 = undefined;
        const data = buf[0..wire.len];
        @memcpy(data, wire);
        const keys = p.server.app_keys.?.server;
        const pn_off = 1 + cid.len;
        _ = crypto.removeHeaderProtection(keys, &data[0], data[pn_off..][0..4], data[pn_off + 4 ..][0..16]);
        const parsed = try packet.parseShortHeader(data, cid.len);
        const start = parsed.consumed - parsed.header.payload.len;
        const len = try crypto.decryptPayloadInPlace(keys, parsed.header.packet_number, data[0..start], data[start..]);
        p.packets += 1;
        var pos: usize = 0;
        var validates = false;
        while (pos < len) {
            const f = try frame.parseFrame(data[start..][pos..len]);
            pos += f.consumed;
            switch (f.frame) {
                .path_challenge, .path_response => validates = true,
                .ack => p.acks += 1,
                .ping => p.pings += 1,
                .max_stream_data => p.max_stream_data += 1,
                .retire_connection_id => p.retired += 1,
                .crypto => |c| {
                    try testing.expectEqual(@as(u62, 0), c.offset);
                    p.ticket_len = c.data.len;
                },
                .stream => |s| {
                    const slot: usize = @intCast(s.stream_id / 4);
                    for (s.data, @as(usize, @intCast(s.offset))..) |b, i| {
                        try testing.expectEqual(patternByte(s.stream_id, i), b);
                        p.got[slot][i] = true;
                    }
                    if (s.fin) {
                        const end = @as(usize, @intCast(s.offset)) + s.data.len;
                        try testing.expectEqual(end, p.fin_at[slot] orelse end);
                        p.fin_at[slot] = end;
                    }
                },
                else => {},
            }
        }
        return validates;
    }

    /// Read everything the server sends. The clock only refills pacing tokens;
    /// tick() is never called, so no probe can hide a lost byte.
    fn drain(p: *Pair) !void {
        var buf: [1500]u8 = undefined;
        var idle: usize = 0;
        while (idle < 200) {
            const n = p.server.send(&buf, p.now);
            if (n == 0) {
                p.now += 1_000_000;
                idle += 1;
                continue;
            }
            idle = 0;
            _ = try p.read(buf[0..n]);
        }
        try testing.expectEqual(p.server.sq_head, p.server.sq_tail);
        try testing.expectEqual(@as(u64, 0), p.server.bytes_queued);
    }

    fn expectStream(p: *Pair, id: u62, len: usize) !void {
        const slot: usize = @intCast(id / 4);
        for (p.got[slot][0..len]) |ok| try testing.expect(ok);
        try testing.expectEqual(@as(?usize, len), p.fin_at[slot]);
    }
};

test "CID rotation: more than 128 queued packets with a reduced congestion window" {
    const io = testing.io;
    const p = try Pair.established(io);
    defer p.destroy();
    try p.serverStream(1, 24_000, 100);
    try testing.expectEqual(@as(usize, 240), p.server.sq_tail - p.server.sq_head);
    p.server.congestion.cwnd = 4_000;
    try p.rotate(1, 8, CLIENT_ADDR, io);
    try p.drain();
    try p.expectStream(1, 24_000);
    try testing.expect(p.retired > 0);
}

test "CID rotation: more than 128 queued packets with a migration" {
    const io = testing.io;
    const p = try Pair.established(io);
    defer p.destroy();
    for ([_]u62{ 1, 5, 9, 13 }) |id| try p.serverStream(id, 60 * 1024, 1024);
    try p.rotate(1, 8, MOVED_ADDR, io);
    try testing.expect(!p.server.path_validated);

    // Until the path is validated only the amplification budget is available:
    // send() stops with the data still queued, and asks for a timer.
    var challenge: [1500]u8 = undefined;
    var challenge_len: usize = 0;
    var buf: [1500]u8 = undefined;
    while (true) {
        const n = p.server.send(&buf, p.now);
        if (n == 0) break;
        if (try p.read(buf[0..n])) {
            challenge = buf;
            challenge_len = n;
        }
    }
    try testing.expect(p.server.sq_tail - p.server.sq_head > 128);
    try testing.expect(p.server.nextTimeout().? > p.now);

    // The PATH_RESPONSE validates the path and sending resumes by itself.
    try p.client.receive(challenge[0..challenge_len], SERVER_ADDR, p.now, 0, io);
    try p.clientToServer(MOVED_ADDR, io);
    try testing.expect(p.server.path_validated);
    try p.drain();
    for ([_]u62{ 1, 5, 9, 13 }) |id| try p.expectStream(id, 60 * 1024);
}

test "CID rotation: a full queue and a full retransmission list still make progress" {
    const io = testing.io;
    const p = try Pair.established(io);
    defer p.destroy();
    // 128 lost frames are waiting, so nothing else can be deferred.
    try p.serverStream(1, 12_800, 100);
    var buf: [1500]u8 = undefined;
    while (p.server.sq_head != p.server.sq_tail) {
        if (p.server.send(&buf, p.now) == 0) p.now += 1_000_000;
    }
    for (&p.server.stream_pending_retx, 0..) |*slot, i| slot.* = .{
        .stream_id = 1,
        .offset = @intCast(i * 100),
        .len = 100,
        .fin = i == 127,
    };
    p.server.stream_pending_retx_count = 128;
    // The send queue is full of packets that all have to be split.
    const ids = [_]u62{ 5, 9, 13, 17, 21, 25 };
    for (ids) |id| try p.serverStream(id, 1412 * 42, 1412);
    while (p.server.sq_tail - p.server.sq_head < conn_mod.SEND_QUEUE_DEPTH) try p.server.queuePing();

    // A second rotation arrives when a few of the rebuilt packets are out.
    try p.rotate(1, 20, CLIENT_ADDR, io);
    for (0..5) |_| {
        const n = p.server.send(&buf, p.now);
        if (n == 0) p.now += 1_000_000 else _ = try p.read(buf[0..n]);
    }
    try p.rotate(2, 20, CLIENT_ADDR, io);
    try p.drain();
    for (ids) |id| try p.expectStream(id, 1412 * 42);
    // The waiting frames follow on the next timer.
    try testing.expect(p.server.stream_pending_retx_count > 0);
    p.server.tick(p.now);
    try p.drain();
    try p.expectStream(1, 12_800);
}

test "CID rotation: a queued PING is kept, also when it cannot be rebuilt yet" {
    const io = testing.io;
    const p = try Pair.established(io);
    defer p.destroy();
    try p.server.queuePing();
    try p.rotate(1, 8, CLIENT_ADDR, io);

    // The address limit has no room for the new packet.
    p.server.path_validated = false;
    p.server.bytes_unvalidated_recv = 10;
    p.server.bytes_unvalidated_sent = 30;
    var buf: [1500]u8 = undefined;
    try testing.expectEqual(@as(usize, 0), p.server.send(&buf, p.now));
    p.server.path_validated = true;
    try p.drain();
    try testing.expectEqual(@as(usize, 1), p.pings);
}

test "CID rotation: a retransmission is split when the new ID is longer" {
    const io = testing.io;
    const p = try Pair.established(io);
    defer p.destroy();
    try p.serverStream(1, 1412, 1412);
    try p.rotate(1, 20, CLIENT_ADDR, io);
    try p.drain();
    try p.expectStream(1, 1412);

    // The same for data that was sent to the short ID and then lost.
    const q = try Pair.established(io);
    defer q.destroy();
    try q.serverStream(1, 1412, 1412);
    var buf: [1500]u8 = undefined;
    try testing.expect(q.server.send(&buf, q.now) > 1412);
    try q.rotate(1, 20, CLIENT_ADDR, io);
    try testing.expect(q.server.probeUnackedStreamData());
    try q.drain();
    try q.expectStream(1, 1412);
}

test "CID rotation: path validation completes when the first packet from a new address rotates" {
    const io = testing.io;
    const p = try Pair.established(io);
    defer p.destroy();
    try p.rotate(1, 8, MOVED_ADDR, io);
    try testing.expect(!p.server.path_validated);
    var buf: [1500]u8 = undefined;
    while (true) {
        const n = p.server.send(&buf, p.now);
        if (n == 0) break;
        _ = try p.read(buf[0..n]);
        try p.client.receive(buf[0..n], SERVER_ADDR, p.now, 0, io);
    }
    try p.clientToServer(MOVED_ADDR, io);
    try testing.expect(p.server.path_validated);
}

test "CID rotation: a queued PATH_RESPONSE is sent to the new ID" {
    const io = testing.io;
    const p = try Pair.established(io);
    defer p.destroy();
    try p.client.sendPathChallenge(@splat(0x5a));
    p.client.path_validated = false;
    p.client.bytes_unvalidated_recv = 1 << 16; // room under the address limit
    try p.clientToServer(CLIENT_ADDR, io);
    try p.rotate(1, 8, CLIENT_ADDR, io);
    var buf: [1500]u8 = undefined;
    while (true) {
        const n = p.server.send(&buf, p.now);
        if (n == 0) break;
        _ = try p.read(buf[0..n]);
        try p.client.receive(buf[0..n], SERVER_ADDR, p.now, 0, io);
    }
    try testing.expect(p.client.path_validated);
}

test "CID rotation: a queued NewSessionTicket is sent to the new ID" {
    const io = testing.io;
    const p = try Pair.established(io);
    defer p.destroy();
    p.server.crypto_send_offset[2] = 0;
    p.server.pending_new_session_ticket = true;
    p.server.tick(p.now);
    try testing.expect(!p.server.pending_new_session_ticket);
    try p.rotate(1, 8, CLIENT_ADDR, io);
    try p.drain();
    try testing.expect(p.ticket_len > 0);
}

/// Read enough on stream 0 that the server owes the client a MAX_STREAM_DATA.
fn openWindow(p: *Pair, io: std.Io) !void {
    var data: [1024]u8 = @splat(1);
    for (0..4) |_| {
        try p.client.streamSend(0, &data, false);
        try p.clientToServer(CLIENT_ADDR, io);
        try testing.expectEqual(data.len, p.server.streamRecv(0, &data));
    }
    var buf: [1500]u8 = undefined;
    const st = p.server.streams.get(0).?;
    while (p.server.sq_head != p.server.sq_tail) {
        if (p.server.send(&buf, p.now) == 0) p.now += 1_000_000;
    }
    st.last_sent_max_stream_data = 0;
    try p.server.flushControlFrames();
    try testing.expectEqual(st.recv_max, st.last_sent_max_stream_data);
}

test "CID rotation: of a stream that was reset only the RESET_STREAM is sent to the new ID" {
    const io = testing.io;
    // Stream 1 keeps its slot, as the peer can still send on it.
    for ([_]u62{ 1, 3 }) |id| {
        const p = try Pair.established(io);
        defer p.destroy();
        try p.server.streamSend(id, "abc", true);
        try p.server.resetStream(id, 7);
        try p.rotate(1, 8, CLIENT_ADDR, io);
        var buf: [1500]u8 = undefined;
        var resets: usize = 0;
        while (p.server.send(&buf, p.now) > 0) {
            const meta = p.server.sq_meta[(p.server.sq_head -% 1) & (conn_mod.SEND_QUEUE_DEPTH - 1)];
            for (meta.frame_info.frames[0..meta.frame_info.count]) |f| {
                try testing.expect(f != .stream);
                if (f == .reset_stream) resets += 1;
            }
        }
        try testing.expectEqual(@as(usize, 1), resets);
    }
}

test "MAX_STREAM_DATA: sent again when its queued packet is discarded by a rotation" {
    const io = testing.io;
    const p = try Pair.established(io);
    defer p.destroy();
    try openWindow(p, io);
    try p.rotate(1, 8, CLIENT_ADDR, io);
    try p.drain();
    try testing.expectEqual(@as(usize, 1), p.max_stream_data);
}

test "MAX_STREAM_DATA: sent again when its packet is lost" {
    const io = testing.io;
    const p = try Pair.established(io);
    defer p.destroy();
    try openWindow(p, io);
    var buf: [1500]u8 = undefined;
    const lost = p.server.send(&buf, p.now);
    _ = try p.read(buf[0..lost]);
    try testing.expectEqual(@as(usize, 1), p.max_stream_data);

    // Later packets are acknowledged, so that one is declared lost.
    for (0..4) |_| {
        try p.server.queuePing();
        const n = p.server.send(&buf, p.now);
        try p.client.receive(buf[0..n], SERVER_ADDR, p.now, 0, io);
    }
    try p.clientToServer(CLIENT_ADDR, io);
    try p.drain();
    try testing.expectEqual(@as(usize, 2), p.max_stream_data);
}

test "CID rotation: one ACK replaces all discarded ones" {
    const io = testing.io;
    const p = try Pair.established(io);
    defer p.destroy();
    for (0..20) |_| try p.server.sendEncryptedAck(2);
    try p.rotate(1, 8, CLIENT_ADDR, io);
    try p.drain();
    // One for the discarded packets, one for the packet that rotated.
    try testing.expect(p.acks == 1 or p.acks == 2);
}

fn expectDcid(wire: []const u8, cid: []const u8) !void {
    const at: usize = if (packet.isLongHeader(wire[0])) 6 else 1;
    try testing.expectEqualSlices(u8, cid, wire[at..][0..cid.len]);
}

test "CID rotation: server reads a resent Initial, Finished and a rotation before it sends" {
    const io = testing.io;
    const p = try Pair.create(io);
    defer p.destroy();
    p.now = 1_000_000_000;
    var initial: [1500]u8 = undefined;
    var buf: [1500]u8 = undefined;
    const initial_len = p.client.send(&initial, p.now);
    const keys = p.client.initial_keys.client;
    @memcpy(buf[0..initial_len], initial[0..initial_len]);
    try p.server.receive(buf[0..initial_len], CLIENT_ADDR, p.now, 0, io);
    while (true) {
        const n = p.server.send(&buf, p.now);
        if (n == 0) break;
        try p.client.receive(buf[0..n], SERVER_ADDR, p.now, 0, io);
    }
    try testing.expect(p.client.isEstablished());

    // A PING in a new Initial, as a probe would send it, leaves an ACK queued.
    var plain: [1100]u8 = @splat(0);
    plain[0] = 0x01;
    var probe: [1500]u8 = undefined;
    const hdr = packet.encodeLongHeader(&probe, .initial, p.client.quic_version, &p.server.local_cid.bytes, &p.client.local_cid.bytes, &.{}, 40, plain.len + 16);
    crypto.encryptPayload(keys, 40, probe[0..hdr], &plain, probe[hdr..][0 .. plain.len + 16]);
    crypto.applyHeaderProtection(keys, &probe[0], probe[hdr - 4 ..][0..4], probe[hdr..][0..16]);
    try p.server.receive(probe[0 .. hdr + plain.len + 16], CLIENT_ADDR, p.now, 0, io);
    try testing.expect(p.server.sq_head != p.server.sq_tail);
    try p.rotate(1, 8, CLIENT_ADDR, io);
    try testing.expect(p.server.isEstablished());

    var sent: usize = 0;
    while (true) : (sent += 1) {
        const n = p.server.send(&buf, p.now);
        if (n == 0) break;
        try expectDcid(buf[0..n], &p.client.alt_local_cid.bytes);
        try p.client.receive(buf[0..n], SERVER_ADDR, p.now, 0, io);
    }
    try testing.expect(sent > 0);
    // HANDSHAKE_DONE was queued for the old ID and still arrives.
    try testing.expect(p.client.handshake_confirmed);
}

test "CID rotation: client reads a resent Initial, the server flight and a rotation before it sends" {
    const io = testing.io;
    const p = try Pair.create(io);
    defer p.destroy();
    p.now = 1_000_000_000;
    var buf: [1500]u8 = undefined;
    const n = p.client.send(&buf, p.now);
    try p.server.receive(buf[0..n], CLIENT_ADDR, p.now, 0, io);
    var wire: [8][1500]u8 = undefined;
    var lens: [8]usize = undefined;
    var count: usize = 0;
    while (true) : (count += 1) {
        lens[count] = p.server.send(&wire[count], p.now);
        if (lens[count] == 0) break;
    }
    // Resend the first datagram: its Initial packet is a duplicate.
    @memcpy(&buf, &wire[0]);
    try p.client.receive(buf[0..lens[0]], SERVER_ADDR, p.now, 0, io);
    for (wire[0..count], lens[0..count]) |*w, len| try p.client.receive(w[0..len], SERVER_ADDR, p.now, 0, io);
    try testing.expect(p.client.isEstablished());

    // The server's first 1-RTT packet rotates.
    const cid: [8]u8 = p.server.alt_local_cid.bytes;
    p.server.alt_local_cid_issued = true;
    var ncid = rotationFrame(1, 8);
    ncid.cid[0..8].* = cid;
    ncid.stateless_reset_token = p.server.alt_local_reset_token;
    var plain: [64]u8 = undefined;
    const pt_len = frame.encodeFrame(&plain, .{ .new_connection_id = ncid });
    const keys = p.client.app_keys.?.server;
    const hdr = packet.encodeShortHeader(&buf, &p.client.local_cid.bytes, 1, false);
    crypto.encryptPayload(keys, 1, buf[0..hdr], plain[0..pt_len], buf[hdr..][0 .. pt_len + 16]);
    crypto.applyHeaderProtection(keys, &buf[0], buf[hdr - 4 ..][0..4], buf[hdr..][0..16]);
    try p.client.receive(buf[0 .. hdr + pt_len + 16], SERVER_ADDR, p.now, 0, io);
    try testing.expectEqual(@as(u62, 1), p.client.peer_dcid_sequence);

    // Finished must reach the server without waiting for a timer.
    while (true) {
        const len = p.client.send(&buf, p.now);
        if (len == 0) break;
        try expectDcid(buf[0..len], &cid);
        try p.server.receive(buf[0..len], CLIENT_ADDR, p.now, 0, io);
    }
    try testing.expect(p.server.isEstablished());
}

test "CID rotation: thousands of rotations with the limited history" {
    const io = testing.io;
    const p = try Pair.established(io);
    defer p.destroy();
    const s = &p.server;
    const last = 3000;
    for (1..last + 1) |seq| {
        s.processNewConnectionId(rotationFrame(@intCast(seq), 8));
        s.cid_retirements = @splat(null); // acknowledged
    }
    try testing.expect(!s.isClosed());
    try testing.expectEqual(@as(usize, 16), s.retired_peer_cids.len);

    // An ID that left the history is retired again.
    var old = rotationFrame(5, 8);
    s.processNewConnectionId(old);
    try testing.expect(!s.isClosed());
    try testing.expectEqual(@as(u62, 5), s.cid_retirements[0].?.seq);
    try testing.expectEqualSlices(u8, rotationFrame(last, 8).cid[0..8], s.peer_scid[0..8]);

    // One still in the history must not come back with different contents.
    old = rotationFrame(last - 1, 8);
    old.cid[7] ^= 1;
    s.processNewConnectionId(old);
    try testing.expect(s.isClosed());
}

test "stateless reset: only tokens of IDs used as a destination match" {
    const io = testing.io;
    const p = try Pair.established(io);
    defer p.destroy();
    var ncid = rotationFrame(1, 12);
    ncid.retire_prior_to = 0;
    p.server.processNewConnectionId(ncid);
    const reset: [32]u8 = @splat(ncid.stateless_reset_token[0]);
    try testing.expect(!p.server.checkStatelessReset(&reset));
    try p.rotate(1, 12, CLIENT_ADDR, io);
    // rotate() resends sequence 1 with Retire Prior To 1; nothing is sent yet.
    try testing.expect(!p.server.checkStatelessReset(&reset));
    try p.drain();
    try testing.expect(p.server.checkStatelessReset(&reset));
}

test "close: a bad 0-RTT packet stops the datagram before a coalesced Finished" {
    const io = testing.io;
    const p = try Pair.create(io);
    defer p.destroy();
    p.now = 1_000_000_000;
    var buf: [1500]u8 = undefined;
    const n = p.client.send(&buf, p.now);
    try p.server.receive(buf[0..n], CLIENT_ADDR, p.now, 0, io);
    while (true) {
        const len = p.server.send(&buf, p.now);
        if (len == 0) break;
        try p.client.receive(buf[0..len], SERVER_ADDR, p.now, 0, io);
    }
    const keys: crypto.PacketKeys = .{ .key = @splat(1), .iv = @splat(2), .hp = @splat(3), .suite = .aes_128_gcm };
    p.server.zero_rtt_keys = keys;

    // HANDSHAKE_DONE is not allowed in 0-RTT.
    var plain: [32]u8 = @splat(0);
    plain[0] = 0x1e;
    var wire: [3000]u8 = undefined;
    const hdr = packet.encodeLongHeader(&wire, .zero_rtt, p.client.quic_version, &p.server.local_cid.bytes, &p.client.local_cid.bytes, &.{}, 9, plain.len + 16);
    crypto.encryptPayload(keys, 9, wire[0..hdr], &plain, wire[hdr..][0 .. plain.len + 16]);
    crypto.applyHeaderProtection(keys, &wire[0], wire[hdr - 4 ..][0..4], wire[hdr..][0..16]);
    const at = hdr + plain.len + 16;
    const finished = p.client.send(&buf, p.now);
    try testing.expect(finished > 0);
    @memcpy(wire[at..][0..finished], buf[0..finished]);
    try p.server.receive(wire[0 .. at + finished], CLIENT_ADDR, p.now, 0, io);
    try testing.expect(p.server.isClosed());
}

/// Deliver one PING from each of `count` new client ports, with nothing sent in
/// between. `challenges` receives the server's PATH_CHALLENGE data per port.
fn changePorts(p: *Pair, challenges: [][8]u8, io: std.Io) !void {
    var buf: [1500]u8 = undefined;
    for (challenges, 0..) |*challenge, i| {
        try p.client.queuePing();
        const n = p.client.send(&buf, p.now);
        try testing.expect(n > 0);
        var src = CLIENT_ADDR;
        src.v4.port = @intCast(20_000 + i);
        try p.server.receive(buf[0..n], src, p.now, 0, io);
        try testing.expect(p.server.peer_addr.eql(src));
        challenge.* = p.server.pending_path_challenge.?;
    }
}

test "path validation: several port changes before the next send" {
    const io = testing.io;
    const p = try Pair.established(io);
    defer p.destroy();
    var challenges: [40][8]u8 = undefined;
    // More moves to the front than packets sent so far.
    try testing.expect(p.server.sq_tail < challenges.len);
    p.client.congestion.cwnd = 1 << 20;
    p.client.congestion.pacing.rate = 0;
    try p.serverStream(1, 2_000, 100);
    try changePorts(p, &challenges, io);

    // The newest PATH_CHALLENGE is first. The older paths are abandoned, so theirs
    // are not sent again when the queue is rebuilt for the limit of the newest.
    const meta = p.server.sq_meta[p.server.sq_head & (conn_mod.SEND_QUEUE_DEPTH - 1)];
    try testing.expectEqualSlices(u8, &challenges[challenges.len - 1], &meta.path_frame.challenge);
    var buf: [1500]u8 = undefined;
    const n = p.server.send(&buf, p.now);
    try testing.expect(try p.read(buf[0..n]));
    try p.client.receive(buf[0..n], SERVER_ADDR, p.now, 0, io);

    var src = CLIENT_ADDR;
    src.v4.port = 20_000 + challenges.len - 1;
    try p.clientToServer(src, io);
    try p.answerMtuCheck(src, io);
    try testing.expectEqual(@as(?[8]u8, null), p.server.pending_path_challenge);
    try p.drain();
    try p.expectStream(1, 2_000);
}

test "CID rotation: only the newest queued PATH_CHALLENGE is sent to the new ID" {
    const io = testing.io;
    const p = try Pair.established(io);
    defer p.destroy();
    p.client.congestion.cwnd = 1 << 20;
    p.client.congestion.pacing.rate = 0;
    var challenges: [40][8]u8 = undefined;
    try changePorts(p, &challenges, io);
    var src = CLIENT_ADDR;
    src.v4.port = 20_000 + challenges.len - 1;
    try p.rotate(1, 8, src, io);

    var buf: [1500]u8 = undefined;
    var sent: usize = 0;
    while (true) {
        const n = p.server.send(&buf, p.now);
        if (n == 0) break;
        if (!try p.read(buf[0..n])) continue;
        sent += 1;
        try p.client.receive(buf[0..n], SERVER_ADDR, p.now, 0, io);
    }
    try testing.expectEqual(@as(usize, 1), sent);
    try p.clientToServer(src, io);
    try p.answerMtuCheck(src, io);
    try testing.expectEqual(@as(?[8]u8, null), p.server.pending_path_challenge);
}
