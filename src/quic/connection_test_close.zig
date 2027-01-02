//! CONNECTION_CLOSE on fatal errors (issue #90): the error code on the wire and
//! the packet types that carry it (RFC 9000 §10.2.3, §20.1; RFC 9001 §4.8).

const std = @import("std");
const testing = std.testing;
const conn_mod = @import("connection.zig");
const Connection = conn_mod.Connection;
const SocketAddr = conn_mod.SocketAddr;
const test_harness = @import("test_harness.zig");
const TestClient = test_harness.TestClient;
const netsim = @import("netsim.zig");
const NetSim = netsim.NetSim;
const frame = @import("frame.zig");
const packet = @import("packet.zig");

const CLIENT_ADDR: SocketAddr = .{ .v4 = .{ .addr = .{ 127, 0, 0, 1 }, .port = 12345 } };
const SERVER_ADDR: SocketAddr = .{ .v4 = .{ .addr = .{ 127, 0, 0, 1 }, .port = 4433 } };
const NOW: i64 = 1_000_000_000;

fn closeCode(conn: *Connection(16)) ?u62 {
    var code: ?u62 = null;
    while (conn.pollEvent()) |ev| switch (ev) {
        .connection_closed => |cc| {
            if (code == null) code = cc.error_code;
        },
        else => {},
    };
    return code;
}

/// Run the handshake until the client has 1-RTT keys, before HANDSHAKE_DONE
/// reaches it.
fn runUntilClientHasAppKeys(sim: *NetSim, client: *Connection(16), server: *Connection(16), io: std.Io) !void {
    sim.drainEndpointSend(client, .c2s);
    while (client.app_keys == null) {
        sim.advanceTo(sim.nextDeliveryTime().?);
        const pkt = sim.deliver() orelse continue;
        switch (pkt.dir) {
            .c2s => {
                try server.receive(pkt.data, CLIENT_ADDR, sim.now_ns, 0, io);
                sim.drainEndpointSend(server, .s2c);
            },
            .s2c => try client.receive(pkt.data, SERVER_ADDR, sim.now_ns, 0, io),
        }
    }
}

/// What the server sent: the number of packets of each long-header type, and
/// the datagrams read by `client`.
const Sent = struct { initial: usize = 0, handshake: usize = 0 };

fn drainToClient(server: *Connection(16), client: *TestClient) !Sent {
    var sent: Sent = .{};
    var buf: [1500]u8 = undefined;
    while (true) {
        const n = server.send(&buf, NOW);
        if (n == 0) return sent;
        var pos: usize = 0;
        while (pos + 5 < n and buf[pos] & 0x80 != 0) {
            const version = std.mem.readInt(u32, buf[pos + 1 ..][0..4], .big);
            switch (packet.longHeaderType(buf[pos], version)) {
                .initial => sent.initial += 1,
                .handshake => sent.handshake += 1,
                else => {},
            }
            // Header lengths here: 8-byte connection IDs, a 1-byte token length on Initial.
            var len_pos = pos + 6 + buf[pos + 5];
            len_pos += 1 + @as(usize, buf[len_pos]);
            if (packet.longHeaderType(buf[pos], version) == .initial) len_pos += 1 + @as(usize, buf[len_pos]);
            const len = @import("varint.zig").decode(buf[len_pos..n]).?;
            pos = len_pos + len.len + @as(usize, @intCast(len.value));
        }
        try client.processServerDatagram(buf[0..n]);
    }
}

/// A server that has sent its flight to `client`.
fn serverInHandshake(server: *Connection(16), client: *TestClient, io: std.Io) !void {
    server.current_time_ns = NOW;
    client.* = TestClient.init(server.local_cid.bytes, io);
    var buf: [1500]u8 = undefined;
    const n = client.buildInitialWithClientHello(&buf);
    try server.receive(buf[0..n], CLIENT_ADDR, NOW, 0, io);
    _ = try drainToClient(server, client);
    try testing.expect(server.hs_keys != null);
}

test "close: a bad client Finished is CRYPTO_ERROR decrypt_error (0x133)" {
    const io = std.testing.io;
    var server = try Connection(16).accept(.{}, io);
    defer server.deinit();
    var client: TestClient = undefined;
    try serverInHandshake(&server, &client, io);

    client.tls.client_hs_secret[0] ^= 0xff;
    var buf: [1500]u8 = undefined;
    const n = client.buildHandshakeWithFinished(&buf);
    try testing.expectError(error.BadFinished, server.receive(buf[0..n], CLIENT_ADDR, NOW, 0, io));
    try testing.expectEqual(conn_mod.ConnState.closing, server.hot.state);

    // The Finished was in a Handshake packet, so Initial packets are over.
    const sent = try drainToClient(&server, &client);
    try testing.expectEqual(Sent{ .initial = 0, .handshake = 1 }, sent);
    try testing.expect(client.received_close);
    try testing.expectEqual(@as(u62, 0x133), client.close_error_code);
}

test "close: a bad transport parameter is TRANSPORT_PARAMETER_ERROR (0x08)" {
    const io = std.testing.io;
    var server = try Connection(16).accept(.{}, io);
    defer server.deinit();
    server.current_time_ns = NOW;
    var client = TestClient.init(server.local_cid.bytes, io);
    client.tls.our_transport_params.ack_delay_exponent = 21; // at most 20

    var buf: [1500]u8 = undefined;
    const n = client.buildInitialWithClientHello(&buf);
    server.receive(buf[0..n], CLIENT_ADDR, NOW, 0, io) catch {};
    _ = try drainToClient(&server, &client);
    try testing.expect(client.received_close);
    try testing.expectEqual(@as(u62, 0x08), client.close_error_code);
}

test "close: a frame error in a Handshake packet closes the connection" {
    const io = std.testing.io;
    var server = try Connection(16).accept(.{}, io);
    defer server.deinit();
    var client: TestClient = undefined;
    try serverInHandshake(&server, &client, io);

    var pt: [64]u8 = undefined;
    const pt_len = frame.encodeFrame(&pt, .{ .stream = .{ .stream_id = 0, .offset = 0, .fin = false, .data = "data" } });
    var buf: [1500]u8 = undefined;
    const n = client.encryptHandshake(&buf, pt[0..pt_len]);
    try testing.expectError(error.ProtocolViolation, server.receive(buf[0..n], CLIENT_ADDR, NOW, 0, io));
    _ = try drainToClient(&server, &client);
    try testing.expect(client.received_close);
    try testing.expectEqual(@as(u62, 0x0a), client.close_error_code);
}

test "close: a frame error in an Initial packet does not close the connection" {
    const io = std.testing.io;
    var server = try Connection(16).accept(.{}, io);
    defer server.deinit();
    var client: TestClient = undefined;
    try serverInHandshake(&server, &client, io);

    var pt: [1200]u8 = @splat(0); // PADDING after the frame
    _ = frame.encodeFrame(&pt, .{ .stream = .{ .stream_id = 0, .offset = 0, .fin = false, .data = "data" } });
    var buf: [1500]u8 = undefined;
    const n = client.encryptInitial(&buf, &pt);
    try testing.expectError(error.ProtocolViolation, server.receive(buf[0..n], CLIENT_ADDR, NOW, 0, io));
    try testing.expectEqual(conn_mod.ConnState.handshake, server.hot.state);
}

test "close: a bad final size is FINAL_SIZE_ERROR (0x06)" {
    const io = std.testing.io;
    var sim = NetSim.init(.{ .delay_ns = 25_000_000, .seed = 90 });
    var server = try Connection(16).accept(.{}, io);
    defer server.deinit();
    server.current_time_ns = sim.now_ns;
    var client = try Connection(16).connect(.{ .insecure_skip_server_verification = true }, io);
    defer client.deinit();
    client.current_time_ns = sim.now_ns;
    try testing.expect(try sim.runPairHandshake(&client, &server, io));
    try sim.runPairIdle(&client, &server, io);

    // A STREAM frame ends the stream at 4 bytes, a RESET_STREAM says 2.
    var len = frame.encodeFrame(&client.pkt_scratch, .{ .stream = .{ .stream_id = 0, .offset = 0, .fin = true, .data = "data" } });
    len += frame.encodeFrame(client.pkt_scratch[len..], .{ .reset_stream = .{ .stream_id = 0, .error_code = 0, .final_size = 2 } });
    _ = try client.sendShortHeaderPacket(len, null, true);
    try sim.runPairIdle(&client, &server, io);

    try testing.expectEqual(@as(?u62, 0x06), closeCode(&server));
    try testing.expectEqual(@as(?u62, 0x06), closeCode(&client)); // as received on the wire
}

test "close: a failed handshake reaches closed without the idle timeout" {
    const io = std.testing.io;
    var sim = NetSim.init(.{ .delay_ns = 25_000_000, .seed = 91 });
    var server = try Connection(16).accept(.{ .alpn = "h3" }, io);
    defer server.deinit();
    server.current_time_ns = sim.now_ns;
    var client = try Connection(16).connect(.{ .alpn = "hq-interop", .insecure_skip_server_verification = true }, io);
    defer client.deinit();
    client.current_time_ns = sim.now_ns;
    const start = sim.now_ns;

    try testing.expect(!try sim.runPairHandshake(&client, &server, io));

    try testing.expectEqual(conn_mod.ConnState.closed, server.hot.state);
    try testing.expectEqual(conn_mod.ConnState.closed, client.hot.state);
    try testing.expect(sim.now_ns - start < server.idle_timeout_i64);
    for ([_]*Connection(16){ &server, &client }) |conn| {
        var code: ?u62 = null;
        while (conn.pollEvent()) |ev| switch (ev) {
            .idle_timed_out => return error.TestUnexpectedResult,
            .connection_closed => |cc| {
                if (code == null) code = cc.error_code;
            },
            else => {},
        };
        try testing.expectEqual(@as(?u62, 0x100 + 120), code); // no_application_protocol
    }
}

test "close: a client with unconfirmed handshake closes in Handshake and 1-RTT packets" {
    const io = std.testing.io;
    var sim = NetSim.init(.{ .delay_ns = 25_000_000, .seed = 92 });
    var server = try Connection(16).accept(.{}, io);
    defer server.deinit();
    server.current_time_ns = sim.now_ns;
    var client = try Connection(16).connect(.{ .insecure_skip_server_verification = true }, io);
    defer client.deinit();
    client.current_time_ns = sim.now_ns;
    try runUntilClientHasAppKeys(&sim, &client, &server, io);
    try testing.expect(!client.handshake_confirmed);
    var buf: [1500]u8 = undefined;
    while (client.send(&buf, sim.now_ns) != 0) {} // the Finished is lost

    try client.close(7, true, "");
    var long: usize = 0;
    var short: usize = 0;
    while (true) {
        const n = client.send(&buf, sim.now_ns);
        if (n == 0) break;
        if (buf[0] & 0x80 != 0) long += 1 else short += 1;
        server.receive(buf[0..n], CLIENT_ADDR, sim.now_ns, 0, io) catch {};
    }
    try testing.expectEqual(@as(usize, 1), long);
    try testing.expectEqual(@as(usize, 1), short);
    // The server reads the Handshake packet: APPLICATION_ERROR.
    try testing.expectEqual(@as(?u62, 0x0c), closeCode(&server));
}

test "close: a client that closes before its Finished has left still ends the server's handshake" {
    const io = std.testing.io;
    var sim = NetSim.init(.{ .delay_ns = 25_000_000, .seed = 94 });
    var server = try Connection(16).accept(.{}, io);
    defer server.deinit();
    server.current_time_ns = sim.now_ns;
    var client = try Connection(16).connect(.{ .insecure_skip_server_verification = true }, io);
    defer client.deinit();
    client.current_time_ns = sim.now_ns;
    try runUntilClientHasAppKeys(&sim, &client, &server, io);
    try testing.expect(client.sendQueueLen() > 0);

    try client.close(7, true, "");
    var buf: [1500]u8 = undefined;
    var datagrams: usize = 0;
    while (true) : (datagrams += 1) {
        const n = client.send(&buf, sim.now_ns);
        if (n == 0) break;
        server.receive(buf[0..n], CLIENT_ADDR, sim.now_ns, 0, io) catch {};
    }
    try testing.expectEqual(@as(usize, 2), datagrams);
    try testing.expectEqual(@as(?u62, 0x0c), closeCode(&server));
}

test "close: an application that waits for its streams loses no data" {
    const io = std.testing.io;
    for ([_]f64{ 0, 0.2 }) |loss| for (0..20) |seed| {
        errdefer std.debug.print("loss {d}, seed {d}\n", .{ loss, seed });
        var sim = NetSim.init(.{ .delay_ns = 25_000_000, .seed = 700 + seed });
        var server = try Connection(16).accept(.{}, io);
        defer server.deinit();
        server.current_time_ns = sim.now_ns;
        var client = try Connection(16).connect(.{ .insecure_skip_server_verification = true }, io);
        defer client.deinit();
        client.current_time_ns = sim.now_ns;
        try testing.expect(try sim.runPairHandshake(&client, &server, io));
        try sim.runPairIdle(&client, &server, io);

        const Prng = std.Random.DefaultPrng;
        var prng = Prng.init(seed);
        const message: [1000]u8 = @splat('m');
        for (0..8) |_| try client.streamSend(2, &message, false);
        try client.streamSend(2, "", true); // one-way stream, ends with the FIN
        for (0..2) |_| try client.streamSend(0, &message, false); // stays open

        const now = &sim.now_ns;
        var got = [2]usize{ 0, 0 };
        var closed = false;
        var out: [1500]u8 = undefined;
        for (0..2000) |_| {
            if (!closed) {
                const waiting = for ([_]u62{ 0, 2 }) |id| {
                    if (client.streams.get(id)) |st| if (st.hasUnacked()) break true;
                } else false;
                if (!waiting) {
                    try client.close(0, true, "");
                    closed = true;
                }
            }
            while (true) {
                const n = client.send(&out, now.*);
                if (n == 0) break;
                if (closed or prng.random().float(f64) >= loss)
                    try server.receive(out[0..n], CLIENT_ADDR, now.*, 0, io);
            }
            for ([_]u62{ 0, 2 }, &got) |id, *n| n.* += server.streamRecv(id, &out);
            while (true) {
                const n = server.send(&out, now.*);
                if (n == 0) break;
                if (prng.random().float(f64) >= loss)
                    try client.receive(out[0..n], SERVER_ADDR, now.*, 0, io);
            }
            if (server.isClosed()) break;
            now.* += 5_000_000;
            client.tick(now.*);
            server.tick(now.*);
        }
        try testing.expect(closed);
        try testing.expect(server.isDraining());
        for ([_]u62{ 0, 2 }, &got) |id, *n| {
            while (true) {
                const more = server.streamRecv(id, &out);
                if (more == 0) break;
                n.* += more;
            }
        }
        try testing.expectEqual([2]usize{ 2000, 8000 }, got);
        try testing.expect(server.streamFinished(2));
    };
}

test "close: the peer learns of a close() after a quiet time, whether tick() or send() is called first" {
    const io = std.testing.io;
    for ([_]i64{ 10, 100, 1000, 5000 }) |quiet_ms| for ([_]bool{ false, true }) |tick_first| {
        errdefer std.debug.print("quiet {d} ms, tick first {}\n", .{ quiet_ms, tick_first });
        var sim = NetSim.init(.{ .delay_ns = 25_000_000, .seed = 95 });
        var server = try Connection(16).accept(.{}, io);
        defer server.deinit();
        server.current_time_ns = sim.now_ns;
        var client = try Connection(16).connect(.{ .insecure_skip_server_verification = true }, io);
        defer client.deinit();
        client.current_time_ns = sim.now_ns;
        try testing.expect(try sim.runPairHandshake(&client, &server, io));
        try sim.runPairIdle(&client, &server, io);
        var buf: [1500]u8 = undefined;
        client.tick(sim.now_ns);
        while (client.send(&buf, sim.now_ns) > 0) {}

        const now = sim.now_ns + quiet_ms * 1_000_000;
        try client.close(7, true, "bye");
        if (tick_first) client.tick(now);
        var sent: usize = 0;
        while (true) : (sent += 1) {
            const n = client.send(&buf, now);
            if (n == 0) break;
            try server.receive(buf[0..n], CLIENT_ADDR, now, 0, io);
        }
        try testing.expectEqual(@as(usize, 1), sent);
        try testing.expectEqual(@as(?u62, 7), closeCode(&server));
        try testing.expect(server.isDraining());
    };
}

test "close: a reason longer than the frame buffer is truncated" {
    const io = std.testing.io;
    var server = try Connection(16).accept(.{}, io);
    defer server.deinit();
    var client: TestClient = undefined;
    try serverInHandshake(&server, &client, io);

    const reason: [500]u8 = @splat('x');
    try server.close(7, false, &reason);
    _ = try drainToClient(&server, &client);
    try testing.expect(client.received_close);
    try testing.expectEqual(@as(u62, 7), client.close_error_code);
}

test "close: before a Handshake packet, the reason goes only in the Handshake packet" {
    const io = std.testing.io;
    var server = try Connection(16).accept(.{}, io);
    defer server.deinit();
    var client: TestClient = undefined;
    try serverInHandshake(&server, &client, io);

    try server.close(7, false, "why");
    const sent = try drainToClient(&server, &client);
    try testing.expectEqual(Sent{ .initial = 1, .handshake = 1 }, sent);
    try testing.expectEqual(@as(?usize, 0), client.initial_close_reason_len);
}

test "close: the end of the handshake behind a CONNECTION_CLOSE in the same packet is ignored" {
    const io = std.testing.io;
    for ([_]bool{ false, true }) |to_server| for ([_]bool{ false, true }) |with_close| {
        errdefer std.debug.print("to server {}, with CONNECTION_CLOSE {}\n", .{ to_server, with_close });
        var server = try Connection(16).accept(.{}, io);
        defer server.deinit();
        server.current_time_ns = NOW;
        var client = try Connection(16).connect(.{ .insecure_skip_server_verification = true }, io);
        defer client.deinit();
        client.current_time_ns = NOW;
        var buf: [1500]u8 = undefined;
        while (true) {
            const n = client.send(&buf, NOW);
            if (n == 0) break;
            try server.receive(buf[0..n], CLIENT_ADDR, NOW, 0, io);
        }
        if (to_server) {
            while (true) {
                const n = server.send(&buf, NOW);
                if (n == 0) break;
                try client.receive(buf[0..n], SERVER_ADDR, NOW, 0, io);
            }
        } else {
            var hello: [1500]u8 = undefined;
            const len = frame.encodeFrame(&hello, .{ .crypto = .{ .offset = 0, .data = server.crypto_send_saved[0][0..server.crypto_send_saved_len[0]] } });
            const scid = server.ourScidBytes();
            @memcpy(client.peer_initial_scid[0..scid.len], scid);
            client.peer_initial_scid_len = @intCast(scid.len);
            client.peer_initial_scid_set = true;
            try client.processFrames(hello[0..len], 0, io);
        }
        // The last handshake message of the other end, as one Handshake packet.
        const from = if (to_server) &client else &server;
        const to = if (to_server) &server else &client;
        try testing.expectEqual(conn_mod.ConnState.handshake, to.hot.state);
        var plain: [4096]u8 = undefined;
        var len: usize = 0;
        if (with_close) len = frame.encodeFrame(&plain, .{ .connection_close = .{ .error_code = 0, .frame_type = 0, .reason = "", .is_app = false } });
        len += frame.encodeFrame(plain[len..], .{ .crypto = .{ .offset = 0, .data = from.crypto_send_saved[1][0..from.crypto_send_saved_len[1]] } });
        try to.processFrames(plain[0..len], 1, io);
        try testing.expectEqual(if (with_close) conn_mod.ConnState.draining else .established, to.hot.state);
    };
}

test "close: a truncated frame is FRAME_ENCODING_ERROR (0x07)" {
    try testing.expectEqual(@as(u62, 0x07), Connection(16).transportErrorCode(error.BufferTooShort));
}

test "close: a full send queue at handshake completion delays HANDSHAKE_DONE" {
    const io = std.testing.io;
    var server = try Connection(16).accept(.{}, io);
    defer server.deinit();
    var client: TestClient = undefined;
    try serverInHandshake(&server, &client, io);

    var buf: [1500]u8 = undefined;
    const n = client.buildHandshakeWithFinished(&buf);
    server.sq_tail = server.sq_head +% conn_mod.SEND_QUEUE_DEPTH;
    try server.receive(buf[0..n], CLIENT_ADDR, NOW, 0, io);
    try testing.expectEqual(conn_mod.ConnState.established, server.hot.state);
    try testing.expect(server.pending_handshake_done);

    // No timer is needed: send() queues it when the queue is empty.
    server.sq_tail = server.sq_head;
    try testing.expect(server.send(&buf, NOW) > 0);
    try testing.expect(!server.pending_handshake_done);
}

test "close: both ends closing send a bounded number of datagrams" {
    const io = std.testing.io;
    for ([_]bool{ false, true }) |confirmed| {
        var sim = NetSim.init(.{ .delay_ns = 25_000_000, .seed = 93 });
        var server = try Connection(16).accept(.{}, io);
        defer server.deinit();
        server.current_time_ns = sim.now_ns;
        var client = try Connection(16).connect(.{ .insecure_skip_server_verification = true }, io);
        defer client.deinit();
        client.current_time_ns = sim.now_ns;
        if (confirmed) {
            try testing.expect(try sim.runPairHandshake(&client, &server, io));
            try sim.runPairIdle(&client, &server, io);
        } else {
            try runUntilClientHasAppKeys(&sim, &client, &server, io);
        }
        try testing.expectEqual(confirmed, client.handshake_confirmed);
        var buf: [1500]u8 = undefined;
        while (client.send(&buf, sim.now_ns) != 0) {}
        while (server.send(&buf, sim.now_ns) != 0) {}

        try client.close(0, true, "");
        try server.close(0, true, "");
        var datagrams: usize = 0;
        var moved = true;
        while (moved and datagrams <= 32) {
            moved = false;
            var n = client.send(&buf, sim.now_ns);
            if (n != 0) {
                try server.receive(buf[0..n], CLIENT_ADDR, sim.now_ns, 0, io);
                datagrams += 1;
                moved = true;
            }
            n = server.send(&buf, sim.now_ns);
            if (n != 0) {
                try client.receive(buf[0..n], SERVER_ADDR, sim.now_ns, 0, io);
                datagrams += 1;
                moved = true;
            }
        }
        try testing.expect(datagrams <= 16);
    }
}
