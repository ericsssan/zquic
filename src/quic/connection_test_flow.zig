//! Tests for flow control (RFC 9000 §4): the limits of the peer on what we send,
//! and our limits on what the peer sends.
const std = @import("std");
const testing = std.testing;
const conn_mod = @import("connection.zig");
const Connection = conn_mod.Connection;
const SocketAddr = conn_mod.SocketAddr;
const frame = @import("frame.zig");
const stream_mod = @import("stream.zig");
const transport_params = @import("transport_params.zig");
const tls = @import("tls.zig");
const TestClient = @import("test_harness.zig").TestClient;
const NetSim = @import("netsim.zig").NetSim;

const Conn = Connection(16);
const NOW: i64 = 1_000_000_000;
const ADDR: SocketAddr = .{ .v4 = .{ .addr = .{ 127, 0, 0, 1 }, .port = 12345 } };
const BUF = stream_mod.STREAM_BUF_SIZE;
const DATA: [1024]u8 = @splat('d');

const Limits = struct {
    max_data: u64 = 1 << 20,
    bidi_local: u64 = 1 << 18,
    bidi_remote: u64 = 1 << 18,
    uni: u64 = 1 << 18,
    streams_bidi: u64 = 32,
    streams_uni: u64 = 32,
};

/// A server after a handshake with a client that advertised `limits`.
const Server = struct {
    conn: Conn,
    client: TestClient,

    fn create(config: conn_mod.Config, limits: Limits) !*Server {
        const io = testing.io;
        const s = try testing.allocator.create(Server);
        errdefer testing.allocator.destroy(s);
        s.conn = try Conn.accept(config, io);
        s.conn.current_time_ns = NOW;
        s.client = TestClient.init(s.conn.local_cid.bytes, io);
        const p = &s.client.tls.our_transport_params;
        p.initial_max_data = limits.max_data;
        p.initial_max_stream_data_bidi_local = limits.bidi_local;
        p.initial_max_stream_data_bidi_remote = limits.bidi_remote;
        p.initial_max_stream_data_uni = limits.uni;
        p.initial_max_streams_bidi = limits.streams_bidi;
        p.initial_max_streams_uni = limits.streams_uni;

        var buf: [1500]u8 = undefined;
        var len = s.client.buildInitialWithClientHello(&buf);
        try s.conn.receive(buf[0..len], ADDR, NOW, 0, io);
        var out: [1500]u8 = undefined;
        const n = s.conn.send(&out, NOW);
        try s.client.processServerDatagram(out[0..n]);
        len = s.client.buildHandshakeWithFinished(&buf);
        try s.conn.receive(buf[0..len], ADDR, NOW, 0, io);
        try testing.expect(s.conn.isEstablished());
        return s;
    }

    fn destroy(s: *Server) void {
        s.conn.deinit();
        testing.allocator.destroy(s);
    }

    /// A 1-RTT frame from the client.
    fn deliver(s: *Server, f: frame.Frame) !void {
        var buf: [1400]u8 = undefined;
        var len = frame.encodeFrame(&buf, f);
        while (len < 8) len += frame.encodeFrame(buf[len..], .{ .padding = 1 });
        try s.conn.processFrames(buf[0..len], 2, null);
    }

    /// The stream takes exactly `n` more bytes.
    fn expectRoom(s: *Server, id: u62, n: usize) !void {
        try testing.expectEqual(@as(u64, n), s.conn.streamSendCredit(id));
        try testing.expectError(error.StreamNotWritable, s.conn.streamSend(id, DATA[0 .. n + 1], false));
        if (n > 0) try s.conn.streamSend(id, DATA[0..n], false);
        try testing.expectEqual(@as(u64, 0), s.conn.streamSendCredit(id));
    }
};

fn streamData(id: u62, offset: u62, data: []const u8) frame.Frame {
    return .{ .stream = .{ .stream_id = id, .offset = offset, .fin = false, .data = data } };
}

test "flow control send: each kind of stream has the peer's limit for it" {
    const s = try Server.create(.{}, .{ .bidi_local = 100, .bidi_remote = 200, .uni = 300 });
    defer s.destroy();
    try s.deliver(streamData(0, 0, "request"));
    try s.expectRoom(0, 100); // opened by the client
    try s.expectRoom(1, 200); // opened by us
    try s.expectRoom(3, 300);
}

test "flow control send: MAX_STREAM_DATA raises the limit of a stream and never lowers it" {
    const s = try Server.create(.{}, .{ .bidi_local = 100, .bidi_remote = 100, .uni = 100 });
    defer s.destroy();
    try s.deliver(streamData(0, 0, "request"));
    for ([_]u62{ 0, 1, 3 }) |id| {
        try s.expectRoom(id, 100);
        try s.deliver(.{ .max_stream_data = .{ .stream_id = id, .max_data = 150 } });
        try s.deliver(.{ .max_stream_data = .{ .stream_id = id, .max_data = 120 } });
        try s.expectRoom(id, 50);
    }
}

test "flow control send: MAX_STREAM_DATA before any data of the stream is kept" {
    const s = try Server.create(.{}, .{ .bidi_local = 100 });
    defer s.destroy();
    try s.deliver(.{ .max_stream_data = .{ .stream_id = 4, .max_data = 150 } });
    try s.deliver(streamData(4, 0, "request"));
    try s.expectRoom(4, 150);
}

test "flow control send: all streams share the limit of MAX_DATA" {
    const s = try Server.create(.{}, .{ .max_data = 600 });
    defer s.destroy();
    try s.deliver(streamData(0, 0, "request"));
    try s.conn.streamSend(0, DATA[0..400], false);
    try s.conn.streamSend(1, DATA[0..150], false);
    try s.expectRoom(3, 50);
    try testing.expectEqual(@as(u64, 0), s.conn.streamSendCredit(0));
    try testing.expectError(error.StreamNotWritable, s.conn.streamSend(0, "x", false));
    // A FIN alone takes no credit.
    try s.conn.streamSend(0, &.{}, true);

    try s.deliver(.{ .max_data = 700 });
    try s.deliver(.{ .max_data = 650 });
    try s.expectRoom(1, 100);
}

test "flow control send: a retransmission is not counted again" {
    const s = try Server.create(.{}, .{ .max_data = 600 });
    defer s.destroy();
    try s.conn.streamSend(1, DATA[0..400], false);
    var out: [1500]u8 = undefined;
    while (s.conn.send(&out, NOW) > 0) {}
    const queued = s.conn.sq_tail;
    s.conn.tick(NOW + 5_000_000_000);
    try testing.expect(s.conn.sq_tail != queued);
    try testing.expectEqual(@as(u64, 400), s.conn.conn_flow.send_total);
    try testing.expectEqual(@as(u64, 200), s.conn.streamSendCredit(1));
}

test "flow control send: a blocked connection or stream is reported once" {
    const s = try Server.create(.{}, .{ .max_data = 100, .bidi_remote = 200 });
    defer s.destroy();
    for ([_]usize{ 300, 150 }) |len| { // over the stream limit, then only over MAX_DATA
        const queued = s.conn.sq_tail;
        for (0..2) |_| try testing.expectError(error.StreamNotWritable, s.conn.streamSend(1, DATA[0..len], false));
        try testing.expectEqual(queued +% 1, s.conn.sq_tail);
    }
}

test "flow control send: we open no more streams than the peer allows" {
    const s = try Server.create(.{}, .{ .streams_bidi = 1, .streams_uni = 1 });
    defer s.destroy();
    for ([_]u62{ 1, 3 }) |id| {
        try s.conn.streamSend(id, "a", false);
        try testing.expectError(error.TooManyStreams, s.conn.streamSend(id + 4, "a", false));
    }
    try testing.expectEqual(@as(usize, 2), s.conn.streams.count);
    try s.deliver(.{ .max_streams_bidi = 2 });
    try s.deliver(.{ .max_streams_uni = 2 });
    try s.conn.streamSend(5, "a", false);
    try s.conn.streamSend(7, "a", false);
}

test "stream receive: the peer sends on a bidirectional stream we opened" {
    const s = try Server.create(.{}, .{});
    defer s.destroy();
    try s.conn.streamSend(1, "request", false);
    while (s.conn.pollEvent()) |_| {}
    try s.deliver(.{ .stream = .{ .stream_id = 1, .offset = 0, .fin = true, .data = "reply" } });
    try testing.expectEqual(@as(u62, 1), s.conn.pollEvent().?.stream_data.stream_id);
    try testing.expect(s.conn.streamFinished(1));
    var out: [16]u8 = undefined;
    try testing.expectEqualStrings("reply", out[0..s.conn.streamRecv(1, &out)]);
    try testing.expect(s.conn.isEstablished());
}

test "stream receive: opening a stream opens those with lower numbers" {
    const s = try Server.create(.{}, .{});
    defer s.destroy();
    try s.conn.streamSend(13, "a", false);
    try s.deliver(streamData(1, 0, "data"));
    try s.deliver(.{ .max_stream_data = .{ .stream_id = 5, .max_data = 1 << 19 } });
    try testing.expectEqual(@as(u64, 1 << 19), s.conn.streamSendCredit(5));
    try s.deliver(.{ .reset_stream = .{ .stream_id = 9, .error_code = 0, .final_size = 10 } });
    try testing.expectEqual(@as(u64, 14), s.conn.conn_flow.recv_total);
    // Streams 1, 5, 9 and 13.
    try testing.expectEqual(@as(usize, 4), s.conn.streams.count);
    try testing.expectError(error.StreamStateError, s.deliver(streamData(17, 0, "data")));
}

test "stream receive: data for a stream we have not opened is refused" {
    // Server-initiated bidirectional and unidirectional streams, with and without
    // another stream of ours open.
    for ([_]u62{ 1, 5, 3, 7 }) |id| {
        for ([_]?u62{ null, 1, 3 }) |open| {
            const s = try Server.create(.{}, .{});
            defer s.destroy();
            if (open) |o| try s.conn.streamSend(o, "a", false);
            // A bidirectional stream takes data once we have opened it.
            if (open == id and id & 2 == 0) continue;
            try testing.expectError(error.StreamStateError, s.deliver(streamData(id, 0, "data")));
        }
    }
}

test "stream receive: a full table delays data for a stream of ours" {
    const s = try Server.create(.{}, .{});
    defer s.destroy();
    for (0..16) |i| try s.conn.streamSend(@intCast(65 - 4 * i), "a", false);
    try s.deliver(streamData(1, 0, "data")); // not recorded, and no error
    try testing.expect(s.conn.streams.get(1) == null);
    try testing.expectEqual(@as(u64, 0), s.conn.conn_flow.recv_total);
    try testing.expect(s.conn.isEstablished());
}

test "flow control receive: the advertised MAX_DATA covers all streams" {
    const s = try Server.create(.{ .initial_max_data = 600 }, .{});
    defer s.destroy();
    try testing.expectEqual(@as(u64, 600), s.client.tls.peerTransportParams().initial_max_data);
    try s.deliver(streamData(0, 0, DATA[0..400]));
    try s.deliver(streamData(0, 0, DATA[0..400])); // counted once
    try s.deliver(streamData(2, 0, DATA[0..40]));
    try testing.expectError(error.FlowControlViolation, s.deliver(streamData(4, 0, DATA[0..161])));
}

test "flow control receive: a larger window follows in MAX_DATA" {
    const s = try Server.create(.{ .initial_max_data = 600 }, .{});
    defer s.destroy();
    try s.deliver(streamData(0, 0, DATA[0..450]));
    var out: [450]u8 = undefined;
    try testing.expectEqual(@as(usize, 450), s.conn.streamRecv(0, &out));
    try testing.expectEqual(@as(u64, 1050), s.conn.conn_flow.recv_max);
    try s.deliver(streamData(4, 0, DATA[0..600]));
}

test "flow control receive: a stream beyond its window closes the connection" {
    for ([_]u62{ 0, 2 }) |id| {
        const s = try Server.create(.{}, .{});
        defer s.destroy();
        try testing.expectError(error.FlowControlViolation, s.deliver(streamData(id, BUF, "x")));
        try testing.expectError(error.FlowControlViolation, s.deliver(.{ .reset_stream = .{
            .stream_id = id + 4,
            .error_code = 0,
            .final_size = BUF + 1,
        } }));
    }
}

test "flow control: 0-RTT data keeps to the limits of the earlier session" {
    var conn = try Conn.connect(.{
        .insecure_skip_server_verification = true,
        .session_ticket = .{
            .identity = @splat(1),
            .identity_len = 16,
            .psk = @splat(2),
            .age_add = 0,
            .cipher = .aes_128_gcm,
            .received_ns = 0,
            .max_streams_bidi = 1,
            .max_streams_uni = 1,
            .max_data = 600,
            .max_stream_data_bidi_remote = 500,
            .max_stream_data_uni = 400,
        },
    }, testing.io);
    defer conn.deinit();
    try testing.expect(conn.zero_rtt_keys != null);
    try testing.expectError(error.StreamNotWritable, conn.streamSend(0, DATA[0..501], false));
    try testing.expectError(error.StreamNotWritable, conn.streamSend(2, DATA[0..401], false));
    try conn.streamSend(0, DATA[0..500], false);
    try testing.expectError(error.StreamNotWritable, conn.streamSend(2, DATA[0..101], false));
    try conn.streamSend(2, DATA[0..100], false);
    try testing.expectError(error.TooManyStreams, conn.streamSend(4, "a", false));
}

/// Send `total` bytes on stream 0 as far as the credit goes, reading them at the
/// other end, until all have arrived.
fn transfer(sim: *NetSim, client: *Conn, server: *Conn, from_client: bool, total: usize) !void {
    const sender = if (from_client) client else server;
    const receiver = if (from_client) server else client;
    var sent: usize = 0;
    var received: usize = 0;
    var out: [1024]u8 = undefined;
    for (0..100) |_| {
        const n: usize = @intCast(@min(sender.streamSendCredit(0), total - sent, DATA.len));
        if (n > 0) {
            try sender.streamSend(0, DATA[0..n], sent + n == total);
            sent += n;
        }
        try sim.runPairIdle(client, server, testing.io);
        while (true) {
            const got = receiver.streamRecv(0, &out);
            if (got == 0) break;
            received += got;
        }
        try testing.expect(!client.isClosed() and !server.isClosed());
        if (received == total) return;
    }
    return error.Stalled;
}

test "stream receive: both sides send on a server-initiated bidirectional stream" {
    const io = testing.io;
    var sim = NetSim.init(.{ .delay_ns = 25_000_000, .seed = 1680 });
    const server = try testing.allocator.create(Conn);
    defer testing.allocator.destroy(server);
    server.* = try Conn.accept(.{}, io);
    defer server.deinit();
    server.current_time_ns = sim.now_ns;
    const client = try testing.allocator.create(Conn);
    defer testing.allocator.destroy(client);
    client.* = try Conn.connect(.{ .insecure_skip_server_verification = true }, io);
    defer client.deinit();
    client.current_time_ns = sim.now_ns;
    try testing.expect(try sim.runPairHandshake(client, server, io));
    try sim.runPairIdle(client, server, io);

    var out: [16]u8 = undefined;
    try server.streamSend(1, "request", true);
    try sim.runPairIdle(client, server, io);
    try testing.expectEqualStrings("request", out[0..client.streamRecv(1, &out)]);
    try client.streamSend(1, "reply", true);
    try sim.runPairIdle(client, server, io);
    try testing.expectEqualStrings("reply", out[0..server.streamRecv(1, &out)]);
    try testing.expect(server.streamFinished(1));
    try testing.expect(server.isEstablished() and client.isEstablished());
}

test "flow control: transfers larger than MAX_DATA complete in both directions" {
    const io = testing.io;
    var sim = NetSim.init(.{ .delay_ns = 1_000_000, .seed = 41 });
    var server = try Conn.accept(.{ .initial_max_data = 600 }, io);
    defer server.deinit();
    server.current_time_ns = sim.now_ns;
    var client = try Conn.connect(.{ .insecure_skip_server_verification = true, .initial_max_data = 600 }, io);
    defer client.deinit();
    client.current_time_ns = sim.now_ns;
    try testing.expect(try sim.runPairHandshake(&client, &server, io));
    try sim.runPairIdle(&client, &server, io);

    try testing.expectError(error.StreamNotWritable, client.streamSend(0, DATA[0..601], false));
    try transfer(&sim, &client, &server, true, 1500);
    // The stream of the request is done in that direction; answer on it.
    try testing.expectError(error.StreamNotWritable, server.streamSend(0, DATA[0..601], false));
    try transfer(&sim, &client, &server, false, 4000);
}

/// A client and a server Connection after their handshake.
const Pair = struct {
    sim: NetSim,
    client: Conn,
    server: Conn,

    fn create(seed: u64) !*Pair {
        const io = testing.io;
        const p = try testing.allocator.create(Pair);
        errdefer testing.allocator.destroy(p);
        p.sim = NetSim.init(.{ .delay_ns = 25_000_000, .seed = seed });
        p.server = try Conn.accept(.{}, io);
        errdefer p.server.deinit();
        p.server.current_time_ns = p.sim.now_ns;
        p.client = try Conn.connect(.{ .insecure_skip_server_verification = true }, io);
        errdefer p.client.deinit();
        p.client.current_time_ns = p.sim.now_ns;
        try testing.expect(try p.sim.runPairHandshake(&p.client, &p.server, io));
        try p.sim.runPairIdle(&p.client, &p.server, io);
        return p;
    }

    fn destroy(p: *Pair) void {
        p.client.deinit();
        p.server.deinit();
        testing.allocator.destroy(p);
    }

    /// Send `len` times `byte` on stream 0 and receive it through `rx`.
    fn transfer(p: *Pair, rx: []u8, byte: u8, len: usize) !void {
        var data: [1024]u8 = undefined;
        @memset(data[0..len], byte);
        try p.client.streamSend(0, data[0..len], false);
        var datagrams: usize = 0;
        while (true) : (datagrams += 1) {
            const n = p.client.send(rx, p.sim.now_ns);
            if (n == 0) break;
            try p.server.receive(rx[0..n], ADDR, p.sim.now_ns, 0, testing.io);
        }
        try testing.expect(datagrams > 0);
    }

    fn expectRead(p: *Pair, expected: []const u8) !void {
        var out: [4096]u8 = undefined;
        const n = p.server.streamRecv(0, &out);
        try testing.expectEqualSlices(u8, expected, out[0..n]);
    }
};

test "receive buffer: the caller can overwrite it before streamRecv" {
    const p = try Pair.create(9100);
    defer p.destroy();
    var rx: [1500]u8 = undefined;
    try p.transfer(&rx, 'a', 1000);
    @memset(&rx, 0);
    try p.expectRead(&@as([1000]u8, @splat('a')));
}

test "receive buffer: two datagrams received into one buffer" {
    const p = try Pair.create(9101);
    defer p.destroy();
    var rx: [1500]u8 = undefined;
    try p.transfer(&rx, 'a', 1000);
    try p.transfer(&rx, 'b', 1000);
    try p.expectRead(&(@as([1000]u8, @splat('a')) ++ @as([1000]u8, @splat('b'))));
}

test "receive buffer: two connections share one buffer" {
    const a = try Pair.create(9102);
    defer a.destroy();
    const b = try Pair.create(9103);
    defer b.destroy();
    var rx: [1500]u8 = undefined;
    try a.transfer(&rx, 'a', 1000);
    try b.transfer(&rx, 'b', 1000);
    try a.expectRead(&@as([1000]u8, @splat('a')));
    try b.expectRead(&@as([1000]u8, @splat('b')));
}

// -- Limits the peer leaves out (RFC 9000 §18.2) -----------------------------

test "flow control send: a limit the peer leaves out is 0 until a frame raises it" {
    const s = try Server.create(.{}, .{ .max_data = 0, .bidi_local = 0, .bidi_remote = 0, .uni = 0, .streams_bidi = 0, .streams_uni = 0 });
    defer s.destroy();
    try s.deliver(streamData(0, 0, "request"));
    try s.expectRoom(0, 0);
    try testing.expectEqual(@as(u64, 0), s.conn.streamSendCredit(1));
    try testing.expectError(error.TooManyStreams, s.conn.streamSend(1, "x", false));
    try testing.expectEqual(@as(u64, 0), s.conn.streamSendCredit(3));
    try testing.expectError(error.TooManyStreams, s.conn.streamSend(3, "x", false));

    try s.deliver(.{ .max_data = 100 });
    try s.deliver(.{ .max_stream_data = .{ .stream_id = 0, .max_data = 40 } });
    try s.expectRoom(0, 40);
    try s.deliver(.{ .max_streams_bidi = 1 });
    try s.deliver(.{ .max_streams_uni = 1 });
    for ([_]u62{ 1, 3 }) |id| {
        try testing.expectError(error.StreamNotWritable, s.conn.streamSend(id, "x", false));
        try s.deliver(.{ .max_stream_data = .{ .stream_id = id, .max_data = 30 } });
        try s.expectRoom(id, 30);
    }
}

test "flow control send: no credit for a stream past the peer's stream limit" {
    const s = try Server.create(.{}, .{ .streams_bidi = 1, .streams_uni = 2 });
    defer s.destroy();
    try testing.expect(s.conn.streamSendCredit(1) > 0);
    try testing.expectEqual(@as(u64, 0), s.conn.streamSendCredit(5));
    try testing.expect(s.conn.streamSendCredit(7) > 0);
    try testing.expectEqual(@as(u64, 0), s.conn.streamSendCredit(11));
    try testing.expectError(error.TooManyStreams, s.conn.streamSend(5, "x", false));
    try testing.expectError(error.TooManyStreams, s.conn.streamSend(11, "x", false));
}

test "flow control send: no credit for a new stream while the stream table is full" {
    const s = try Server.create(.{}, .{});
    defer s.destroy();
    for (0..16) |i| try s.conn.streamSend(@intCast(i * 4 + 1), "x", false);
    try testing.expectEqual(@as(u64, 0), s.conn.streamSendCredit(3));
    try testing.expectError(error.TooManyStreams, s.conn.streamSend(3, "x", false));
    try testing.expect(s.conn.streamSendCredit(1) > 0);
}

// -- Our limits on each stream -----------------------------------------------

test "flow control receive: the configured stream window is advertised and enforced" {
    const s = try Server.create(.{ .initial_max_stream_data = 100 }, .{});
    defer s.destroy();
    const params = s.client.tls.peerTransportParams();
    try testing.expectEqual(@as(u64, 100), params.initial_max_stream_data_bidi_local);
    try testing.expectEqual(@as(u64, 100), params.initial_max_stream_data_bidi_remote);
    try testing.expectEqual(@as(u64, 100), params.initial_max_stream_data_uni);
    // A stream the client opened, a unidirectional one and one of ours.
    try s.conn.streamSend(1, "request", false);
    for ([_]u62{ 0, 2, 1 }) |id| {
        try s.deliver(streamData(id, 0, DATA[0..100]));
        try testing.expectError(error.FlowControlViolation, s.deliver(streamData(id, 100, "x")));
    }
}

test "flow control receive: the stream window slides as the data is read" {
    const s = try Server.create(.{ .initial_max_stream_data = 100 }, .{});
    defer s.destroy();
    var out: [100]u8 = undefined;
    try s.deliver(streamData(0, 0, DATA[0..100]));
    // A small read raises no limit, so none past the advertised one is taken.
    try testing.expectEqual(@as(usize, 10), s.conn.streamRecv(0, out[0..10]));
    try testing.expectError(error.FlowControlViolation, s.deliver(streamData(0, 100, "x")));
    try testing.expectEqual(@as(usize, 90), s.conn.streamRecv(0, &out));
    try s.deliver(streamData(0, 100, DATA[0..100]));
    try testing.expectError(error.FlowControlViolation, s.deliver(streamData(0, 200, "x")));
}

test "flow control receive: a RESET_STREAM past the stream window is FLOW_CONTROL_ERROR" {
    const s = try Server.create(.{ .initial_max_stream_data = 100 }, .{});
    defer s.destroy();
    try s.deliver(.{ .reset_stream = .{ .stream_id = 0, .error_code = 0, .final_size = 100 } });
    try testing.expectError(error.FlowControlViolation, s.deliver(.{
        .reset_stream = .{ .stream_id = 4, .error_code = 0, .final_size = 101 },
    }));
}

// -- Our limit on the connection ---------------------------------------------

test "flow control receive: MAX_DATA follows the data read" {
    const s = try Server.create(.{ .initial_max_data = 1000 }, .{});
    defer s.destroy();
    var out: [1000]u8 = undefined;
    try s.deliver(streamData(0, 0, DATA[0..1000]));
    try testing.expectEqual(@as(u64, 1000), s.conn.conn_flow.recv_max);
    try testing.expectError(error.FlowControlViolation, s.deliver(streamData(4, 0, "x")));

    try testing.expectEqual(@as(usize, 249), s.conn.streamRecv(0, out[0..249]));
    try testing.expectEqual(@as(u64, 1000), s.conn.conn_flow.recv_max);
    try testing.expectEqual(@as(usize, 1), s.conn.streamRecv(0, out[0..1]));
    try testing.expectEqual(@as(u64, 1250), s.conn.conn_flow.recv_max);
    // streamRecv queued the MAX_DATA itself.
    try testing.expect(!s.conn.pending_max_data);
    try s.deliver(streamData(4, 0, DATA[0..250]));
    try testing.expectError(error.FlowControlViolation, s.deliver(streamData(4, 250, "x")));
}

test "flow control receive: data read through streams.get() raises MAX_DATA" {
    const s = try Server.create(.{ .initial_max_data = 1000 }, .{});
    defer s.destroy();
    try s.deliver(streamData(0, 0, DATA[0..1000]));
    const st = s.conn.streams.get(0).?;
    st.flushInline();
    st.consumeRecv(600);
    s.conn.tick(NOW);
    try testing.expectEqual(@as(u64, 1600), s.conn.conn_flow.recv_max);
}

test "flow control receive: send() carries the credit for data read after receive()" {
    const cases = [_]struct { config: conn_mod.Config, pointer: bool }{
        .{ .config = .{ .initial_max_stream_data = 1000 }, .pointer = false },
        .{ .config = .{ .initial_max_stream_data = 1000 }, .pointer = true },
        .{ .config = .{ .initial_max_data = 1000 }, .pointer = true },
    };
    for (cases) |c| {
        const s = try Server.create(c.config, .{});
        defer s.destroy();
        var out: [1500]u8 = undefined;
        try s.deliver(streamData(0, 0, DATA[0..1000]));
        s.conn.tick(NOW);
        while (s.conn.send(&out, NOW) > 0) {}

        if (c.pointer) {
            const st = s.conn.streams.get(0).?;
            st.flushInline();
            st.consumeRecv(1000);
        } else {
            var data: [1000]u8 = undefined;
            try testing.expectEqual(@as(usize, 1000), s.conn.streamRecv(0, &data));
        }
        try testing.expect(s.conn.send(&out, NOW) > 0);
        try testing.expectEqual(@as(usize, 0), s.conn.send(&out, NOW));
    }
}

test "flow control receive: a reset stream gives back its whole final size" {
    const s = try Server.create(.{ .initial_max_data = 1000 }, .{});
    defer s.destroy();
    try s.deliver(streamData(2, 0, DATA[0..400]));
    try s.deliver(.{ .reset_stream = .{ .stream_id = 2, .error_code = 0, .final_size = 1000 } });
    try testing.expectEqual(@as(u64, 2000), s.conn.conn_flow.recv_max);
    // The unread data is read afterwards, and counted once.
    var out: [400]u8 = undefined;
    try testing.expectEqual(@as(usize, 400), s.conn.streamRecv(2, &out));
    try testing.expectEqual(@as(u64, 2000), s.conn.conn_flow.recv_max);
}

test "flow control receive: resetStream on a receive-only stream sends no RESET_STREAM" {
    const s = try Server.create(.{}, .{});
    defer s.destroy();
    try s.deliver(streamData(2, 0, "data"));
    const before = s.conn.hot.tx_pn[2];
    try s.conn.resetStream(2, 0);
    try testing.expectEqual(before, s.conn.hot.tx_pn[2]);
}

test "flow control: a reader slower than the sender gets all of it through small windows" {
    const io = testing.io;
    var sim = NetSim.init(.{ .delay_ns = 1_000_000, .seed = 77 });
    var server = try Conn.accept(.{ .initial_max_data = 3000, .initial_max_stream_data = 1000 }, io);
    defer server.deinit();
    server.current_time_ns = sim.now_ns;
    var client = try Conn.connect(.{ .insecure_skip_server_verification = true }, io);
    defer client.deinit();
    client.current_time_ns = sim.now_ns;
    try testing.expect(try sim.runPairHandshake(&client, &server, io));
    try sim.runPairIdle(&client, &server, io);

    const ids = [_]u62{ 0, 4, 8, 12, 16 };
    var sent: [ids.len]usize = @splat(0);
    var read: [ids.len]usize = @splat(0);
    var out: [300]u8 = undefined;
    for (0..2000) |_| {
        for (ids, 0..) |id, i| {
            const n: usize = @intCast(@min(client.streamSendCredit(id), 5000 - sent[i], DATA.len));
            if (n > 0) {
                client.streamSend(id, DATA[0..n], false) catch |err| switch (err) {
                    error.CongestionWindowFull, error.SendQueueFull, error.BufferFull => continue,
                    else => return err,
                };
                sent[i] += n;
            }
        }
        try sim.runPairIdle(&client, &server, io);
        var done = true;
        for (ids, 0..) |id, i| {
            read[i] += server.streamRecv(id, &out);
            if (read[i] < 5000) done = false;
        }
        try sim.runPairIdle(&client, &server, io);
        if (done) break;
    }
    for (read) |n| try testing.expectEqual(@as(usize, 5000), n);
    try testing.expect(server.isEstablished() and client.isEstablished());
}

// -- Frames that name a stream they cannot -----------------------------------

test "stream state: a unidirectional stream of the peer cannot be sent on" {
    const s = try Server.create(.{}, .{});
    defer s.destroy();
    for (0..2) |_| {
        try testing.expectEqual(@as(u64, 0), s.conn.streamSendCredit(2));
        try testing.expectError(error.StreamNotWritable, s.conn.streamSend(2, "x", false));
        // The second round has the stream open.
        try s.deliver(streamData(2, 0, "data"));
    }
}

fn aboutPeerData(id: u62) [2]frame.Frame {
    return .{
        .{ .reset_stream = .{ .stream_id = id, .error_code = 0, .final_size = 0 } },
        .{ .stream_data_blocked = .{ .stream_id = id, .max = 0 } },
    };
}

fn aboutOurData(id: u62) [2]frame.Frame {
    return .{
        .{ .max_stream_data = .{ .stream_id = id, .max_data = 1 } },
        .{ .stop_sending = .{ .stream_id = id, .error_code = 0 } },
    };
}

test "stream state: frames about data we send are STREAM_STATE_ERROR on a receive-only stream" {
    const s = try Server.create(.{}, .{});
    defer s.destroy();
    try s.deliver(streamData(2, 0, "data"));
    for (aboutOurData(2) ++ aboutOurData(6)) |f| try testing.expectError(error.StreamStateError, s.deliver(f));
}

test "stream state: frames about data the peer sends are STREAM_STATE_ERROR on a send-only stream" {
    const s = try Server.create(.{}, .{});
    defer s.destroy();
    try s.conn.streamSend(3, "data", false);
    for (aboutPeerData(3) ++ aboutPeerData(7)) |f| try testing.expectError(error.StreamStateError, s.deliver(f));
    try testing.expectError(error.StreamStateError, s.deliver(streamData(3, 0, "x")));
}

test "stream state: frames on a stream of ours that is not open are STREAM_STATE_ERROR" {
    const s = try Server.create(.{}, .{});
    defer s.destroy();
    for (aboutPeerData(1) ++ aboutOurData(1) ++ aboutOurData(3)) |f| {
        try testing.expectError(error.StreamStateError, s.deliver(f));
    }
    try testing.expectError(error.StreamStateError, s.deliver(streamData(1, 0, "x")));
}

test "stream state: a stream of ours below one we opened is open" {
    const s = try Server.create(.{}, .{});
    defer s.destroy();
    try s.conn.streamSend(5, "x", false);
    try s.conn.streamSend(7, "x", false);
    for (aboutOurData(1) ++ aboutOurData(3)) |f| try s.deliver(f);
    try testing.expect(s.conn.streams.get(1) != null);
    // STOP_SENDING ends a send-only stream, which frees it.
    try testing.expect(s.conn.streams.wasClosed(3));
}

test "stream state: frames past our stream limit are STREAM_LIMIT_ERROR" {
    const s = try Server.create(.{ .initial_max_streams_bidi = 1, .initial_max_streams_uni = 1 }, .{});
    defer s.destroy();
    for (aboutPeerData(4) ++ aboutOurData(4) ++ aboutPeerData(6)) |f| {
        try testing.expectError(error.StreamLimitError, s.deliver(f));
    }
}

test "stream state: frames that can precede a stream's data open it" {
    const s = try Server.create(.{}, .{});
    defer s.destroy();
    try s.deliver(.{ .stream_data_blocked = .{ .stream_id = 0, .max = 0 } });
    try s.deliver(.{ .max_stream_data = .{ .stream_id = 4, .max_data = 1 } });
    try s.deliver(.{ .stop_sending = .{ .stream_id = 8, .error_code = 0 } });
    try s.deliver(.{ .stream_data_blocked = .{ .stream_id = 2, .max = 0 } });
    for ([_]u62{ 0, 4, 2 }) |id| try testing.expect(s.conn.streams.get(id) != null);
    try testing.expectError(error.StreamNotWritable, s.conn.streamSend(8, "x", false));
}

test "stream state: STOP_SENDING and STREAM_DATA_BLOCKED are ignored when the table is full" {
    const s = try Server.create(.{}, .{});
    defer s.destroy();
    for (0..16) |i| try s.deliver(streamData(@intCast(i * 4), 0, "x"));
    while (s.conn.pollEvent()) |_| {}
    try s.deliver(.{ .stop_sending = .{ .stream_id = 64, .error_code = 0 } });
    try s.deliver(.{ .stream_data_blocked = .{ .stream_id = 68, .max = 0 } });
    try testing.expect(s.conn.pollEvent() == null);
    try testing.expectEqual(@as(usize, 16), s.conn.streams.count);
}

test "stream limit: a stream count above 2^60 is refused" {
    var buf: [16]u8 = undefined;
    const over = frame.MAX_STREAM_COUNT + 1;
    for ([_]frame.Frame{
        .{ .max_streams_bidi = over },
        .{ .max_streams_uni = over },
        .{ .streams_blocked_bidi = over },
        .{ .streams_blocked_uni = over },
    }) |f| {
        const n = frame.encodeFrame(&buf, f);
        try testing.expectError(error.InvalidFrame, frame.parseFrame(buf[0..n]));
    }
    var params: [1024]u8 = undefined;
    for ([_]transport_params.TransportParams{
        .{ .initial_max_streams_bidi = over },
        .{ .initial_max_streams_uni = over },
    }) |p| {
        const n = transport_params.encode(p, &params);
        try testing.expectError(error.InvalidParams, transport_params.decode(params[0..n]));
    }
}
