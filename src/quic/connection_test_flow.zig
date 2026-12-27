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
    try testing.expect(s.conn.pending_max_data);
    try testing.expectEqual(@as(u64, 1200), s.conn.conn_flow.recv_max);
    try s.deliver(streamData(4, 0, DATA[0..700]));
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
