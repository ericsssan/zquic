//! Regression tests for transport-parameter authentication (issue #85):
//! RFC 9000 §7.3 (handshake connection IDs) and §18.2 (role-restricted
//! parameters). Every misbehaving peer here must be met with a
//! CONNECTION_CLOSE carrying TRANSPORT_PARAMETER_ERROR (0x08), not a
//! completed handshake.

const std = @import("std");
const testing = std.testing;
const conn_mod = @import("connection.zig");
const Connection = conn_mod.Connection;
const ConnState = conn_mod.ConnState;
const SocketAddr = conn_mod.SocketAddr;
const test_harness = @import("test_harness.zig");
const TestClient = test_harness.TestClient;
const netsim = @import("netsim.zig");
const NetSim = netsim.NetSim;
const transport_params = @import("transport_params.zig");
const ConnectionId = @import("connection_id.zig").ConnectionId;

const CLIENT_ADDR: SocketAddr = .{ .v4 = .{ .addr = .{ 127, 0, 0, 1 }, .port = 12345 } };
const NOW: i64 = 1_000_000_000;
const TRANSPORT_PARAMETER_ERROR: u62 = 0x08;

/// Drain `conn`'s events and return the error code of its connection_closed
/// event, or null if it never closed.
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

fn isClosing(conn: *const Connection(16)) bool {
    return conn.hot.state == .closing or conn.hot.state == .draining or conn.hot.state == .closed;
}

/// Run a Connection-pair handshake that the client is expected to abort, and
/// assert it closed with TRANSPORT_PARAMETER_ERROR without ever establishing.
fn expectClientRejects(client: *Connection(16), server: *Connection(16), sim: *NetSim, io: std.Io) !void {
    try testing.expect(!try sim.runPairHandshake(client, server, io));
    try testing.expect(client.hot.state != .established);
    try testing.expect(isClosing(client));
    try testing.expectEqual(@as(?u62, TRANSPORT_PARAMETER_ERROR), closeCode(client));
    // The server learns why: it receives the client's CONNECTION_CLOSE.
    try testing.expectEqual(@as(?u62, TRANSPORT_PARAMETER_ERROR), closeCode(server));
}

// ---------------------------------------------------------------------------
// Client authenticates the server's CIDs (RFC 9000 §7.3)
// ---------------------------------------------------------------------------

test "tpauth: client rejects a server whose original_destination_connection_id does not match" {
    const io = std.testing.io;
    var sim = NetSim.init(.{ .delay_ns = 25_000_000, .seed = 85 });
    var server = try Connection(16).accept(.{}, io);
    server.current_time_ns = sim.now_ns;
    var client = try Connection(16).connect(.{ .insecure_skip_server_verification = true }, io);
    client.current_time_ns = sim.now_ns;

    // Misbehaving server: echoes an ODCID that is not the DCID of the
    // client's first Initial (as an attacker altering CIDs would cause).
    server.original_dcid = @as([20]u8, @splat(0xEE));
    server.original_dcid_len = 8;

    try expectClientRejects(&client, &server, &sim, io);
}

test "tpauth: client rejects retry_source_connection_id when no Retry was sent" {
    const io = std.testing.io;
    var sim = NetSim.init(.{ .delay_ns = 25_000_000, .seed = 86 });
    var server = try Connection(16).accept(.{}, io);
    server.current_time_ns = sim.now_ns;
    var client = try Connection(16).connect(.{ .insecure_skip_server_verification = true }, io);
    client.current_time_ns = sim.now_ns;

    // Server echoes the correct ODCID but also claims a Retry happened.
    server.original_dcid = client.client_odcid;
    server.original_dcid_len = client.client_odcid_len;
    server.retry_scid = ConnectionId{ .bytes = .{ 1, 2, 3, 4, 5, 6, 7, 8 } };

    try expectClientRejects(&client, &server, &sim, io);
}

test "tpauth: honest Retry handshake still authenticates (ODCID + RSCID match)" {
    const io = std.testing.io;
    var sim = NetSim.init(.{ .delay_ns = 25_000_000, .seed = 87 });
    var server = try Connection(16).accept(.{
        .validate_addr = true,
        .token_secret = @as([32]u8, @splat(0x5A)),
    }, io);
    server.current_time_ns = sim.now_ns;
    var client = try Connection(16).connect(.{ .insecure_skip_server_verification = true }, io);
    client.current_time_ns = sim.now_ns;

    try testing.expect(try sim.runPairHandshake(&client, &server, io));
    try testing.expect(client.client_got_retry);
    try testing.expect(client.peer_tp_validated);
    try testing.expect(server.peer_tp_validated);
}

/// A client Connection that has "seen" a server Initial with SCID 0xA1.. and,
/// optionally, a Retry with SCID 0xB2..; the peer transport parameters are then
/// filled in by each case.
fn clientWithHandshakeCids(io: std.Io, got_retry: bool) !Connection(16) {
    var c = try Connection(16).connect(.{ .insecure_skip_server_verification = true }, io);
    const server_scid = @as([8]u8, @splat(0xA1));
    c.peer_initial_scid[0..8].* = server_scid;
    c.peer_initial_scid_len = 8;
    c.peer_initial_scid_set = true;
    if (got_retry) {
        c.client_retry_scid[0..18].* = @as([18]u8, @splat(0xB2));
        c.client_retry_scid_len = 18;
        c.client_got_retry = true;
    }
    return c;
}

fn honestServerParams(c: *const Connection(16)) transport_params.TransportParams {
    var p = transport_params.TransportParams{};
    p.initial_source_connection_id = @as([20]u8, @splat(0));
    p.initial_source_connection_id.?[0..8].* = @as([8]u8, @splat(0xA1));
    p.initial_source_connection_id_len = 8;
    p.original_destination_connection_id = c.client_odcid;
    p.original_destination_connection_id_len = c.client_odcid_len;
    if (c.client_got_retry) {
        p.retry_source_connection_id = c.client_retry_scid;
        p.retry_source_connection_id_len = c.client_retry_scid_len;
    }
    return p;
}

test "tpauth: client CID checks — every mismatch and absence is TRANSPORT_PARAMETER_ERROR" {
    const io = std.testing.io;
    const TPE = error.TransportParameterError;
    const Case = struct {
        retry: bool,
        mutate: *const fn (*transport_params.TransportParams) void,
    };
    const cases = [_]Case{
        // ISCID differs from the server Initial's SCID.
        .{ .retry = false, .mutate = struct {
            fn f(p: *transport_params.TransportParams) void {
                p.initial_source_connection_id.?[0] ^= 1;
            }
        }.f },
        // ISCID right bytes, wrong length.
        .{ .retry = false, .mutate = struct {
            fn f(p: *transport_params.TransportParams) void {
                p.initial_source_connection_id_len = 7;
            }
        }.f },
        // ISCID absent.
        .{ .retry = false, .mutate = struct {
            fn f(p: *transport_params.TransportParams) void {
                p.initial_source_connection_id = null;
            }
        }.f },
        // ODCID differs.
        .{ .retry = false, .mutate = struct {
            fn f(p: *transport_params.TransportParams) void {
                p.original_destination_connection_id.?[3] ^= 0x80;
            }
        }.f },
        // ODCID absent.
        .{ .retry = false, .mutate = struct {
            fn f(p: *transport_params.TransportParams) void {
                p.original_destination_connection_id = null;
            }
        }.f },
        // RSCID present without a Retry.
        .{ .retry = false, .mutate = struct {
            fn f(p: *transport_params.TransportParams) void {
                p.retry_source_connection_id = @as([20]u8, @splat(0xB2));
                p.retry_source_connection_id_len = 18;
            }
        }.f },
        // After a Retry: RSCID absent (e.g. an injected Retry the server never sent).
        .{ .retry = true, .mutate = struct {
            fn f(p: *transport_params.TransportParams) void {
                p.retry_source_connection_id = null;
            }
        }.f },
        // After a Retry: RSCID differs.
        .{ .retry = true, .mutate = struct {
            fn f(p: *transport_params.TransportParams) void {
                p.retry_source_connection_id.?[17] ^= 1;
            }
        }.f },
    };

    for (cases) |case| {
        var c = try clientWithHandshakeCids(io, case.retry);
        var p = honestServerParams(&c);
        c.tls_state.client.peer_transport_params = p;
        try c.validatePeerTransportParams(); // honest baseline passes
        case.mutate(&p);
        c.tls_state.client.peer_transport_params = p;
        try testing.expectError(TPE, c.validatePeerTransportParams());
    }
}

test "tpauth: reject a preferred_address connection ID that is empty or repeats the initial ID" {
    const io = std.testing.io;
    const Case = struct { initial_len: u8, cid: u8, cid_len: u8, ok: bool };
    const cases = [_]Case{
        .{ .initial_len = 8, .cid = 0xC3, .cid_len = 8, .ok = true },
        .{ .initial_len = 8, .cid = 0xA1, .cid_len = 9, .ok = true },
        .{ .initial_len = 8, .cid = 0xA1, .cid_len = 8, .ok = false },
        .{ .initial_len = 8, .cid = 0xC3, .cid_len = 0, .ok = false },
        .{ .initial_len = 0, .cid = 0xC3, .cid_len = 8, .ok = false },
    };
    for (cases) |case| {
        var c = try clientWithHandshakeCids(io, false);
        defer c.deinit();
        c.peer_initial_scid_len = @intCast(case.initial_len);
        var p = honestServerParams(&c);
        p.initial_source_connection_id_len = @intCast(case.initial_len);
        p.preferred_address = .{
            .ipv4_addr = .{ 10, 0, 0, 1 },
            .ipv4_port = 4433,
            .ipv6_addr = @splat(0),
            .ipv6_port = 0,
            .cid = @splat(case.cid),
            .cid_len = @intCast(case.cid_len),
            .reset_token = @splat(5),
        };
        c.tls_state.client.peer_transport_params = p;
        if (case.ok) {
            try c.validatePeerTransportParams();
        } else {
            try testing.expectError(error.TransportParameterError, c.validatePeerTransportParams());
        }
    }
}

test "tpauth: handshake error codes — TP errors are 0x08, missing extension is 0x16d" {
    const C = Connection(16);
    try testing.expectEqual(@as(u62, 0x08), C.handshakeErrorCode(error.TransportParameterError));
    try testing.expectEqual(@as(u62, 0x08), C.handshakeErrorCode(error.InvalidParams));
    try testing.expectEqual(@as(u62, 0x08), C.handshakeErrorCode(error.DuplicateParam));
    try testing.expectEqual(@as(u62, 0x100 + 109), C.handshakeErrorCode(error.MissingExtension));
    try testing.expectEqual(@as(u62, 0x100 + 10), C.handshakeErrorCode(error.UnexpectedMessage));
    try testing.expectEqual(@as(u62, 0x100 + 51), C.handshakeErrorCode(error.CertVerifyFailed));
}

// ---------------------------------------------------------------------------
// Server authenticates the client (RFC 9000 §7.3, §18.2)
// ---------------------------------------------------------------------------

/// Feed a TestClient's Initial (with whatever transport parameters the case set)
/// to a fresh server and assert the server closes with TRANSPORT_PARAMETER_ERROR
/// and never sends a ServerHello.
fn expectServerRejects(client: *TestClient, server: *Connection(16), io: std.Io) !void {
    var buf: [1500]u8 = undefined;
    const n = client.buildInitialWithClientHello(&buf);
    _ = server.receive(buf[0..n], CLIENT_ADDR, NOW, 0, io) catch {};
    try testing.expect(isClosing(server));
    try testing.expect(server.hs_keys == null); // no ServerHello was produced
    try testing.expectEqual(@as(?u62, TRANSPORT_PARAMETER_ERROR), closeCode(server));
}

test "tpauth: server rejects a client initial_source_connection_id that differs from its Initial SCID" {
    const io = std.testing.io;
    var server = try Connection(16).accept(.{}, io);
    server.current_time_ns = NOW;
    var client = TestClient.init(server.local_cid.bytes, io);
    client.tls.our_transport_params.initial_source_connection_id.?[0] ^= 0xFF;
    try expectServerRejects(&client, &server, io);
}

test "tpauth: server rejects a client that omits initial_source_connection_id" {
    const io = std.testing.io;
    var server = try Connection(16).accept(.{}, io);
    server.current_time_ns = NOW;
    var client = TestClient.init(server.local_cid.bytes, io);
    client.tls.our_transport_params.initial_source_connection_id = null;
    try expectServerRejects(&client, &server, io);
}

test "tpauth: server rejects a max_udp_payload_size below 1200" {
    const io = std.testing.io;
    var server = try Connection(16).accept(.{}, io);
    server.current_time_ns = NOW;
    var client = TestClient.init(server.local_cid.bytes, io);
    client.tls.our_transport_params.max_udp_payload_size = 1199;
    try expectServerRejects(&client, &server, io);
}

test "tpauth: server rejects server-only transport parameters from a client (RFC 9000 §18.2)" {
    const io = std.testing.io;
    const Mut = *const fn (*transport_params.TransportParams) void;
    const muts = [_]Mut{
        struct {
            fn f(p: *transport_params.TransportParams) void {
                p.original_destination_connection_id = @as([20]u8, @splat(1));
                p.original_destination_connection_id_len = 8;
            }
        }.f,
        struct {
            fn f(p: *transport_params.TransportParams) void {
                p.retry_source_connection_id = @as([20]u8, @splat(2));
                p.retry_source_connection_id_len = 8;
            }
        }.f,
        struct {
            fn f(p: *transport_params.TransportParams) void {
                p.stateless_reset_token = @as([16]u8, @splat(3));
            }
        }.f,
        struct {
            fn f(p: *transport_params.TransportParams) void {
                p.preferred_address = .{
                    .ipv4_addr = .{ 10, 0, 0, 1 },
                    .ipv4_port = 4433,
                    .ipv6_addr = @as([16]u8, @splat(0)),
                    .ipv6_port = 0,
                    .cid = @as([20]u8, @splat(4)),
                    .cid_len = 8,
                    .reset_token = @as([16]u8, @splat(5)),
                };
            }
        }.f,
    };
    for (muts) |mut| {
        var server = try Connection(16).accept(.{}, io);
        server.current_time_ns = NOW;
        var client = TestClient.init(server.local_cid.bytes, io);
        mut(&client.tls.our_transport_params);
        try expectServerRejects(&client, &server, io);
    }
}

test "tpauth: server accepts an honest client (baseline for the rejection cases)" {
    const io = std.testing.io;
    var server = try Connection(16).accept(.{}, io);
    server.current_time_ns = NOW;
    var client = TestClient.init(server.local_cid.bytes, io);
    var buf: [1500]u8 = undefined;
    const n = client.buildInitialWithClientHello(&buf);
    try server.receive(buf[0..n], CLIENT_ADDR, NOW, 0, io);
    try testing.expectEqual(ConnState.handshake, server.hot.state);
    try testing.expect(server.hs_keys != null);
    try testing.expect(server.peer_tp_validated);
}
