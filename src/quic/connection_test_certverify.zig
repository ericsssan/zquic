//! Regression tests for server certificate verification (issue #86): a zquic
//! client against a zquic server presenting certificates from the test PKI in
//! testdata/pki (see gen.sh). Every misbehaving server must be met with a
//! CONNECTION_CLOSE carrying the matching CRYPTO_ERROR, not a handshake.

const std = @import("std");
const testing = std.testing;
const conn_mod = @import("connection.zig");
const Connection = conn_mod.Connection;
const Config = conn_mod.Config;
const ConnState = conn_mod.ConnState;
const netsim = @import("netsim.zig");
const NetSim = netsim.NetSim;
const cert_verify = @import("cert_verify.zig");

const root_der = @embedFile("testdata/pki/root.der");
const inter_der = @embedFile("testdata/pki/inter.der");
const leaf_der = @embedFile("testdata/pki/leaf.der");
const leaf_scalar = @embedFile("testdata/pki/leaf.scalar");
const other_leaf_der = @embedFile("testdata/pki/other_leaf.der");
const other_leaf_scalar = @embedFile("testdata/pki/other_leaf.scalar");

const BAD_CERTIFICATE: u62 = 0x100 + 42;
const UNKNOWN_CA: u62 = 0x100 + 48;

/// Format DER certificates as a TLS 1.3 certificate_list (no extensions).
fn chainEntries(buf: []u8, ders: []const []const u8) []const u8 {
    var n: usize = 0;
    for (ders) |d| {
        buf[n] = @intCast(d.len >> 16);
        buf[n + 1] = @intCast((d.len >> 8) & 0xff);
        buf[n + 2] = @intCast(d.len & 0xff);
        @memcpy(buf[n + 3 ..][0..d.len], d);
        buf[n + 3 + d.len] = 0;
        buf[n + 4 + d.len] = 0;
        n += 5 + d.len;
    }
    return buf[0..n];
}

/// Trust store holding only the test root.
fn testTrustStore() !cert_verify.Bundle {
    var b: cert_verify.Bundle = .empty;
    errdefer b.deinit(testing.allocator);
    try cert_verify.addDerToBundle(&b, testing.allocator, root_der, std.Io.Clock.real.now(testing.io).toSeconds());
    return b;
}

fn serverConfig(chain: []const u8, leaf: []const u8, scalar: *const [32]u8) Config {
    return .{
        .cert_der = leaf,
        .cert_seed = scalar.*,
        .cert_key_algorithm = .p256,
        .cert_chain = chain,
    };
}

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

fn expectClientRejects(client: *Connection(16), server: *Connection(16), sim: *NetSim, code: u62) !void {
    try testing.expect(!try sim.runPairHandshake(client, server, testing.io));
    try testing.expect(client.hot.state != .established);
    try testing.expectEqual(@as(?u62, code), closeCode(client));
    // The server learns why from the client's CONNECTION_CLOSE.
    try testing.expectEqual(@as(?u62, code), closeCode(server));
}

test "certverify: a chain to the trusted root with a matching name is accepted (DNS and IP)" {
    var trust = try testTrustStore();
    defer trust.deinit(testing.allocator);
    var buf: [4096]u8 = undefined;
    const chain = chainEntries(&buf, &.{ leaf_der, inter_der });
    for ([_][]const u8{ "localhost", "LocalHost", "127.0.0.1", "::1" }, 0..) |name, i| {
        var sim = NetSim.init(.{ .delay_ns = 25_000_000, .seed = 860 + i });
        var server = try Connection(16).accept(serverConfig(chain, leaf_der, leaf_scalar), testing.io);
        server.current_time_ns = sim.now_ns;
        var client = try Connection(16).connect(.{ .server_name = name, .trust_store = &trust }, testing.io);
        client.current_time_ns = sim.now_ns;
        try testing.expect(try sim.runPairHandshake(&client, &server, testing.io));
        try testing.expectEqual(ConnState.established, client.hot.state);
    }
}

test "certverify: a valid chain for another name is rejected (bad_certificate)" {
    var trust = try testTrustStore();
    defer trust.deinit(testing.allocator);
    var buf: [4096]u8 = undefined;
    const chain = chainEntries(&buf, &.{ leaf_der, inter_der });
    for ([_][]const u8{ "example.com", "localhost.evil", "127.0.0.2" }, 0..) |name, i| {
        var sim = NetSim.init(.{ .delay_ns = 25_000_000, .seed = 870 + i });
        var server = try Connection(16).accept(serverConfig(chain, leaf_der, leaf_scalar), testing.io);
        server.current_time_ns = sim.now_ns;
        var client = try Connection(16).connect(.{ .server_name = name, .trust_store = &trust }, testing.io);
        client.current_time_ns = sim.now_ns;
        try expectClientRejects(&client, &server, &sim, BAD_CERTIFICATE);
    }
}

test "certverify: a certificate from an unknown root is rejected (unknown_ca)" {
    var trust = try testTrustStore();
    defer trust.deinit(testing.allocator);
    var buf: [4096]u8 = undefined;
    const chain = chainEntries(&buf, &.{other_leaf_der});
    var sim = NetSim.init(.{ .delay_ns = 25_000_000, .seed = 880 });
    var server = try Connection(16).accept(serverConfig(chain, other_leaf_der, other_leaf_scalar), testing.io);
    server.current_time_ns = sim.now_ns;
    var client = try Connection(16).connect(.{ .server_name = "localhost", .trust_store = &trust }, testing.io);
    client.current_time_ns = sim.now_ns;
    try expectClientRejects(&client, &server, &sim, UNKNOWN_CA);
}

test "certverify: the default server's self-signed certificate is rejected" {
    // Without a configured certificate the server uses an ephemeral self-signed
    // one — exactly what a man-in-the-middle could present.
    var trust = try testTrustStore();
    defer trust.deinit(testing.allocator);
    var sim = NetSim.init(.{ .delay_ns = 25_000_000, .seed = 881 });
    var server = try Connection(16).accept(.{}, testing.io);
    server.current_time_ns = sim.now_ns;
    var client = try Connection(16).connect(.{ .server_name = "localhost", .trust_store = &trust }, testing.io);
    client.current_time_ns = sim.now_ns;
    try testing.expect(!try sim.runPairHandshake(&client, &server, testing.io));
    try testing.expect(client.hot.state != .established);
    const code = closeCode(&client) orelse return error.NoClose;
    try testing.expect(code == UNKNOWN_CA or code == BAD_CERTIFICATE);
}

test "certverify: a Retry does not reset verification to defaults" {
    // The handshake restarts with a fresh TLS client after a Retry; it must keep
    // the trust store and server name, so an untrusted server is still rejected
    // and a trusted one still accepted.
    var trust = try testTrustStore();
    defer trust.deinit(testing.allocator);
    var buf: [4096]u8 = undefined;
    const cases = [_]struct { chain: []const []const u8, leaf: []const u8, scalar: *const [32]u8, ok: bool }{
        .{ .chain = &.{ leaf_der, inter_der }, .leaf = leaf_der, .scalar = leaf_scalar, .ok = true },
        .{ .chain = &.{other_leaf_der}, .leaf = other_leaf_der, .scalar = other_leaf_scalar, .ok = false },
    };
    for (cases, 0..) |case, i| {
        var sim = NetSim.init(.{ .delay_ns = 25_000_000, .seed = 890 + i });
        var cfg = serverConfig(chainEntries(&buf, case.chain), case.leaf, case.scalar);
        cfg.validate_addr = true;
        cfg.token_secret = @as([32]u8, @splat(0x5A));
        var server = try Connection(16).accept(cfg, testing.io);
        server.current_time_ns = sim.now_ns;
        var client = try Connection(16).connect(.{ .server_name = "localhost", .trust_store = &trust }, testing.io);
        client.current_time_ns = sim.now_ns;
        if (case.ok) {
            try testing.expect(try sim.runPairHandshake(&client, &server, testing.io));
            try testing.expect(client.client_got_retry);
        } else {
            try expectClientRejects(&client, &server, &sim, UNKNOWN_CA);
            try testing.expect(client.client_got_retry);
        }
    }
}

test "certverify: verification is the default — a client without a server name cannot connect" {
    try testing.expectError(error.ServerNameRequired, Connection(16).connect(.{}, testing.io));
    // The explicit opt-out still works (tests / interop only).
    var c = try Connection(16).connect(.{ .insecure_skip_server_verification = true }, testing.io);
    try testing.expect(!c.tls_state.client.verify_peer);
    _ = &c;
}
