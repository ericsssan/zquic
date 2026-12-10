//! Server certificate verification for the TLS client (issue #86).
//!
//! `verifyChain` takes the body of a TLS 1.3 Certificate message and checks,
//! in the manner of RFC 5280 §6 path validation (simplified: no name
//! constraints, policies or revocation):
//!
//!   * every certificate parses and is inside its validity period;
//!   * each certificate is signed by the next one, and every issuer the server
//!     presented is a CA (basicConstraints cA=TRUE, and keyCertSign when
//!     keyUsage is present) — otherwise any leaf could mint certificates;
//!   * the chain ends at a trust anchor in the caller's `Certificate.Bundle`;
//!   * the leaf matches the reference name per RFC 9525: DNS names against
//!     dNSName SANs (exact or a whole leftmost-label wildcard), IP literals
//!     against iPAddress SANs. The subject CN is never consulted (§6.3).
//!
//! `std.crypto.Certificate` does not bounds-check its DER input, so every
//! certificate is first walked by `derWellFormed` and handed to std inside a
//! zero-padded copy: a malformed certificate is `error.BadCertificate`, never a
//! panic or an out-of-bounds read.

const std = @import("std");
const Certificate = std.crypto.Certificate;
pub const Bundle = Certificate.Bundle;

pub const Error = error{
    /// Malformed, mis-ordered or wrongly signed chain; an issuer that is not a CA.
    BadCertificate,
    /// A certificate is outside its validity period.
    CertificateExpired,
    /// The chain does not end at a trust anchor.
    UnknownCa,
    /// The leaf does not match the server name (or none was configured).
    CertificateHostMismatch,
};

/// Most certificates accepted in one chain (leaf + intermediates + optional root).
pub const max_chain_len = 8;
/// Largest single certificate accepted.
pub const max_cert_len = 8192;
const pad_len = 64;

/// Verify the certificate_list of a TLS 1.3 Certificate message body.
/// `body` must already be structurally valid (empty request context, list
/// length matching the body) — TlsClient.storeLeafCert checks that first.
pub fn verifyChain(body: []const u8, trust: *const Bundle, server_name: []const u8, now_sec: i64) Error!void {
    if (server_name.len == 0) return error.CertificateHostMismatch;
    if (body.len < 4) return error.BadCertificate;
    var p: usize = 1 + @as(usize, body[0]) + 3;

    // Each certificate gets its own padded copy: `Parsed` keeps a reference to
    // the buffer, and the previous certificate is needed to check the next.
    var bufs: [2][max_cert_len + pad_len]u8 = undefined;
    var prev: ?Certificate.Parsed = null;
    var n: usize = 0;
    while (p < body.len) : (n += 1) {
        if (n == max_chain_len) return error.BadCertificate;
        if (p + 3 > body.len) return error.BadCertificate;
        const cert_len = readU24(body[p..][0..3]);
        p += 3;
        if (cert_len == 0 or cert_len > max_cert_len or p + cert_len + 2 > body.len) return error.BadCertificate;
        const der = body[p..][0..cert_len];
        p += cert_len;
        const ext_len = std.mem.readInt(u16, body[p..][0..2], .big);
        p += 2;
        if (p + ext_len > body.len) return error.BadCertificate;
        p += ext_len;

        const parsed = try parseUntrusted(&bufs[n % 2], der);

        if (prev) |subject| {
            // RFC 5280 §6.1.4 (k), (n): an issuer must be a CA allowed to sign certs.
            if (!isCaForCertSigning(parsed)) return error.BadCertificate;
            try issuerSignatureSane(parsed);
            subject.verify(parsed, now_sec) catch |err| return mapVerifyError(err);
        } else {
            try verifyServerName(parsed, server_name);
        }

        if (trust.verify(parsed, now_sec)) |_| {
            return;
        } else |err| switch (err) {
            error.CertificateIssuerNotFound => {},
            else => |e| return mapVerifyError(e),
        }
        prev = parsed;
    }
    return error.UnknownCa;
}

/// Add one DER certificate to `bundle` (std only loads bundles from PEM files).
pub fn addDerToBundle(bundle: *Bundle, gpa: std.mem.Allocator, der: []const u8, now_sec: i64) !void {
    if (!derWellFormed(der)) return error.BadCertificate;
    const start: u32 = @intCast(bundle.bytes.items.len);
    try bundle.bytes.appendSlice(gpa, der);
    try bundle.parseCert(gpa, start, now_sec);
}

/// Load a PEM CA bundle file into a new Bundle owned by the caller.
pub fn loadPemFile(gpa: std.mem.Allocator, io: std.Io, path: []const u8) !Bundle {
    var bundle: Bundle = .empty;
    errdefer bundle.deinit(gpa);
    try bundle.addCertsFromFilePath(gpa, io, std.Io.Clock.real.now(io), std.Io.Dir.cwd(), path);
    if (bundle.map.count() == 0) return error.NoCertificatesInBundle;
    return bundle;
}

var system_bundle: Bundle = .empty;
var system_loaded: bool = false;
var system_mutex: std.Io.Mutex = .init;

/// The operating system's trust store, loaded once per process with
/// `Bundle.rescan` and kept for the process lifetime.
pub fn systemTrustStore(io: std.Io) !*const Bundle {
    try system_mutex.lock(io);
    defer system_mutex.unlock(io);
    if (!system_loaded) {
        try system_bundle.rescan(std.heap.page_allocator, io, std.Io.Clock.real.now(io));
        system_loaded = true;
    }
    return &system_bundle;
}

// ---------------------------------------------------------------------------
// Internals
// ---------------------------------------------------------------------------

fn readU24(b: *const [3]u8) usize {
    return (@as(usize, b[0]) << 16) | (@as(usize, b[1]) << 8) | b[2];
}

fn parseUntrusted(buf: *[max_cert_len + pad_len]u8, der: []const u8) Error!Certificate.Parsed {
    if (!derWellFormed(der)) return error.BadCertificate;
    @memcpy(buf[0..der.len], der);
    @memset(buf[der.len..][0..pad_len], 0);
    const cert: Certificate = .{ .buffer = buf[0 .. der.len + pad_len], .index = 0 };
    const parsed = cert.parse() catch return error.BadCertificate;
    // Everything std located must lie inside the certificate itself.
    const slices = [_]Certificate.der.Element.Slice{
        parsed.issuer_slice,  parsed.subject_slice, parsed.signature_slice,
        parsed.pub_key_slice, parsed.message_slice, parsed.subject_alt_name_slice,
    };
    for (slices) |s| if (s.start > s.end or s.end > der.len) return error.BadCertificate;
    return parsed;
}

/// An RSA issuer key is DER inside a BIT STRING, which `derWellFormed` does not
/// descend into; std parses it while checking the subject's signature.
fn issuerSignatureSane(issuer: Certificate.Parsed) Error!void {
    switch (issuer.pub_key_algo) {
        .rsaEncryption, .rsassa_pss => if (!derWellFormed(issuer.pubKey())) return error.BadCertificate,
        else => {},
    }
}

fn mapVerifyError(err: anyerror) Error {
    return switch (err) {
        error.CertificateExpired, error.CertificateNotYetValid => error.CertificateExpired,
        else => error.BadCertificate,
    };
}

/// One DER TLV: identifier byte, content range.
const Tlv = struct { id: u8, start: usize, end: usize };

/// Read the TLV at `pos`, entirely within `bytes[0..limit]`. Null when it does
/// not fit, uses a high tag number or an indefinite / over-long length.
fn readTlv(bytes: []const u8, pos: usize, limit: usize) ?Tlv {
    if (pos + 2 > limit) return null;
    const id = bytes[pos];
    if (id & 0x1f == 0x1f) return null; // high-tag-number form: not used in X.509
    var i = pos + 1;
    const first = bytes[i];
    i += 1;
    var len: usize = 0;
    if (first < 0x80) {
        len = first;
    } else {
        const n = first & 0x7f;
        if (n == 0 or n > 4 or i + n > limit) return null;
        for (bytes[i..][0..n]) |b| len = (len << 8) | b;
        i += n;
    }
    if (len > limit - i) return null;
    return .{ .id = id, .start = i, .end = i + len };
}

/// True when `der` is exactly one TLV whose constructed contents recursively
/// consist of complete TLVs, none extending past its parent.
pub fn derWellFormed(der: []const u8) bool {
    const top = readTlv(der, 0, der.len) orelse return false;
    if (top.end != der.len) return false;
    return walk(der, top, 0);
}

fn walk(bytes: []const u8, tlv: Tlv, depth: u8) bool {
    if (tlv.id & 0x20 == 0) {
        // BIT STRING needs its unused-bits octet (std reads it unconditionally).
        if (tlv.id == 0x03 and tlv.end == tlv.start) return false;
        return true;
    }
    if (depth == 16) return false;
    var pos = tlv.start;
    while (pos < tlv.end) {
        const child = readTlv(bytes, pos, tlv.end) orelse return false;
        if (!walk(bytes, child, depth + 1)) return false;
        pos = child.end;
    }
    return true;
}

/// Find the extnValue (OCTET STRING contents) of extension `oid` in a parsed
/// certificate, or null if absent.
fn findExtension(parsed: Certificate.Parsed, oid: []const u8) ?[]const u8 {
    const bytes = parsed.certificate.buffer;
    const cert = readTlv(bytes, parsed.certificate.index, bytes.len) orelse return null;
    const tbs = readTlv(bytes, cert.start, cert.end) orelse return null;
    var pos = tbs.start;
    while (pos < tbs.end) {
        const field = readTlv(bytes, pos, tbs.end) orelse return null;
        pos = field.end;
        if (field.id != 0xa3) continue; // extensions [3] EXPLICIT
        const exts = readTlv(bytes, field.start, field.end) orelse return null;
        var epos = exts.start;
        while (epos < exts.end) {
            const ext = readTlv(bytes, epos, exts.end) orelse return null;
            epos = ext.end;
            const id = readTlv(bytes, ext.start, ext.end) orelse return null;
            if (id.id != 0x06 or !std.mem.eql(u8, bytes[id.start..id.end], oid)) continue;
            var vpos = id.end;
            var val = readTlv(bytes, vpos, ext.end) orelse return null;
            if (val.id == 0x01) { // critical BOOLEAN
                vpos = val.end;
                val = readTlv(bytes, vpos, ext.end) orelse return null;
            }
            if (val.id != 0x04) return null;
            return bytes[val.start..val.end];
        }
    }
    return null;
}

const oid_basic_constraints = [_]u8{ 0x55, 0x1d, 0x13 };
const oid_key_usage = [_]u8{ 0x55, 0x1d, 0x0f };

/// basicConstraints cA=TRUE, and keyCertSign set when keyUsage is present.
fn isCaForCertSigning(parsed: Certificate.Parsed) bool {
    const bc = findExtension(parsed, &oid_basic_constraints) orelse return false;
    const seq = readTlv(bc, 0, bc.len) orelse return false;
    if (seq.id != 0x30) return false;
    const ca = readTlv(bc, seq.start, seq.end) orelse return false; // cA DEFAULT FALSE
    if (ca.id != 0x01 or ca.end - ca.start != 1 or bc[ca.start] == 0) return false;

    if (findExtension(parsed, &oid_key_usage)) |ku| {
        const bits = readTlv(ku, 0, ku.len) orelse return false;
        if (bits.id != 0x03 or bits.end - bits.start < 2) return false;
        // KeyUsage bit 5 (keyCertSign) is 0x04 in the first content octet.
        if (ku[bits.start + 1] & 0x04 == 0) return false;
    }
    return true;
}

/// RFC 9525 §6: match the reference identity against the leaf's SANs.
pub fn verifyServerName(leaf: Certificate.Parsed, server_name: []const u8) Error!void {
    if (sanMatches(leaf.subjectAltName(), server_name)) return;
    return error.CertificateHostMismatch;
}

/// Match `name` (a DNS name or IP literal) against a GeneralNames DER blob.
pub fn sanMatches(san: []const u8, name: []const u8) bool {
    if (san.len == 0) return false; // no SAN: CN-ID is not used (RFC 9525 §6.3)
    const seq = readTlv(san, 0, san.len) orelse return false;
    if (seq.id != 0x30) return false;

    var ip_buf: [16]u8 = undefined;
    const ip: ?[]const u8 = if (std.Io.net.Ip4Address.parse(name, 0)) |a| blk: {
        ip_buf[0..4].* = a.bytes;
        break :blk ip_buf[0..4];
    } else |_| if (std.Io.net.Ip6Address.parse(name, 0)) |a| blk: {
        ip_buf = a.bytes;
        break :blk ip_buf[0..16];
    } else |_| null;

    var pos = seq.start;
    while (pos < seq.end) {
        const gn = readTlv(san, pos, seq.end) orelse return false;
        pos = gn.end;
        const value = san[gn.start..gn.end];
        if (ip) |addr| {
            // An IP reference only matches an iPAddress SAN [7] (RFC 9525 §6.2).
            if (gn.id == 0x87 and std.mem.eql(u8, value, addr)) return true;
        } else if (gn.id == 0x82 and dnsNameMatches(value, name)) {
            return true;
        }
    }
    return false;
}

/// RFC 9525 §6.3: case-insensitive DNS-ID match; a wildcard is only allowed as
/// the complete leftmost label and matches exactly one non-empty label.
pub fn dnsNameMatches(pattern: []const u8, reference: []const u8) bool {
    var ref = reference;
    if (ref.len > 0 and ref[ref.len - 1] == '.') ref = ref[0 .. ref.len - 1];
    if (ref.len == 0 or pattern.len == 0) return false;
    if (std.mem.indexOf(u8, ref, "..") != null or ref[0] == '.') return false;

    if (std.mem.startsWith(u8, pattern, "*.")) {
        const suffix = pattern[2..];
        // No further wildcards, and at least two labels under the wildcard so
        // "*.com"-style patterns never match.
        if (std.mem.indexOfScalar(u8, suffix, '*') != null) return false;
        if (std.mem.indexOfScalar(u8, suffix, '.') == null) return false;
        const dot = std.mem.indexOfScalar(u8, ref, '.') orelse return false;
        if (dot == 0) return false;
        return std.ascii.eqlIgnoreCase(ref[dot + 1 ..], suffix);
    }
    if (std.mem.indexOfScalar(u8, pattern, '*') != null) return false; // partial wildcards
    return std.ascii.eqlIgnoreCase(pattern, ref);
}

// ---------------------------------------------------------------------------
// Tests (chain cases run against a real TlsServer in tls_client.zig)
// ---------------------------------------------------------------------------

test "cert_verify: RFC 9525 DNS-ID matching" {
    const t = std.testing;
    try t.expect(dnsNameMatches("example.com", "example.com"));
    try t.expect(dnsNameMatches("Example.COM", "example.com"));
    try t.expect(dnsNameMatches("example.com", "example.com."));
    try t.expect(!dnsNameMatches("example.com", "www.example.com"));
    try t.expect(!dnsNameMatches("www.example.com", "example.com"));
    // Wildcards: whole leftmost label, exactly one label.
    try t.expect(dnsNameMatches("*.example.com", "www.example.com"));
    try t.expect(!dnsNameMatches("*.example.com", "example.com"));
    try t.expect(!dnsNameMatches("*.example.com", "a.b.example.com"));
    try t.expect(!dnsNameMatches("*.example.com", ".example.com"));
    try t.expect(!dnsNameMatches("w*.example.com", "www.example.com"));
    try t.expect(!dnsNameMatches("*w.example.com", "ww.example.com"));
    try t.expect(!dnsNameMatches("www.*.com", "www.example.com"));
    try t.expect(!dnsNameMatches("*.com", "example.com"));
    try t.expect(!dnsNameMatches("*.*.example.com", "a.b.example.com"));
    try t.expect(!dnsNameMatches("", "example.com"));
    try t.expect(!dnsNameMatches("example.com", ""));
}

test "cert_verify: SAN matching keeps DNS and IP identities apart" {
    const t = std.testing;
    // GeneralNames: dNSName "*.0.0.1", dNSName "localhost", iPAddress 10.0.0.1
    const san = [_]u8{ 0x30, 26, 0x82, 7 } ++ "*.0.0.1".* ++ [_]u8{ 0x82, 9 } ++ "localhost".* ++ [_]u8{ 0x87, 4, 10, 0, 0, 1 };
    try t.expect(sanMatches(&san, "localhost"));
    try t.expect(sanMatches(&san, "10.0.0.1"));
    // An IP literal never matches a dNSName, wildcard or not.
    try t.expect(!sanMatches(&san, "127.0.0.1"));
    try t.expect(!sanMatches(&san, "10.0.0.2"));
    try t.expect(!sanMatches(&san, "other"));
    try t.expect(!sanMatches(&.{}, "localhost"));
    // Truncated GeneralNames never match (and never read out of bounds).
    try t.expect(!sanMatches(san[0..10], "localhost"));
}

test "cert_verify: malformed DER is rejected before std parses it" {
    const t = std.testing;
    const leaf = @embedFile("testdata/pki/leaf.der");
    try t.expect(derWellFormed(leaf));
    var buf: [max_cert_len + pad_len]u8 = undefined;
    // Every truncation, and a corrupted length byte at every position, fails
    // cleanly: an error, never a panic.
    for (1..leaf.len) |n| {
        try t.expectError(error.BadCertificate, parseUntrusted(&buf, leaf[0..n]));
    }
    var bad: [leaf.len]u8 = leaf.*;
    for (0..leaf.len) |i| {
        bad = leaf.*;
        bad[i] = 0xff;
        _ = parseUntrusted(&buf, &bad) catch {};
    }
}
