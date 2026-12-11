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
//! certificate is first checked by `certShapeOk` and handed to std inside a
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
    if (!certShapeOk(der)) return error.BadCertificate;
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

/// A digest of a trust store's anchors (all-zero for none), so session tickets
/// can be bound to the anchors their server was verified against.
///
/// The system store is hashed once, when it is loaded, since it is never
/// changed after that. Any other store is hashed on each call: std's Bundle
/// can be changed in place by its owner, and a stale digest would let a
/// ticket outlive the anchors it was verified under.
pub fn trustStoreId(store: ?*const Bundle) [32]u8 {
    const b = store orelse return @splat(0);
    if (b == &system_bundle and system_id_ready.load(.acquire)) return system_id;
    return hashStore(b);
}

fn hashStore(b: *const Bundle) [32]u8 {
    var id: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(b.bytes.items, &id, .{});
    return id;
}

var system_bundle: Bundle = .empty;
var system_loaded: bool = false;
var system_mutex: std.Io.Mutex = .init;
var system_id: [32]u8 = @splat(0);
var system_id_ready: std.atomic.Value(bool) = .init(false);

/// The operating system's trust store, loaded once per process with
/// `Bundle.rescan` and kept for the process lifetime.
pub fn systemTrustStore(io: std.Io) !*const Bundle {
    try system_mutex.lock(io);
    defer system_mutex.unlock(io);
    if (!system_loaded) {
        try system_bundle.rescan(std.heap.page_allocator, io, std.Io.Clock.real.now(io));
        system_id = hashStore(&system_bundle);
        system_id_ready.store(true, .release);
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
    if (!certShapeOk(der)) return error.BadCertificate;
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

/// An RSA issuer key is DER inside a BIT STRING, which `certShapeOk` does not
/// descend into; std parses it while checking the subject's signature.
fn issuerSignatureSane(issuer: Certificate.Parsed) Error!void {
    switch (issuer.pub_key_algo) {
        .rsaEncryption, .rsassa_pss => if (!rsaPublicKeyOk(issuer.pubKey())) return error.BadCertificate,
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

/// The TLV at `pos` with identifier `id`, inside `bytes[0..limit]`.
fn expect(bytes: []const u8, pos: usize, limit: usize, id: u8) ?Tlv {
    const t = readTlv(bytes, pos, limit) orelse return null;
    return if (t.id == id) t else null;
}

/// True when `der` is a certificate whose structure std's
/// `Certificate.parse` can walk without leaving the buffer.
///
/// std navigates by position and does not check tags or lengths, so this
/// follows the same path and requires, at every element std reads, the
/// expected identifier with contents inside its parent (and the BIT STRINGs
/// it reads a leading octet from to be non-empty).
pub fn certShapeOk(der: []const u8) bool {
    const cert = expect(der, 0, der.len, 0x30) orelse return false;
    if (cert.end != der.len) return false;
    const tbs = expect(der, cert.start, cert.end, 0x30) orelse return false;

    // TBSCertificate
    var pos = tbs.start;
    const first = readTlv(der, pos, tbs.end) orelse return false;
    if (first.id == 0xa0) { // version [0] EXPLICIT INTEGER
        const v = expect(der, first.start, first.end, 0x02) orelse return false;
        if (v.end != first.end) return false;
        pos = first.end;
    }
    const serial = expect(der, pos, tbs.end, 0x02) orelse return false;
    const tbs_sig = algorithmIdentifier(der, serial.end, tbs.end) orelse return false;
    const issuer = x509Name(der, tbs_sig.end, tbs.end) orelse return false;
    const validity = expect(der, issuer.end, tbs.end, 0x30) orelse return false;
    const not_before = time(der, validity.start, validity.end) orelse return false;
    const not_after = time(der, not_before.end, validity.end) orelse return false;
    if (not_after.end != validity.end) return false;
    const subject = x509Name(der, validity.end, tbs.end) orelse return false;
    const spki = expect(der, subject.end, tbs.end, 0x30) orelse return false;
    const spki_alg = algorithmIdentifier(der, spki.start, spki.end) orelse return false;
    const pub_key = expect(der, spki_alg.end, spki.end, 0x03) orelse return false;
    if (pub_key.end == pub_key.start or pub_key.end != spki.end) return false;

    // Optional issuerUniqueID [1], subjectUniqueID [2], extensions [3], in order.
    pos = spki.end;
    var last_tag: u8 = 0;
    while (pos < tbs.end) {
        const f = readTlv(der, pos, tbs.end) orelse return false;
        const tag = f.id & 0x1f;
        if (tag <= last_tag or tag > 3) return false;
        switch (f.id) {
            0x81, 0x82, 0xa1, 0xa2 => {},
            0xa3 => if (!extensions(der, f)) return false,
            else => return false,
        }
        last_tag = tag;
        pos = f.end;
    }

    // signatureAlgorithm, signatureValue
    const sig_alg = algorithmIdentifier(der, tbs.end, cert.end) orelse return false;
    const sig = expect(der, sig_alg.end, cert.end, 0x03) orelse return false;
    return sig.end > sig.start and sig.end == cert.end;
}

/// AlgorithmIdentifier ::= SEQUENCE { algorithm OID, parameters ANY OPTIONAL }
fn algorithmIdentifier(der: []const u8, pos: usize, limit: usize) ?Tlv {
    const seq = expect(der, pos, limit, 0x30) orelse return null;
    const oid = expect(der, seq.start, seq.end, 0x06) orelse return null;
    if (oid.end < seq.end) {
        const params = readTlv(der, oid.end, seq.end) orelse return null;
        if (params.end != seq.end) return null;
    } else if (std.mem.eql(u8, der[oid.start..oid.end], &oid_ec_public_key)) {
        return null; // std reads the named-curve parameter unconditionally
    }
    return seq;
}

const oid_ec_public_key = [_]u8{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01 };

/// Name ::= SEQUENCE OF SET OF SEQUENCE { type OID, value ANY }
fn x509Name(der: []const u8, pos: usize, limit: usize) ?Tlv {
    const seq = expect(der, pos, limit, 0x30) orelse return null;
    var rpos = seq.start;
    while (rpos < seq.end) {
        const rdn = expect(der, rpos, seq.end, 0x31) orelse return null;
        var apos = rdn.start;
        while (apos < rdn.end) {
            const atav = expect(der, apos, rdn.end, 0x30) orelse return null;
            const ty = expect(der, atav.start, atav.end, 0x06) orelse return null;
            const val = readTlv(der, ty.end, atav.end) orelse return null;
            if (val.end != atav.end) return null;
            apos = atav.end;
        }
        rpos = rdn.end;
    }
    return seq;
}

/// UTCTime or GeneralizedTime.
fn time(der: []const u8, pos: usize, limit: usize) ?Tlv {
    const t = readTlv(der, pos, limit) orelse return null;
    return if (t.id == 0x17 or t.id == 0x18) t else null;
}

/// [3] EXPLICIT SEQUENCE OF Extension, where
/// Extension ::= SEQUENCE { extnID OID, critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING }
fn extensions(der: []const u8, outer: Tlv) bool {
    const exts = expect(der, outer.start, outer.end, 0x30) orelse return false;
    if (exts.end != outer.end) return false;
    var pos = exts.start;
    while (pos < exts.end) {
        const ext = expect(der, pos, exts.end, 0x30) orelse return false;
        const oid = expect(der, ext.start, ext.end, 0x06) orelse return false;
        var val = readTlv(der, oid.end, ext.end) orelse return false;
        if (val.id & 0x1f == 0x01) { // std treats any tag number 1 as `critical`
            if (val.id != 0x01) return false;
            val = readTlv(der, val.end, ext.end) orelse return false;
        }
        if (val.id != 0x04 or val.end != ext.end) return false;
        if (std.mem.eql(u8, der[oid.start..oid.end], &oid_subject_alt_name) and
            !generalNames(der[val.start..val.end])) return false;
        pos = ext.end;
    }
    return true;
}

const oid_subject_alt_name = [_]u8{ 0x55, 0x1d, 0x11 };

/// GeneralNames ::= SEQUENCE OF GeneralName, filling the extnValue exactly.
fn generalNames(value: []const u8) bool {
    const seq = expect(value, 0, value.len, 0x30) orelse return false;
    if (seq.end != value.len) return false;
    var pos = seq.start;
    while (pos < seq.end) {
        const gn = readTlv(value, pos, seq.end) orelse return false;
        pos = gn.end;
    }
    return true;
}

/// RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER },
/// exactly as std's `rsa.PublicKey.parseDer` reads it.
pub fn rsaPublicKeyOk(der: []const u8) bool {
    const seq = expect(der, 0, der.len, 0x30) orelse return false;
    if (seq.end != der.len) return false;
    const modulus = expect(der, seq.start, seq.end, 0x02) orelse return false;
    const exponent = expect(der, modulus.end, seq.end, 0x02) orelse return false;
    return exponent.end == seq.end;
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
    try t.expect(certShapeOk(leaf));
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

// ---------------------------------------------------------------------------
// Structural robustness: certificates std cannot walk safely are rejected
// ---------------------------------------------------------------------------

const test_pki = struct {
    const root = @embedFile("testdata/pki/root.der");
    const inter = @embedFile("testdata/pki/inter.der");
    const leaf = @embedFile("testdata/pki/leaf.der");

    fn trust(gpa: std.mem.Allocator) !Bundle {
        var b: Bundle = .empty;
        errdefer b.deinit(gpa);
        try addDerToBundle(&b, gpa, root, 0);
        return b;
    }

    /// certificate_list body (empty context) for `ders`.
    fn body(buf: []u8, ders: []const []const u8) []const u8 {
        var n: usize = 4;
        for (ders) |d| {
            buf[n] = @intCast(d.len >> 16);
            buf[n + 1] = @intCast((d.len >> 8) & 0xff);
            buf[n + 2] = @intCast(d.len & 0xff);
            @memcpy(buf[n + 3 ..][0..d.len], d);
            buf[n + 3 + d.len] = 0;
            buf[n + 4 + d.len] = 0;
            n += 5 + d.len;
        }
        const list = n - 4;
        buf[0] = 0;
        buf[1] = @intCast(list >> 16);
        buf[2] = @intCast((list >> 8) & 0xff);
        buf[3] = @intCast(list & 0xff);
        return buf[0..n];
    }

    fn now(io: std.Io) i64 {
        return std.Io.Clock.real.now(io).toSeconds();
    }
};

/// Offsets of every constructed element in `der`, plus the GeneralNames
/// SEQUENCE inside the subjectAltName extension value.
fn constructedOffsets(der: []const u8, out: *std.ArrayList(usize), gpa: std.mem.Allocator) !void {
    const Walk = struct {
        fn go(bytes: []const u8, start: usize, end: usize, list: *std.ArrayList(usize), a: std.mem.Allocator) !void {
            var pos = start;
            while (pos < end) {
                const t = readTlv(bytes, pos, end) orelse return error.TestUnexpectedResult;
                if (t.id & 0x20 != 0) {
                    try list.append(a, pos);
                    try go(bytes, t.start, t.end, list, a);
                }
                pos = t.end;
            }
        }
    };
    try Walk.go(der, 0, der.len, out, gpa);
    const san_oid = [_]u8{ 0x06, 0x03 } ++ oid_subject_alt_name;
    const at = std.mem.indexOf(u8, der, &san_oid) orelse return error.TestUnexpectedResult;
    const val = readTlv(der, at + san_oid.len, der.len) orelse return error.TestUnexpectedResult;
    try out.append(gpa, val.start);
}

fn expectRejected(trust: *const Bundle, mutated: []const u8) !void {
    var buf: [4 * max_cert_len]u8 = undefined;
    const b = test_pki.body(&buf, &.{ mutated, test_pki.inter });
    try std.testing.expectError(error.BadCertificate, verifyChain(b, trust, "localhost", test_pki.now(std.testing.io)));
}

test "cert_verify: the unmodified test chain verifies" {
    var trust = try test_pki.trust(std.testing.allocator);
    defer trust.deinit(std.testing.allocator);
    var buf: [4 * max_cert_len]u8 = undefined;
    try verifyChain(test_pki.body(&buf, &.{ test_pki.leaf, test_pki.inter }), &trust, "localhost", test_pki.now(std.testing.io));
}

test "cert_verify: a constructed element relabelled as primitive is rejected, not parsed" {
    const gpa = std.testing.allocator;
    var trust = try test_pki.trust(gpa);
    defer trust.deinit(gpa);
    var offsets: std.ArrayList(usize) = .empty;
    defer offsets.deinit(gpa);
    try constructedOffsets(test_pki.leaf, &offsets, gpa);
    try std.testing.expect(offsets.items.len > 20);
    for (offsets.items) |off| {
        for ([_]u8{ 0x00, 0x10, 0x04 }) |tag| {
            var m: [test_pki.leaf.len]u8 = test_pki.leaf.*;
            m[off] = tag;
            try expectRejected(&trust, &m);
        }
    }
}

test "cert_verify: regression inputs" {
    const gpa = std.testing.allocator;
    var trust = try test_pki.trust(gpa);
    defer trust.deinit(gpa);

    var a: [test_pki.leaf.len]u8 = test_pki.leaf.*;
    a[0] = 0x00;
    a[245] = 0x81;
    a[262] = 0x83;
    try expectRejected(&trust, &a);

    // Subject Name replaced by an OCTET STRING with the given contents.
    const leaf = test_pki.leaf;
    const cert = readTlv(leaf, 0, leaf.len).?;
    const tbs = readTlv(leaf, cert.start, cert.end).?;
    var fields: [6]Tlv = undefined;
    var fstart: [6]usize = undefined;
    var pos = tbs.start;
    for (&fields, &fstart) |*f, *st| {
        st.* = pos;
        f.* = readTlv(leaf, pos, tbs.end).?;
        pos = f.end;
    }
    const subject_start = fstart[5];
    const subject_end = fields[5].end;
    const replacement = [_]u8{ 0x04, 0x06, 0x30, 0x84, 0xff, 0xff, 0xff, 0xff };
    var tbs_content: [max_cert_len]u8 = undefined;
    var n: usize = 0;
    for ([_][]const u8{ leaf[tbs.start..subject_start], &replacement, leaf[subject_end..tbs.end] }) |part| {
        @memcpy(tbs_content[n..][0..part.len], part);
        n += part.len;
    }
    var tbs_buf: [max_cert_len]u8 = undefined;
    const new_tbs = encodeTlv(&tbs_buf, 0x30, tbs_content[0..n]);
    var cert_content: [max_cert_len]u8 = undefined;
    @memcpy(cert_content[0..new_tbs.len], new_tbs);
    const rest = leaf[tbs.end..cert.end];
    @memcpy(cert_content[new_tbs.len..][0..rest.len], rest);
    var out: [max_cert_len]u8 = undefined;
    try expectRejected(&trust, encodeTlv(&out, 0x30, cert_content[0 .. new_tbs.len + rest.len]));
}

fn encodeTlv(buf: []u8, id: u8, content: []const u8) []const u8 {
    buf[0] = id;
    var h: usize = 2;
    if (content.len < 0x80) {
        buf[1] = @intCast(content.len);
    } else if (content.len < 0x100) {
        buf[1] = 0x81;
        buf[2] = @intCast(content.len);
        h = 3;
    } else {
        buf[1] = 0x82;
        buf[2] = @intCast(content.len >> 8);
        buf[3] = @intCast(content.len & 0xff);
        h = 4;
    }
    @memcpy(buf[h..][0..content.len], content);
    return buf[0 .. h + content.len];
}

test "cert_verify: bounded fuzz of verifyChain over a mutated leaf never panics" {
    const gpa = std.testing.allocator;
    var trust = try test_pki.trust(gpa);
    defer trust.deinit(gpa);
    const real_now = test_pki.now(std.testing.io);
    var prng = std.Random.DefaultPrng.init(0x86_c3_57_0f);
    const rand = prng.random();
    const interesting = [_]u8{ 0x00, 0x01, 0x02, 0x03, 0x04, 0x06, 0x10, 0x17, 0x30, 0x31, 0x7f, 0x80, 0x81, 0x82, 0x83, 0x84, 0xa0, 0xa3, 0xff };
    var offsets: std.ArrayList(usize) = .empty;
    defer offsets.deinit(gpa);
    try constructedOffsets(test_pki.leaf, &offsets, gpa);
    var buf: [4 * max_cert_len]u8 = undefined;
    var accepted: usize = 0;
    for (0..50_000) |i| {
        var m: [test_pki.leaf.len]u8 = test_pki.leaf.*;
        var len: usize = m.len;
        const edits = 1 + rand.uintLessThan(usize, 4);
        for (0..edits) |_| {
            if (rand.boolean()) {
                // Structure-aware: retag a constructed element or rewrite the
                // first octet of its length.
                const off = offsets.items[rand.uintLessThan(usize, offsets.items.len)];
                const at = off + rand.uintLessThan(usize, 2);
                m[at] = interesting[rand.uintLessThan(usize, interesting.len)];
            } else {
                const at = rand.uintLessThan(usize, m.len);
                m[at] = if (rand.boolean()) interesting[rand.uintLessThan(usize, interesting.len)] else rand.int(u8);
            }
        }
        if (rand.uintLessThan(u8, 8) == 0) len = rand.uintLessThan(usize, m.len) + 1;
        // Mostly an out-of-validity clock, so each iteration stops before the
        // signature arithmetic; every 64th runs the full path.
        const now = if (i % 64 == 0) real_now else 0;
        const b = test_pki.body(&buf, &.{ m[0..len], test_pki.inter });
        if (verifyChain(b, &trust, "localhost", now)) |_| accepted += 1 else |_| {}
    }
    // Only edits that leave the signed bytes intact can still verify.
    try std.testing.expect(accepted < 50_000 / 64);
}
