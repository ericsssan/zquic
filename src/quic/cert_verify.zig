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
//!   * no issuer, trust anchor included, has more CA certificates below it
//!     than its pathLenConstraint allows (RFC 5280 §4.2.1.9; self-issued
//!     certificates are not counted);
//!   * when the leaf or an issuer carries extendedKeyUsage, it includes
//!     serverAuth or anyExtendedKeyUsage (RFC 5280 §4.2.1.12; for issuers, the
//!     EKU-chaining rule used by browsers and Go), so a certificate restricted
//!     to client authentication or e-mail cannot authenticate a server; the
//!     trust anchor's own extendedKeyUsage is held to the same rule;
//!   * no certificate the server presented has a critical extension this
//!     module does not process (RFC 5280 §4.2), and no issuer it presented
//!     carries nameConstraints, which are not processed yet (fail closed);
//!   * the chain ends at a trust anchor in the caller's `Certificate.Bundle`.
//!     The anchor is held to the same fail-closed rules as a presented issuer:
//!     it is rejected when it carries nameConstraints (critical or not) or a
//!     critical extension this module does not process, when its
//!     basicConstraints is malformed, when its pathLenConstraint is exceeded,
//!     and when its extendedKeyUsage excludes serverAuth. Its pathLenConstraint
//!     applies even when its cA flag is an explicit FALSE. Its cA flag and
//!     keyUsage are not checked: the caller chose to trust it as an issuer.
//!     Anchors loaded through std (`loadPemFile`, `systemTrustStore`) get the
//!     same `certShapeOk` check as any other certificate when they are used;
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
    // Non-self-issued intermediate CAs between the leaf and the certificate
    // being processed, for pathLenConstraint (RFC 5280 §6.1.4 (l), (m)).
    var cas_below: usize = 0;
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
            // RFC 5280 §6.1.4 (k), (l), (m), (n): an issuer must be a CA allowed
            // to sign certificates, with no more CAs below it than its pathLen.
            try checkIssuer(parsed, cas_below);
            // nameConstraints are not processed yet: fail closed rather than
            // let a constrained CA issue for names outside its subtrees.
            if (findExtension(parsed, &oid_name_constraints) != null) return error.BadCertificate;
            try issuerSignatureSane(parsed);
            subject.verify(parsed, now_sec) catch |err| return mapVerifyError(err);
            if (!isSelfIssued(parsed)) cas_below += 1;
        } else {
            try verifyServerName(parsed, server_name);
            if (!ekuAllowsServerAuth(parsed)) return error.BadCertificate;
        }
        if (hasUnhandledCriticalExtension(parsed)) return error.BadCertificate;

        const anchor = (try findAnchor(trust, parsed)) orelse {
            prev = parsed;
            continue;
        };
        // A malformed basicConstraints would read as no pathLenConstraint.
        if (findExtension(anchor, &oid_basic_constraints) != null and basicConstraints(anchor) == null)
            return error.BadCertificate;
        // A trust anchor's own pathLenConstraint still bounds the CAs below it,
        // whatever its cA flag says (an explicit cA FALSE with a pathLen keeps
        // the limit). Its cA flag and keyUsage are not checked: the caller chose
        // to trust it.
        if (basicConstraints(anchor)) |bc| if (bc.path_len) |limit| if (cas_below > limit) return error.BadCertificate;
        // An anchor whose extendedKeyUsage excludes serverAuth (an e-mail-only
        // root, say) does not authenticate servers.
        if (!ekuAllowsServerAuth(anchor)) return error.BadCertificate;
        // What is not processed fails closed on an anchor too: a name-
        // constrained root (critical or not) would otherwise anchor any name,
        // and this also covers a constrained CA that the caller trusts directly
        // and the server presents as an issuer.
        if (findExtension(anchor, &oid_name_constraints) != null or hasUnhandledCriticalExtension(anchor))
            return error.BadCertificate;
        try issuerSignatureSane(anchor);
        parsed.verify(anchor, now_sec) catch |err| return mapVerifyError(err);
        return;
    }
    return error.UnknownCa;
}

/// Add one DER certificate to `bundle` (std only loads bundles from PEM files).
/// The certificate gets the same structural checks as one from the network,
/// including its RSA key, which std parses whenever the anchor signs a chain.
pub fn addDerToBundle(bundle: *Bundle, gpa: std.mem.Allocator, der: []const u8, now_sec: i64) !void {
    if (!certShapeOk(der)) return error.BadCertificate;
    {
        const buf = try gpa.alloc(u8, der.len + pad_len);
        defer gpa.free(buf);
        try issuerSignatureSane(try parseUntrusted(buf, der));
    }
    const start: u32 = @intCast(bundle.bytes.items.len);
    try bundle.bytes.appendSlice(gpa, der);
    try bundle.parseCert(gpa, start, now_sec);
}

/// Load a PEM CA bundle file into a new Bundle owned by the caller.
/// Certificates that fail the structural check are skipped (see `addAnchor`).
pub fn loadPemFile(gpa: std.mem.Allocator, io: std.Io, path: []const u8) !Bundle {
    const pem = try std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(64 << 20));
    defer gpa.free(pem);
    var bundle: Bundle = .empty;
    errdefer bundle.deinit(gpa);
    try addPemToBundle(&bundle, gpa, pem, std.Io.Clock.real.now(io).toSeconds());
    if (bundle.map.count() == 0) return error.NoCertificatesInBundle;
    return bundle;
}

/// Add every CERTIFICATE block of `pem` through `addAnchor`.
fn addPemToBundle(bundle: *Bundle, gpa: std.mem.Allocator, pem: []const u8, now_sec: i64) !void {
    const begin_marker = "-----BEGIN CERTIFICATE-----";
    const end_marker = "-----END CERTIFICATE-----";
    const decoder = std.base64.standard.decoderWithIgnore(" \t\r\n");
    var pos: usize = 0;
    while (std.mem.indexOfPos(u8, pem, pos, begin_marker)) |begin| {
        const body_start = begin + begin_marker.len;
        const body_end = std.mem.indexOfPos(u8, pem, body_start, end_marker) orelse return error.MissingEndCertificateMarker;
        pos = body_end + end_marker.len;
        const encoded = pem[body_start..body_end];
        const der = try gpa.alloc(u8, encoded.len);
        defer gpa.free(der);
        const n = try decoder.decode(der, encoded);
        try addAnchor(bundle, gpa, der[0..n], now_sec);
    }
}

/// Add `der` as a trust anchor unless it fails `certShapeOk`. std's Bundle
/// keeps one certificate per subject (the first loaded), so a malformed root
/// allowed in would hide a well-formed root with the same subject; skipping it
/// here leaves the slot to the good one. A skipped root is logged at debug
/// level so an operator chasing UnknownCa can see it was dropped.
fn addAnchor(bundle: *Bundle, gpa: std.mem.Allocator, der: []const u8, now_sec: i64) !void {
    if (!certShapeOk(der)) {
        std.log.scoped(.cert_verify).debug("skipping malformed trust anchor ({d} bytes)", .{der.len});
        return;
    }
    const start: u32 = @intCast(bundle.bytes.items.len);
    try bundle.bytes.appendSlice(gpa, der);
    try bundle.parseCert(gpa, start, now_sec);
}

/// A copy of `src` without the certificates that fail `certShapeOk`.
fn withoutMalformed(gpa: std.mem.Allocator, src: *const Bundle, now_sec: i64) !Bundle {
    var out: Bundle = .empty;
    errdefer out.deinit(gpa);
    const bytes = src.bytes.items;
    var pos: usize = 0;
    while (pos < bytes.len) {
        const t = readTlv(bytes, pos, bytes.len) orelse break;
        try addAnchor(&out, gpa, bytes[pos..t.end], now_sec);
        pos = t.end;
    }
    return out;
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
        const now = std.Io.Clock.real.now(io);
        var raw: Bundle = .empty;
        defer raw.deinit(std.heap.page_allocator);
        try raw.rescan(std.heap.page_allocator, io, now);
        // std's loader keeps the first root per subject, malformed or not, so
        // a well-formed duplicate loaded after a malformed one is already
        // gone; dropping the malformed ones here at least keeps them out.
        system_bundle = try withoutMalformed(std.heap.page_allocator, &raw, now.toSeconds());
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

/// Parse `der` from a zero-padded copy in `buf` (at least der.len + pad_len).
fn parseUntrusted(buf: []u8, der: []const u8) Error!Certificate.Parsed {
    if (!certShapeOk(der)) return error.BadCertificate;
    if (buf.len < der.len + pad_len) return error.BadCertificate;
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

/// The trust anchor in `trust` named as `subject`'s issuer, or null.
/// Anchors were parsed by std when the bundle was loaded. Those loaded through
/// std's `parseCert` (`loadPemFile`, `systemTrustStore`) never went through
/// `certShapeOk`, so it runs here: a non-standard tag (say, a critical flag
/// tagged 0x21) would otherwise hide nameConstraints, unknown critical
/// extensions and basicConstraints from the checks below.
fn findAnchor(trust: *const Bundle, subject: Certificate.Parsed) Error!?Certificate.Parsed {
    const index = trust.find(subject.issuer()) orelse return null;
    const t = readTlv(trust.bytes.items, index, trust.bytes.items.len) orelse return error.BadCertificate;
    if (!certShapeOk(trust.bytes.items[index..t.end])) return error.BadCertificate;
    const cert: Certificate = .{ .buffer = trust.bytes.items, .index = index };
    return cert.parse() catch error.BadCertificate;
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
            // A DER BOOLEAN is one octet, 0x00 or 0xFF (X.690 §8.2, §11.1),
            // with the minimal one-octet length (01 01 xx, X.690 §10.1).
            if (val.end - val.start != 1 or val.start != oid.end + 2) return false;
            if (der[val.start] != 0x00 and der[val.start] != 0xff) return false;
            val = readTlv(der, val.end, ext.end) orelse return false;
        }
        if (val.id != 0x04 or val.end != ext.end) return false;
        // std maps the obsolete subjectAltName OID 2.5.29.7 (superseded by
        // 2.5.29.17 in the X.509 v3 drafts; RFC 2459, 3280 and 5280 never list
        // it) to subject_alt_name too and keeps whichever comes last, so it
        // would bypass the GeneralNames and repeat checks. No CA issues it.
        // Exact match: a longer OID such as 2.5.29.7.1 is a different extension.
        if (std.mem.eql(u8, der[oid.start..oid.end], &oid_obsolete_subject_alt_name)) return false;
        if (std.mem.eql(u8, der[oid.start..oid.end], &oid_subject_alt_name) and
            !generalNames(der[val.start..val.end])) return false;
        // RFC 5280 §4.2: at most one instance of each extension. std keeps the
        // last subjectAltName and findExtension the first of the others, so a
        // repeated extension could be read two ways.
        if (oidSeenBefore(der, exts.start, pos, der[oid.start..oid.end])) return false;
        pos = ext.end;
    }
    return true;
}

const oid_subject_alt_name = [_]u8{ 0x55, 0x1d, 0x11 };
const oid_obsolete_subject_alt_name = [_]u8{ 0x55, 0x1d, 0x07 };

/// True when an Extension in der[start..end] (already shape-checked) has `oid`.
fn oidSeenBefore(der: []const u8, start: usize, end: usize, oid: []const u8) bool {
    var pos = start;
    while (pos < end) {
        const ext = readTlv(der, pos, end) orelse return false;
        const id = readTlv(der, ext.start, ext.end) orelse return false;
        if (std.mem.eql(u8, der[id.start..id.end], oid)) return true;
        pos = ext.end;
    }
    return false;
}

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
const oid_ext_key_usage = [_]u8{ 0x55, 0x1d, 0x25 };
const oid_name_constraints = [_]u8{ 0x55, 0x1d, 0x1e };
const oid_any_ext_key_usage = [_]u8{ 0x55, 0x1d, 0x25, 0x00 };
const oid_kp_server_auth = [_]u8{ 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01 };

/// pathLenConstraint values at or above this are treated as unlimited.
const path_len_unlimited = std.math.maxInt(u32);

/// A parsed basicConstraints extension.
const BasicConstraints = struct { ca: bool, path_len: ?u32 };

/// BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE,
///                                 pathLenConstraint INTEGER (0..MAX) OPTIONAL }
/// Null when absent or malformed.
fn basicConstraints(parsed: Certificate.Parsed) ?BasicConstraints {
    const bc = findExtension(parsed, &oid_basic_constraints) orelse return null;
    const seq = expect(bc, 0, bc.len, 0x30) orelse return null;
    if (seq.end != bc.len) return null;
    var out: BasicConstraints = .{ .ca = false, .path_len = null };
    var pos = seq.start;
    if (pos < seq.end and bc[pos] == 0x01) {
        const ca = readTlv(bc, pos, seq.end) orelse return null;
        if (ca.end - ca.start != 1) return null;
        // DER (X.690 §11.1): TRUE is 0xFF. Any other non-zero octet is malformed.
        out.ca = switch (bc[ca.start]) {
            0xff => true,
            0x00 => false,
            else => return null,
        };
        pos = ca.end;
    }
    if (pos < seq.end) {
        const pl = expect(bc, pos, seq.end, 0x02) orelse return null;
        const digits = bc[pl.start..pl.end];
        if (digits.len == 0 or digits[0] & 0x80 != 0) return null; // negative
        var v: u64 = 0;
        for (digits) |d| {
            v = (v << 8) | d;
            if (v >= path_len_unlimited) break;
        }
        out.path_len = @intCast(@min(v, path_len_unlimited));
        pos = pl.end;
    }
    if (pos != seq.end) return null;
    return out;
}

/// An issuer the server presented, with `cas_below` non-self-issued CA
/// certificates between it and the leaf: basicConstraints cA=TRUE, no
/// pathLenConstraint smaller than `cas_below`, keyCertSign when keyUsage is
/// present, and serverAuth when extendedKeyUsage is present.
fn checkIssuer(parsed: Certificate.Parsed, cas_below: usize) Error!void {
    const bc = basicConstraints(parsed) orelse return error.BadCertificate;
    if (!bc.ca) return error.BadCertificate;
    if (bc.path_len) |limit| if (cas_below > limit) return error.BadCertificate;

    if (findExtension(parsed, &oid_key_usage)) |ku| {
        const bits = expect(ku, 0, ku.len, 0x03) orelse return error.BadCertificate;
        if (bits.end - bits.start < 2) return error.BadCertificate;
        // KeyUsage bit 5 (keyCertSign) is 0x04 in the first content octet.
        if (ku[bits.start + 1] & 0x04 == 0) return error.BadCertificate;
    }
    if (!ekuAllowsServerAuth(parsed)) return error.BadCertificate;
}

/// True when `parsed` has no extendedKeyUsage, or one that lists serverAuth
/// or anyExtendedKeyUsage. A malformed extension never allows anything.
fn ekuAllowsServerAuth(parsed: Certificate.Parsed) bool {
    const eku = findExtension(parsed, &oid_ext_key_usage) orelse return true;
    const seq = expect(eku, 0, eku.len, 0x30) orelse return false;
    if (seq.end != eku.len or seq.end == seq.start) return false;
    var pos = seq.start;
    var allowed = false;
    while (pos < seq.end) {
        const oid = expect(eku, pos, seq.end, 0x06) orelse return false;
        const v = eku[oid.start..oid.end];
        if (std.mem.eql(u8, v, &oid_kp_server_auth) or std.mem.eql(u8, v, &oid_any_ext_key_usage)) allowed = true;
        pos = oid.end;
    }
    return allowed;
}

/// True when `parsed` has a critical extension other than the ones this module
/// processes: basicConstraints, keyUsage, extendedKeyUsage, subjectAltName
/// (RFC 5280 §4.2: such a certificate MUST be rejected). std ignores the
/// critical flag. The DER was shape-checked by `certShapeOk`.
fn hasUnhandledCriticalExtension(parsed: Certificate.Parsed) bool {
    return unhandledCriticalAt(parsed.certificate.buffer, parsed.certificate.index);
}

fn unhandledCriticalAt(bytes: []const u8, index: usize) bool {
    const handled = [_][]const u8{ &oid_basic_constraints, &oid_key_usage, &oid_ext_key_usage, &oid_subject_alt_name };
    const cert = readTlv(bytes, index, bytes.len) orelse return true;
    const tbs = readTlv(bytes, cert.start, cert.end) orelse return true;
    var pos = tbs.start;
    while (pos < tbs.end) {
        const field = readTlv(bytes, pos, tbs.end) orelse return true;
        pos = field.end;
        if (field.id != 0xa3) continue;
        const exts = readTlv(bytes, field.start, field.end) orelse return true;
        var e = exts.start;
        while (e < exts.end) {
            const ext = readTlv(bytes, e, exts.end) orelse return true;
            e = ext.end;
            const oid = readTlv(bytes, ext.start, ext.end) orelse return true;
            const crit = readTlv(bytes, oid.end, ext.end) orelse return true;
            if (crit.id != 0x01) continue;
            // Anything but a one-octet DER BOOLEAN (minimal length 01 01 xx)
            // is malformed: fail closed.
            if (crit.end - crit.start != 1 or crit.start != oid.end + 2) return true;
            if (bytes[crit.start] == 0) continue;
            const id = bytes[oid.start..oid.end];
            for (handled) |h| {
                if (std.mem.eql(u8, id, h)) break;
            } else return true;
        }
    }
    return false;
}

/// Issuer and subject names are identical (RFC 5280 §6.1: self-issued
/// certificates do not count towards pathLenConstraint).
fn isSelfIssued(parsed: Certificate.Parsed) bool {
    return std.mem.eql(u8, parsed.issuer(), parsed.subject());
}

/// RFC 9525 §6: match the reference identity against the leaf's SANs.
/// The leaf must have passed certShapeOk, which checks the SAN's GeneralNames
/// and rejects the obsolete 2.5.29.7 that std also reads as subjectAltName.
fn verifyServerName(leaf: Certificate.Parsed, server_name: []const u8) Error!void {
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

// ---------------------------------------------------------------------------
// RSA chains and issuer constraints (RFC 5280 §4.2.1.3, §4.2.1.9, §4.2.1.12),
// using the fixtures from testdata/pki/rsa/gen.sh
// ---------------------------------------------------------------------------

const rsa_pki = struct {
    fn der(comptime name: []const u8) []const u8 {
        return @embedFile("testdata/pki/rsa/" ++ name ++ ".der");
    }

    /// Anchors: the RSA root, and a root with pathLenConstraint 0.
    fn trust(gpa: std.mem.Allocator) !Bundle {
        var b: Bundle = .empty;
        errdefer b.deinit(gpa);
        try addDerToBundle(&b, gpa, der("root"), 0);
        try addDerToBundle(&b, gpa, der("root_pl0"), 0);
        return b;
    }

    fn verify(store: *const Bundle, name: []const u8, ders: []const []const u8) Error!void {
        var buf: [4 * max_cert_len]u8 = undefined;
        return verifyChain(test_pki.body(&buf, ders), store, name, test_pki.now(std.testing.io));
    }
};

test "cert_verify: an RSA root, intermediate and leaf chain verifies" {
    const gpa = std.testing.allocator;
    var trust = try rsa_pki.trust(gpa);
    defer trust.deinit(gpa);
    const d = rsa_pki.der;
    try rsa_pki.verify(&trust, "localhost", &.{ d("leaf"), d("inter") });
    try rsa_pki.verify(&trust, "127.0.0.1", &.{ d("leaf"), d("inter") });
    // The server may also send the root.
    try rsa_pki.verify(&trust, "localhost", &.{ d("leaf"), d("inter"), d("root") });
    // The name and the anchor are still required.
    try std.testing.expectError(error.CertificateHostMismatch, rsa_pki.verify(&trust, "example.com", &.{ d("leaf"), d("inter") }));
    try std.testing.expectError(error.UnknownCa, rsa_pki.verify(&trust, "localhost", &.{d("leaf")}));
    var p256_only = try test_pki.trust(gpa);
    defer p256_only.deinit(gpa);
    try std.testing.expectError(error.UnknownCa, rsa_pki.verify(&p256_only, "localhost", &.{ d("leaf"), d("inter") }));
}

test "cert_verify: an issuer that is not a CA allowed to sign certificates is rejected" {
    const gpa = std.testing.allocator;
    var trust = try rsa_pki.trust(gpa);
    defer trust.deinit(gpa);
    const d = rsa_pki.der;
    const cases = [_][2][]const u8{
        .{ d("leaf_noca"), d("noca") }, // basicConstraints cA=FALSE
        .{ d("leaf_nobc"), d("nobc") }, // no basicConstraints
        .{ d("leaf_nokcs"), d("nokcs") }, // keyUsage without keyCertSign
    };
    for (cases) |c| try std.testing.expectError(error.BadCertificate, rsa_pki.verify(&trust, "localhost", &c));
}

test "cert_verify: extendedKeyUsage must allow serverAuth on the leaf and on issuers" {
    const gpa = std.testing.allocator;
    var trust = try rsa_pki.trust(gpa);
    defer trust.deinit(gpa);
    const d = rsa_pki.der;
    // Leaf: no EKU, serverAuth or anyExtendedKeyUsage are accepted.
    try rsa_pki.verify(&trust, "localhost", &.{ d("leaf_noeku"), d("inter") });
    try rsa_pki.verify(&trust, "localhost", &.{ d("leaf_anyeku"), d("inter") });
    // A client-authentication certificate cannot authenticate a server.
    try std.testing.expectError(error.BadCertificate, rsa_pki.verify(&trust, "localhost", &.{ d("leaf_clientauth"), d("inter") }));
    // Issuers: a CA restricted to serverAuth may issue server certificates;
    // one restricted to e-mail protection may not.
    try rsa_pki.verify(&trust, "localhost", &.{ d("leaf_ekuserver"), d("ekuserver") });
    try std.testing.expectError(error.BadCertificate, rsa_pki.verify(&trust, "localhost", &.{ d("leaf_ekuemail"), d("ekuemail") }));
}

test "cert_verify: pathLenConstraint bounds the CAs below an issuer or trust anchor" {
    const gpa = std.testing.allocator;
    var trust = try rsa_pki.trust(gpa);
    defer trust.deinit(gpa);
    const d = rsa_pki.der;
    // pathlen 0: the CA may issue only end-entity certificates.
    try std.testing.expectError(error.BadCertificate, rsa_pki.verify(&trust, "localhost", &.{ d("leaf_pl0_sub"), d("pl0_sub"), d("pl0") }));
    // pathlen 1 allows one CA below it.
    try rsa_pki.verify(&trust, "localhost", &.{ d("leaf_pl1_sub"), d("pl1_sub"), d("pl1") });
    // A self-issued certificate (key rollover) does not count.
    try rsa_pki.verify(&trust, "localhost", &.{ d("leaf_pl0_rollover"), d("pl0_rollover"), d("pl0") });
    // The anchor's own pathlen 0 applies too.
    try rsa_pki.verify(&trust, "localhost", &.{d("leaf_r0")});
    try std.testing.expectError(error.BadCertificate, rsa_pki.verify(&trust, "localhost", &.{ d("leaf_r0_inter"), d("r0_inter") }));
}

test "cert_verify: an RSA trust anchor with a malformed public key is refused" {
    const gpa = std.testing.allocator;
    const root = @embedFile("testdata/pki/rsa/root.der");
    // RSAPublicKey ::= SEQUENCE { modulus INTEGER, ... } inside the BIT STRING:
    // retag the modulus so std would misread it.
    const rsa_key_prefix = [_]u8{ 0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01 };
    const at = std.mem.indexOf(u8, root, &rsa_key_prefix) orelse return error.TestUnexpectedResult;
    var bad: [root.len]u8 = root[0..root.len].*;
    bad[at + 4] = 0x04;
    var b: Bundle = .empty;
    defer b.deinit(gpa);
    try std.testing.expectError(error.BadCertificate, addDerToBundle(&b, gpa, &bad, 0));
    try addDerToBundle(&b, gpa, root, 0);
}

test "cert_verify: a repeated extension is rejected" {
    // Repeat the leaf's first extension. Signature validity is irrelevant: the
    // shape check runs first.
    const leaf = test_pki.leaf;
    const cert = readTlv(leaf, 0, leaf.len).?;
    const tbs = readTlv(leaf, cert.start, cert.end).?;
    var pos = tbs.start;
    const ext_field_start = while (pos < tbs.end) {
        const f = readTlv(leaf, pos, tbs.end).?;
        if (f.id == 0xa3) break pos;
        pos = f.end;
    } else return error.TestUnexpectedResult;
    const ext_field = readTlv(leaf, ext_field_start, tbs.end).?;
    const exts = readTlv(leaf, ext_field.start, ext_field.end).?;
    const first = readTlv(leaf, exts.start, exts.end).?;
    const first_bytes = leaf[exts.start..first.end];

    var a: [max_cert_len]u8 = undefined;
    var b: [max_cert_len]u8 = undefined;
    var n: usize = 0;
    for ([_][]const u8{ leaf[exts.start..exts.end], first_bytes }) |part| {
        @memcpy(a[n..][0..part.len], part);
        n += part.len;
    }
    const new_exts = encodeTlv(&b, 0x30, a[0..n]);
    var c: [max_cert_len]u8 = undefined;
    const new_field = encodeTlv(&c, 0xa3, new_exts);
    n = 0;
    for ([_][]const u8{ leaf[tbs.start..ext_field_start], new_field }) |part| {
        @memcpy(a[n..][0..part.len], part);
        n += part.len;
    }
    const new_tbs = encodeTlv(&b, 0x30, a[0..n]);
    n = 0;
    for ([_][]const u8{ new_tbs, leaf[tbs.end..cert.end] }) |part| {
        @memcpy(a[n..][0..part.len], part);
        n += part.len;
    }
    const mutated = encodeTlv(&c, 0x30, a[0..n]);
    try std.testing.expect(!certShapeOk(mutated));
    // The same reconstruction without the repeat is accepted.
    try std.testing.expect(certShapeOk(leaf));
}

/// The leaf with its extension list replaced by `parts` concatenated.
fn leafWithExtensions(out: *[max_cert_len]u8, parts: []const []const u8) []const u8 {
    const leaf = test_pki.leaf;
    const cert = readTlv(leaf, 0, leaf.len).?;
    const tbs = readTlv(leaf, cert.start, cert.end).?;
    var pos = tbs.start;
    const ext_field_start = while (pos < tbs.end) {
        const f = readTlv(leaf, pos, tbs.end).?;
        if (f.id == 0xa3) break pos;
        pos = f.end;
    } else unreachable;
    var a: [max_cert_len]u8 = undefined;
    var b: [max_cert_len]u8 = undefined;
    var c: [max_cert_len]u8 = undefined;
    var n: usize = 0;
    for (parts) |part| {
        @memcpy(a[n..][0..part.len], part);
        n += part.len;
    }
    const new_exts = encodeTlv(&b, 0x30, a[0..n]);
    const new_field = encodeTlv(&c, 0xa3, new_exts);
    n = 0;
    for ([_][]const u8{ leaf[tbs.start..ext_field_start], new_field }) |part| {
        @memcpy(a[n..][0..part.len], part);
        n += part.len;
    }
    const new_tbs = encodeTlv(&b, 0x30, a[0..n]);
    n = 0;
    for ([_][]const u8{ new_tbs, leaf[tbs.end..cert.end] }) |part| {
        @memcpy(a[n..][0..part.len], part);
        n += part.len;
    }
    return encodeTlv(out, 0x30, a[0..n]);
}

test "cert_verify: the obsolete subjectAltName OID 2.5.29.7 is rejected (#117)" {
    const leaf = test_pki.leaf;
    const cert = readTlv(leaf, 0, leaf.len).?;
    const tbs = readTlv(leaf, cert.start, cert.end).?;
    var pos = tbs.start;
    const ext_field = while (pos < tbs.end) {
        const f = readTlv(leaf, pos, tbs.end).?;
        if (f.id == 0xa3) break f;
        pos = f.end;
    } else return error.TestUnexpectedResult;
    const exts = readTlv(leaf, ext_field.start, ext_field.end).?;
    // Split the leaf's extensions into those before the SAN, the SAN, and after.
    const san_oid = [_]u8{ 0x06, 0x03 } ++ oid_subject_alt_name;
    var san_start: usize = 0;
    var san_end: usize = 0;
    pos = exts.start;
    while (pos < exts.end) {
        const e = readTlv(leaf, pos, exts.end).?;
        if (std.mem.startsWith(u8, leaf[e.start..e.end], &san_oid)) {
            san_start = pos;
            san_end = e.end;
        }
        pos = e.end;
    }
    try std.testing.expect(san_end != 0);
    const before = leaf[exts.start..san_start];
    const san = leaf[san_start..san_end];
    const after = leaf[san_end..exts.end];
    var old_buf: [max_cert_len]u8 = undefined;
    @memcpy(old_buf[0..san.len], san);
    const old = old_buf[0..san.len];
    const at = std.mem.indexOf(u8, old, &san_oid).?;
    old[at + san_oid.len - 1] = 0x07;
    // The same value marked critical: 06 03 55 1d 07 01 01 ff 04 ...
    var crit_buf: [max_cert_len]u8 = undefined;
    const old_body = readTlv(old, 0, old.len).?;
    var crit_body: [max_cert_len]u8 = undefined;
    const oid_len = san_oid.len;
    @memcpy(crit_body[0..oid_len], old[old_body.start..][0..oid_len]);
    @memcpy(crit_body[oid_len..][0..3], &[_]u8{ 0x01, 0x01, 0xff });
    const rest = old[old_body.start + oid_len .. old_body.end];
    @memcpy(crit_body[oid_len + 3 ..][0..rest.len], rest);
    const crit = encodeTlv(&crit_buf, 0x30, crit_body[0 .. oid_len + 3 + rest.len]);

    var out: [max_cert_len]u8 = undefined;
    // Rebuilding with the original extensions is accepted.
    try std.testing.expect(certShapeOk(leafWithExtensions(&out, &.{ before, san, after })));
    // Only 2.5.29.7, non-critical or critical.
    try std.testing.expect(!certShapeOk(leafWithExtensions(&out, &.{ before, old, after })));
    try std.testing.expect(!certShapeOk(leafWithExtensions(&out, &.{ before, crit, after })));
    // Both OIDs, in either order.
    try std.testing.expect(!certShapeOk(leafWithExtensions(&out, &.{ before, san, old, after })));
    try std.testing.expect(!certShapeOk(leafWithExtensions(&out, &.{ before, old, san, after })));
    // OID 2.5.29.7.1 (55 1d 07 01) only shares a prefix: an unknown
    // non-critical extension, accepted, and not a repeat of the SAN.
    var ext4_body: [max_cert_len]u8 = undefined;
    const ext4_oid = [_]u8{ 0x06, 0x04, 0x55, 0x1d, 0x07, 0x01 };
    @memcpy(ext4_body[0..ext4_oid.len], &ext4_oid);
    const value = old[old_body.start + oid_len .. old_body.end];
    @memcpy(ext4_body[ext4_oid.len..][0..value.len], value);
    var ext4_buf: [max_cert_len]u8 = undefined;
    const ext4 = encodeTlv(&ext4_buf, 0x30, ext4_body[0 .. ext4_oid.len + value.len]);
    try std.testing.expect(certShapeOk(leafWithExtensions(&out, &.{ before, ext4, after })));
    try std.testing.expect(certShapeOk(leafWithExtensions(&out, &.{ before, san, ext4, after })));
}

test "cert_verify: an issuer with nameConstraints is rejected (not processed yet)" {
    const gpa = std.testing.allocator;
    var trust = try rsa_pki.trust(gpa);
    defer trust.deinit(gpa);
    const d = rsa_pki.der;
    // nc is constrained to corp.example and issued a localhost leaf.
    try std.testing.expectError(error.BadCertificate, rsa_pki.verify(&trust, "localhost", &.{ d("leaf_nc"), d("nc") }));
}

test "cert_verify: a certificate with an unhandled critical extension is rejected" {
    const gpa = std.testing.allocator;
    var trust = try rsa_pki.trust(gpa);
    defer trust.deinit(gpa);
    const d = rsa_pki.der;
    try std.testing.expectError(error.BadCertificate, rsa_pki.verify(&trust, "localhost", &.{ d("leaf_crit"), d("inter") }));
    // The same leaf profile without it verifies (leaf.der).
    try rsa_pki.verify(&trust, "localhost", &.{ d("leaf"), d("inter") });
}

test "cert_verify: a trust anchor whose extendedKeyUsage excludes serverAuth does not authenticate servers" {
    const gpa = std.testing.allocator;
    var trust: Bundle = .empty;
    defer trust.deinit(gpa);
    try addDerToBundle(&trust, gpa, rsa_pki.der("root_ekuemail"), 0);
    try std.testing.expectError(error.BadCertificate, rsa_pki.verify(&trust, "localhost", &.{rsa_pki.der("leaf_root_ekuemail")}));
}

test "cert_verify: basicConstraints cA is TRUE only as the DER octet 0xFF" {
    const inter = @embedFile("testdata/pki/rsa/inter.der");
    // extnValue of basicConstraints CA:TRUE: SEQUENCE { BOOLEAN 0xFF }.
    const bc_true = [_]u8{ 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff };
    const at = std.mem.indexOf(u8, inter, &bc_true) orelse return error.TestUnexpectedResult;
    var buf: [max_cert_len + pad_len]u8 = undefined;
    try checkIssuer(try parseUntrusted(&buf, inter), 0);
    var m: [inter.len]u8 = inter.*;
    for ([_]u8{ 0x01, 0x80, 0xfe }) |v| {
        m[at + bc_true.len - 1] = v;
        try std.testing.expectError(error.BadCertificate, checkIssuer(try parseUntrusted(&buf, &m), 0));
    }
}

test "cert_verify: an issuer with non-critical nameConstraints is rejected too" {
    const gpa = std.testing.allocator;
    var trust = try rsa_pki.trust(gpa);
    defer trust.deinit(gpa);
    const d = rsa_pki.der;
    // Not caught by the critical-extension rule, only by the nameConstraints one.
    try std.testing.expectError(error.BadCertificate, rsa_pki.verify(&trust, "localhost", &.{ d("leaf_nc_noncrit"), d("nc_noncrit") }));
}

test "cert_verify: a trust anchor with nameConstraints or an unhandled critical extension is rejected" {
    const gpa = std.testing.allocator;
    const d = rsa_pki.der;
    const cases = [_][2][]const u8{
        .{ d("root_nc"), d("leaf_root_nc") }, // critical nameConstraints
        .{ d("root_nc_noncrit"), d("leaf_root_nc_noncrit") }, // non-critical nameConstraints
        .{ d("root_crit"), d("leaf_root_crit") }, // unknown critical extension
    };
    for (cases) |c| {
        var trust: Bundle = .empty;
        defer trust.deinit(gpa);
        try addDerToBundle(&trust, gpa, c[0], 0);
        try std.testing.expectError(error.BadCertificate, rsa_pki.verify(&trust, "localhost", &.{c[1]}));
        // Sending the anchor along changes nothing.
        try std.testing.expectError(error.BadCertificate, rsa_pki.verify(&trust, "localhost", &.{ c[1], c[0] }));
    }
}

test "cert_verify: a name-constrained CA that is itself trusted cannot skip the issuer rule" {
    const gpa = std.testing.allocator;
    const d = rsa_pki.der;
    const cases = [_][2][]const u8{
        .{ d("nc"), d("leaf_nc") },
        .{ d("nc_noncrit"), d("leaf_nc_noncrit") },
    };
    for (cases) |c| {
        var trust = try rsa_pki.trust(gpa);
        defer trust.deinit(gpa);
        try addDerToBundle(&trust, gpa, c[0], 0);
        // findAnchor matches the constrained CA directly as the leaf's issuer.
        try std.testing.expectError(error.BadCertificate, rsa_pki.verify(&trust, "localhost", &.{ c[1], c[0] }));
        try std.testing.expectError(error.BadCertificate, rsa_pki.verify(&trust, "localhost", &.{c[1]}));
    }
}

/// A certificate-shaped DER blob, SEQUENCE { SEQUENCE { [3] { SEQUENCE {
/// Extension { nameConstraints, critical, extnValue } } } } }, with `crit`
/// as the full critical TLV. Returns the cert and its [3] field.
fn testCritCert(buf: *[4][64]u8, crit: []const u8) struct { cert: []const u8, field: []const u8 } {
    var content: [32]u8 = undefined;
    const parts = [_][]const u8{ &.{ 0x06, 0x03, 0x55, 0x1d, 0x1e }, crit, &.{ 0x04, 0x02, 0x30, 0x00 } };
    var n: usize = 0;
    for (parts) |p| {
        @memcpy(content[n..][0..p.len], p);
        n += p.len;
    }
    const ext = encodeTlv(&buf[0], 0x30, content[0..n]);
    const exts = encodeTlv(&buf[1], 0x30, ext);
    const field = encodeTlv(&buf[2], 0xa3, exts);
    const tbs = encodeTlv(&buf[3], 0x30, field);
    const cert = encodeTlv(&buf[0], 0x30, tbs);
    return .{ .cert = cert, .field = field };
}

test "cert_verify: a critical flag that is not a one-octet DER BOOLEAN fails closed" {
    var buf: [4][64]u8 = undefined;
    // Two-octet BOOLEAN: malformed, so neither the shape check nor the
    // critical-extension scan may read it as "not critical".
    for ([_][]const u8{ &.{ 0x01, 0x02, 0x00, 0xff }, &.{ 0x01, 0x02, 0x00, 0x00 }, &.{ 0x01, 0x00 } }) |crit| {
        const t = testCritCert(&buf, crit);
        try std.testing.expect(!extensions(t.field, readTlv(t.field, 0, t.field.len).?));
        try std.testing.expect(unhandledCriticalAt(t.cert, 0));
    }
    // One octet, but neither 0x00 nor 0xFF: not DER.
    {
        const t = testCritCert(&buf, &.{ 0x01, 0x01, 0x01 });
        try std.testing.expect(!extensions(t.field, readTlv(t.field, 0, t.field.len).?));
    }
    // One octet with a non-minimal long-form length (01 81 01 ff): not DER.
    {
        const t = testCritCert(&buf, &.{ 0x01, 0x81, 0x01, 0xff });
        try std.testing.expect(!extensions(t.field, readTlv(t.field, 0, t.field.len).?));
        try std.testing.expect(unhandledCriticalAt(t.cert, 0));
    }
    // Well-formed FALSE and TRUE.
    {
        const t = testCritCert(&buf, &.{ 0x01, 0x01, 0x00 });
        try std.testing.expect(extensions(t.field, readTlv(t.field, 0, t.field.len).?));
        try std.testing.expect(!unhandledCriticalAt(t.cert, 0));
    }
    {
        const t = testCritCert(&buf, &.{ 0x01, 0x01, 0xff });
        try std.testing.expect(extensions(t.field, readTlv(t.field, 0, t.field.len).?));
        try std.testing.expect(unhandledCriticalAt(t.cert, 0));
    }
}

test "cert_verify: a trust anchor with a malformed cA flag keeps no unlimited pathLen" {
    const gpa = std.testing.allocator;
    const d = rsa_pki.der;
    const root = @embedFile("testdata/pki/rsa/root_pl0.der");
    // extnValue of basicConstraints CA:TRUE, pathlen:0.
    const bc = [_]u8{ 0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0x00 };
    const at = std.mem.indexOf(u8, root, &bc) orelse return error.TestUnexpectedResult;
    var m: [root.len]u8 = root[0..root.len].*;
    m[at + 4] = 0x01; // cA BOOLEAN 0x01: not DER
    var trust: Bundle = .empty;
    defer trust.deinit(gpa);
    try addDerToBundle(&trust, gpa, &m, 0);
    // The sub-CA would exceed pathlen 0 if it were read; a malformed anchor is refused.
    try std.testing.expectError(error.BadCertificate, rsa_pki.verify(&trust, "localhost", &.{ d("leaf_r0_inter"), d("r0_inter") }));
    try std.testing.expectError(error.BadCertificate, rsa_pki.verify(&trust, "localhost", &.{d("leaf_r0")}));
}

/// Add `der` the way std's PEM and system-store loaders do (`parseCert`
/// only), skipping the `certShapeOk` check in `addDerToBundle`.
fn addViaStdParseCert(bundle: *Bundle, gpa: std.mem.Allocator, der: []const u8) !void {
    const start: u32 = @intCast(bundle.bytes.items.len);
    try bundle.bytes.appendSlice(gpa, der);
    try bundle.parseCert(gpa, start, 0);
}

/// `der` with every critical flag (01 01 FF before the extnValue OCTET STRING)
/// retagged 0x21, which std still reads as BOOLEAN but `certShapeOk` refuses.
fn retagCritical(comptime der: []const u8) [der.len]u8 {
    var m: [der.len]u8 = der[0..der.len].*;
    var i: usize = 0;
    var n: usize = 0;
    while (std.mem.indexOfPos(u8, &m, i, &.{ 0x01, 0x01, 0xff, 0x04 })) |at| : (i = at + 4) {
        m[at] = 0x21;
        n += 1;
    }
    std.debug.assert(n > 0);
    return m;
}

test "cert_verify #118: an anchor loaded through std parseCert gets the shape check" {
    const gpa = std.testing.allocator;
    const d = rsa_pki.der;
    // The unpatched anchor loaded the same way still works.
    {
        var trust: Bundle = .empty;
        defer trust.deinit(gpa);
        try addViaStdParseCert(&trust, gpa, d("root_pl0"));
        try rsa_pki.verify(&trust, "localhost", &.{d("leaf_r0")});
    }
    const root_nc = retagCritical(d("root_nc"));
    const root_crit = retagCritical(d("root_crit"));
    const root_pl0 = retagCritical(d("root_pl0"));
    const cases = [_][3][]const u8{
        .{ &root_nc, d("leaf_root_nc"), "" }, // nameConstraints hidden
        .{ &root_crit, d("leaf_root_crit"), "" }, // unknown critical extension hidden
        .{ &root_pl0, d("leaf_r0_inter"), d("r0_inter") }, // pathLen 0 hidden
    };
    for (cases) |c| {
        var trust: Bundle = .empty;
        defer trust.deinit(gpa);
        try addViaStdParseCert(&trust, gpa, c[0]);
        const chain: []const []const u8 = if (c[2].len == 0) &.{c[1]} else &.{ c[1], c[2] };
        try std.testing.expectError(error.BadCertificate, rsa_pki.verify(&trust, "localhost", chain));
    }
}

test "cert_verify #118: an anchor with explicit cA FALSE keeps its pathLenConstraint" {
    const gpa = std.testing.allocator;
    const root = @embedFile("testdata/pki/rsa/root_pl0.der");
    const d = rsa_pki.der;
    // extnValue of basicConstraints CA:TRUE, pathlen:0.
    const bc = [_]u8{ 0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0x00 };
    const at = std.mem.indexOf(u8, root, &bc) orelse return error.TestUnexpectedResult;
    var m: [root.len]u8 = root[0..root.len].*;
    m[at + 4] = 0x00; // explicit cA FALSE, pathlen still 0
    var trust: Bundle = .empty;
    defer trust.deinit(gpa);
    try addDerToBundle(&trust, gpa, &m, 0);
    // Not rejected outright: a direct leaf still verifies.
    try rsa_pki.verify(&trust, "localhost", &.{d("leaf_r0")});
    // But a sub-CA below it exceeds pathlen 0.
    try std.testing.expectError(error.BadCertificate, rsa_pki.verify(&trust, "localhost", &.{ d("leaf_r0_inter"), d("r0_inter") }));
}

/// `der` as a PEM CERTIFICATE block, owned by the caller.
fn pemBlock(gpa: std.mem.Allocator, der: []const u8) ![]u8 {
    const enc = std.base64.standard.Encoder;
    const b64 = try gpa.alloc(u8, enc.calcSize(der.len));
    defer gpa.free(b64);
    _ = enc.encode(b64, der);
    return std.fmt.allocPrint(gpa, "-----BEGIN CERTIFICATE-----\n{s}\n-----END CERTIFICATE-----\n", .{b64});
}

test "cert_verify #120: a malformed root does not hide a good root with the same subject" {
    const gpa = std.testing.allocator;
    const d = rsa_pki.der;
    const bad = retagCritical(d("root_pl0"));
    const pem_bad = try pemBlock(gpa, &bad);
    defer gpa.free(pem_bad);
    const pem_good = try pemBlock(gpa, d("root_pl0"));
    defer gpa.free(pem_good);
    const pem = try std.mem.concat(gpa, u8, &.{ pem_bad, pem_good });
    defer gpa.free(pem);
    var trust: Bundle = .empty;
    defer trust.deinit(gpa);
    try addPemToBundle(&trust, gpa, pem, 0);
    try std.testing.expectEqual(@as(u32, 1), trust.map.count());
    try rsa_pki.verify(&trust, "localhost", &.{d("leaf_r0")});
    // The pathLen 0 of the good root still applies.
    try std.testing.expectError(error.BadCertificate, rsa_pki.verify(&trust, "localhost", &.{ d("leaf_r0_inter"), d("r0_inter") }));
}

test "cert_verify #120: malformed roots loaded by std are dropped from the system store copy" {
    const gpa = std.testing.allocator;
    const d = rsa_pki.der;
    const bad = retagCritical(d("root_nc"));
    var raw: Bundle = .empty;
    defer raw.deinit(gpa);
    try addViaStdParseCert(&raw, gpa, &bad);
    try addViaStdParseCert(&raw, gpa, d("root_pl0"));
    var clean = try withoutMalformed(gpa, &raw, 0);
    defer clean.deinit(gpa);
    try std.testing.expectEqual(@as(u32, 1), clean.map.count());
    try std.testing.expectError(error.UnknownCa, rsa_pki.verify(&clean, "localhost", &.{d("leaf_root_nc")}));
    try rsa_pki.verify(&clean, "localhost", &.{d("leaf_r0")});
}
