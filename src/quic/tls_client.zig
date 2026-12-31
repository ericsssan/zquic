//! Client-side TLS 1.3 state machine for QUIC test framework.
//!
//! Mirrors TlsServer in tls.zig — same key schedule, same message format —
//! but drives the client side: produces ClientHello, processes ServerHello +
//! EncryptedExtensions + Certificate + CertificateVerify + Finished, builds
//! client Finished.
//!
//! Server authentication is on by default (`verify_peer`): the certificate chain
//! must lead to a root in `trust_store`, be within its validity period, and the
//! leaf must match `server_name` (RFC 9525; see cert_verify.zig); CertificateVerify
//! must be signed by the leaf key (RFC 8446 §4.4.3: ECDSA P-256/P-384, RSA-PSS,
//! Ed25519). Turning `verify_peer` off is for tests and interop only. Always
//! verifies server Finished.

const std = @import("std");
const crypto = @import("crypto.zig");
const packet_mod = @import("packet.zig");
const transport_params = @import("transport_params.zig");
const tls = @import("tls.zig");
const cert_verify = @import("cert_verify.zig");
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;
const Sha256 = std.crypto.hash.sha2.Sha256;
const Hmac256 = std.crypto.auth.hmac.sha2.HmacSha256;
const X25519 = std.crypto.dh.X25519;

// TLS constants (matching tls.zig)
const TLS_VERSION_LEGACY: u16 = 0x0303;
const TLS_VERSION_1_3: u16 = 0x0304;
const HS_CLIENT_HELLO: u8 = 1;
const HS_SERVER_HELLO: u8 = 2;
const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
const HS_CERTIFICATE: u8 = 11;
const HS_CERTIFICATE_VERIFY: u8 = 15;
const HS_FINISHED: u8 = 20;
const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_PRE_SHARED_KEY: u16 = 0x0029;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_KEY_SHARE: u16 = 0x0033;
const EXT_QUIC_TRANSPORT_PARAMS: u16 = 0x0039;
const GROUP_X25519: u16 = 0x001d;
const CIPHER_AES_128_GCM: u16 = @backingInt(crypto.CipherSuite.aes_128_gcm);
const CIPHER_CHACHA20: u16 = @backingInt(crypto.CipherSuite.chacha20_poly1305);

pub const TlsClientState = enum(u8) {
    idle,
    wait_server_hello,
    wait_encrypted,
    established,
};

/// The next server handshake message the client will accept in the Handshake
/// epoch (RFC 8446 §4.4, §A.1). Anything else is `unexpected_message`.
///
///   full handshake:   EncryptedExtensions → Certificate → CertificateVerify → Finished
///   PSK resumption:   EncryptedExtensions → Finished
pub const HsExpect = enum(u8) {
    encrypted_extensions,
    certificate,
    certificate_verify,
    finished,
};

/// Opaque session ticket for PSK resumption across connections.
pub const SessionTicket = struct {
    identity: [256]u8,
    identity_len: u16,
    psk: [32]u8,
    age_add: u32,
    cipher: crypto.CipherSuite,
    received_ns: i64,
    /// Server's initial_max_streams_bidi from the previous session's transport
    /// parameters.  Stored so the client can open streams as 0-RTT early data
    /// before the new handshake completes (RFC 9001 §4.6.1 / RFC 9000 §7.4.1).
    max_streams_bidi: u64 = 0,
    /// The other limits of the previous session on what the client sends, which
    /// apply to 0-RTT early data (RFC 9000 §7.4.1).
    max_streams_uni: u64 = 0,
    max_data: u64 = 0,
    max_stream_data_bidi_local: u64 = 0,
    max_stream_data_bidi_remote: u64 = 0,
    max_stream_data_uni: u64 = 0,
    max_udp_payload_size: u64 = 65527,
    /// Server name of the session that issued the ticket, and whether that
    /// session authenticated the server (certificate verified, or resumed from a
    /// verified ticket). A resumed handshake has no Certificate, so the ticket is
    /// its only authentication: it is offered only to the same name, and, with
    /// verification on, only if it was verified (RFC 8446 §4.6.1).
    server_name: [255]u8 = @splat(0),
    server_name_len: u8 = 0,
    verified: bool = false,
    /// Identity of the trust store `verified` was established under
    /// (cert_verify.trustStoreId); a client with a different store does not
    /// resume from the ticket.
    trust_store_id: [32]u8 = @splat(0),
};

pub const TlsClient = struct {
    state: TlsClientState,
    ecdh_kp: X25519.KeyPair,
    client_random: [32]u8,
    legacy_session_id: [32]u8,
    session_id_len: u8,
    transcript: Sha256,

    // Key schedule
    handshake_secret: [32]u8,
    master_secret: [32]u8,
    client_hs_secret: [32]u8,
    server_hs_secret: [32]u8,
    client_app_secret: [32]u8,
    server_app_secret: [32]u8,

    // Derived QUIC packet keys
    handshake_keys: tls.HandshakeKeys,
    app_keys: tls.AppKeys,

    negotiated_cipher: crypto.CipherSuite,
    quic_version: u32,
    peer_transport_params: transport_params.TransportParams,

    // Our transport parameters to send in ClientHello (set by Connection).
    our_transport_params: transport_params.TransportParams = .{},

    // ALPN to offer in ClientHello.
    alpn: [32]u8 = @as([32]u8, @splat(0)),
    alpn_len: u8 = 0,

    // PSK / session resumption fields
    resumption_master_secret: [32]u8,
    /// Received session ticket (opaque identity for PSK extension).
    ticket_identity: [256]u8 = @as([256]u8, @splat(0)),
    ticket_identity_len: u16 = 0,
    /// PSK derived from resumption_master_secret + ticket_nonce.
    ticket_psk: [32]u8 = @as([32]u8, @splat(0)),
    /// Obfuscated ticket age (from NewSessionTicket.ticket_age_add).
    ticket_age_add: u32 = 0,
    /// Timestamp (ns) when ticket was received — used to compute ticket age.
    ticket_received_ns: i64 = 0,
    /// Current time in nanoseconds (set by the connection layer before
    /// processCrypto); stamps received tickets and computes their age.
    current_time_ns: i64 = 0,
    /// Offer early_data when resuming with a ticket. Off gives a 1-RTT
    /// resumption.
    offer_early_data: bool = true,
    /// True when a valid session ticket is stored and can be used for PSK.
    has_ticket: bool = false,
    /// Server name and verification status bound to the stored ticket (see
    /// SessionTicket.server_name / .verified).
    ticket_server_name: [255]u8 = @splat(0),
    ticket_server_name_len: u8 = 0,
    ticket_verified: bool = false,
    ticket_trust_store_id: [32]u8 = @splat(0),
    /// True once this session authenticated the server: its certificate was
    /// verified, or it resumed from a verified ticket. Stamped on tickets it issues.
    session_verified: bool = false,
    /// Trust store digest (cert_verify.trustStoreId) recorded when
    /// `session_verified` was set, so a ticket names the anchors the server was
    /// actually verified under, even if the store changes before getTicket.
    session_trust_store_id: [32]u8 = @splat(0),
    /// Trust store digest taken when the Certificate chain was verified; copied
    /// to `session_trust_store_id` once CertificateVerify succeeds.
    chain_trust_store_id: [32]u8 = @splat(0),
    /// Stored ticket to offer in the next ClientHello (set externally).
    /// When set, buildClientHello includes pre_shared_key extension.
    offer_ticket: bool = false,
    /// 0-RTT: client_early_traffic_secret derived after ClientHello when offering PSK.
    client_early_traffic_secret: [32]u8 = @as([32]u8, @splat(0)),
    /// 0-RTT packet keys (derived from client_early_traffic_secret).
    early_keys: ?crypto.PacketKeys = null,

    // CRYPTO data accumulation buffer (matches TlsServer pattern for fragmented data).
    read_buf: [32 * 1024]u8,
    read_len: usize,
    /// Bytes of read_buf already fed to processHandshakeMessages (and added to
    /// transcript).  Prevents re-adding messages when Handshake CRYPTO arrives in
    /// multiple packets.
    hs_processed_len: usize,
    crypto_bytes_total: u32,

    /// Authenticate the server (default): the Certificate chain must verify
    /// against `trust_store` and match `server_name` (cert_verify.verifyChain),
    /// and CertificateVerify must be signed by the leaf key (RFC 8446 §4.4.3).
    /// Setting this to false accepts ANY server — tests and interop only; the
    /// Connection API exposes it only as `Config.insecure_skip_server_verification`.
    verify_peer: bool = true,
    /// Trust anchors for the server's chain. With `verify_peer` and no store,
    /// every certificate is rejected (unknown_ca).
    trust_store: ?*const cert_verify.Bundle = null,
    /// Reference identity: a DNS name (also sent as SNI) or an IP literal.
    server_name: [255]u8 = @splat(0),
    server_name_len: u8 = 0,
    /// Wall-clock seconds used for certificate validity checks; refreshed from
    /// the real-time clock in processCrypto unless `fixed_now_sec` is set.
    now_sec: i64 = 0,
    /// Pin the validity-check clock (tests).
    fixed_now_sec: ?i64 = null,
    /// The leaf certificate, up to the size verifyChain accepts.
    server_leaf_der: [cert_verify.max_cert_len]u8 = undefined,
    server_leaf_der_len: usize = 0,

    /// Next handshake message accepted in the Handshake epoch (RFC 8446 §4.4).
    hs_expect: HsExpect = .encrypted_extensions,
    /// True when the server selected our PSK in ServerHello (pre_shared_key
    /// extension). Only then may it skip Certificate/CertificateVerify.
    psk_accepted: bool = false,
    /// True once the server's CertificateVerify signature has been verified
    /// against the leaf certificate. With `verify_peer`, Finished is rejected
    /// unless this is set.
    cert_verified: bool = false,
    /// True once EncryptedExtensions carried a decodable
    /// quic_transport_parameters extension (RFC 9001 §8.2).
    has_peer_transport_params: bool = false,

    /// Set the server name used for SNI and certificate name checks.
    pub fn setServerName(self: *TlsClient, name: []const u8) error{ServerNameTooLong}!void {
        if (name.len > self.server_name.len) return error.ServerNameTooLong;
        @memcpy(self.server_name[0..name.len], name);
        self.server_name_len = @intCast(name.len);
    }

    /// Copy configuration (not handshake state) from `old` into a fresh client
    /// that restarts the handshake after a Retry or Version Negotiation.
    pub fn carryConfig(self: *TlsClient, old: *const TlsClient) void {
        self.our_transport_params = old.our_transport_params;
        self.verify_peer = old.verify_peer;
        self.trust_store = old.trust_store;
        self.server_name = old.server_name;
        self.server_name_len = old.server_name_len;
        self.fixed_now_sec = old.fixed_now_sec;
    }

    fn serverName(self: *const TlsClient) []const u8 {
        return self.server_name[0..self.server_name_len];
    }

    pub fn init(io: std.Io) TlsClient {
        const ecdh_kp = X25519.KeyPair.generate(io);
        var random: [32]u8 = undefined;
        io.random(&random);
        var session_id: [32]u8 = undefined;
        io.random(&session_id);

        return .{
            .state = .idle,
            .ecdh_kp = ecdh_kp,
            .client_random = random,
            .legacy_session_id = session_id,
            // RFC 9001 §8.4: legacy_session_id MUST be zero-length in QUIC.
            .session_id_len = 0,
            .transcript = Sha256.init(.{}),
            .handshake_secret = @as([32]u8, @splat(0)),
            .master_secret = @as([32]u8, @splat(0)),
            .client_hs_secret = @as([32]u8, @splat(0)),
            .server_hs_secret = @as([32]u8, @splat(0)),
            .client_app_secret = @as([32]u8, @splat(0)),
            .server_app_secret = @as([32]u8, @splat(0)),
            .handshake_keys = undefined,
            .app_keys = undefined,
            .negotiated_cipher = .aes_128_gcm,
            .quic_version = packet_mod.QUIC_VERSION_1,
            .peer_transport_params = .{},
            .resumption_master_secret = @as([32]u8, @splat(0)),
            .read_buf = undefined,
            .read_len = 0,
            .hs_processed_len = 0,
            .crypto_bytes_total = 0,
        };
    }

    // -----------------------------------------------------------------------
    // ClientHello
    // -----------------------------------------------------------------------

    /// Build a TLS ClientHello handshake message. Returns bytes written.
    /// The message includes X25519 key share, AES-128-GCM cipher suite, and
    /// QUIC transport parameters.
    pub fn buildClientHello(self: *TlsClient, out: []u8) usize {
        // RFC 8446 §4.6.1: only resume with a ticket issued for this server, and,
        // when authenticating the server, only one from a verified session —
        // otherwise drop it and do a full, verified handshake.
        if (self.offer_ticket and self.has_ticket and !self.ticketUsable()) self.dropTicket();

        var pos: usize = 4; // skip handshake header, fill later

        // legacy_version (0x0303)
        std.mem.writeInt(u16, out[pos..][0..2], TLS_VERSION_LEGACY, .big);
        pos += 2;

        // client_random (32 bytes)
        @memcpy(out[pos..][0..32], &self.client_random);
        pos += 32;

        // legacy_session_id
        out[pos] = self.session_id_len;
        pos += 1;
        @memcpy(out[pos..][0..self.session_id_len], self.legacy_session_id[0..self.session_id_len]);
        pos += self.session_id_len;

        // cipher_suites: AES-128-GCM + ChaCha20-Poly1305 (4 bytes each = 8 bytes total)
        std.mem.writeInt(u16, out[pos..][0..2], 4, .big);
        pos += 2;
        std.mem.writeInt(u16, out[pos..][0..2], CIPHER_AES_128_GCM, .big);
        pos += 2;
        std.mem.writeInt(u16, out[pos..][0..2], CIPHER_CHACHA20, .big);
        pos += 2;

        // compression_methods: null only
        out[pos] = 1;
        pos += 1;
        out[pos] = 0x00;
        pos += 1;

        // Extensions
        const ext_start = pos;
        pos += 2; // placeholder for total extensions length

        // supported_versions (0x002b): TLS 1.3
        std.mem.writeInt(u16, out[pos..][0..2], EXT_SUPPORTED_VERSIONS, .big);
        pos += 2;
        std.mem.writeInt(u16, out[pos..][0..2], 3, .big); // ext data = 3 bytes
        pos += 2;
        out[pos] = 2; // list length = 2 bytes (one version)
        pos += 1;
        std.mem.writeInt(u16, out[pos..][0..2], TLS_VERSION_1_3, .big);
        pos += 2;

        // signature_algorithms (0x000d): required by RFC 8446 §9.2
        {
            const algs = [_]u16{
                0x0403, // ecdsa_secp256r1_sha256
                0x0804, // rsa_pss_rsae_sha256
                0x0401, // rsa_pkcs1_sha256
                0x0503, // ecdsa_secp384r1_sha384
                0x0805, // rsa_pss_rsae_sha384
                0x0806, // rsa_pss_rsae_sha512
                0x0807, // ed25519
            };
            std.mem.writeInt(u16, out[pos..][0..2], 0x000d, .big);
            pos += 2;
            std.mem.writeInt(u16, out[pos..][0..2], @intCast(2 + algs.len * 2), .big);
            pos += 2;
            std.mem.writeInt(u16, out[pos..][0..2], @intCast(algs.len * 2), .big);
            pos += 2;
            for (algs) |alg| {
                std.mem.writeInt(u16, out[pos..][0..2], alg, .big);
                pos += 2;
            }
        }

        // supported_groups (0x000a): list groups for which we can do key exchange.
        // RFC 8446 §4.2.7: must include all groups offered in key_share.
        {
            const groups = [_]u16{0x001d}; // X25519
            std.mem.writeInt(u16, out[pos..][0..2], 0x000a, .big);
            pos += 2;
            std.mem.writeInt(u16, out[pos..][0..2], @intCast(2 + groups.len * 2), .big);
            pos += 2;
            std.mem.writeInt(u16, out[pos..][0..2], @intCast(groups.len * 2), .big);
            pos += 2;
            for (groups) |g| {
                std.mem.writeInt(u16, out[pos..][0..2], g, .big);
                pos += 2;
            }
        }

        // key_share (0x0033): X25519 public key
        std.mem.writeInt(u16, out[pos..][0..2], EXT_KEY_SHARE, .big);
        pos += 2;
        // ext data: ks_list_len(2) + group(2) + key_len(2) + key(32) = 38
        std.mem.writeInt(u16, out[pos..][0..2], 38, .big);
        pos += 2;
        // client_shares list: group(2) + key_len(2) + key(32) = 36
        std.mem.writeInt(u16, out[pos..][0..2], 36, .big);
        pos += 2;
        std.mem.writeInt(u16, out[pos..][0..2], GROUP_X25519, .big);
        pos += 2;
        std.mem.writeInt(u16, out[pos..][0..2], 32, .big);
        pos += 2;
        @memcpy(out[pos..][0..32], &self.ecdh_kp.public_key);
        pos += 32;

        // server_name (0x0000, RFC 6066 §3): DNS names only, never IP literals.
        if (self.server_name_len > 0 and !isIpLiteral(self.serverName())) {
            const name = self.serverName();
            std.mem.writeInt(u16, out[pos..][0..2], EXT_SERVER_NAME, .big);
            std.mem.writeInt(u16, out[pos + 2 ..][0..2], @intCast(2 + 1 + 2 + name.len), .big);
            std.mem.writeInt(u16, out[pos + 4 ..][0..2], @intCast(1 + 2 + name.len), .big);
            out[pos + 6] = 0; // host_name
            std.mem.writeInt(u16, out[pos + 7 ..][0..2], @intCast(name.len), .big);
            @memcpy(out[pos + 9 ..][0..name.len], name);
            pos += 9 + name.len;
        }

        // quic_transport_parameters (0x0039)
        std.mem.writeInt(u16, out[pos..][0..2], EXT_QUIC_TRANSPORT_PARAMS, .big);
        pos += 2;
        const tp_len_pos = pos;
        pos += 2; // ext data length placeholder
        const tp_len = transport_params.encode(self.our_transport_params, out[pos..]);
        pos += tp_len;
        std.mem.writeInt(u16, out[tp_len_pos..][0..2], @intCast(tp_len), .big);

        // ALPN (0x0010) — application_layer_protocol_negotiation
        if (self.alpn_len > 0) {
            const alpn_data = self.alpn[0..self.alpn_len];
            std.mem.writeInt(u16, out[pos..][0..2], 0x0010, .big);
            pos += 2;
            // ext data length: 2 (list len) + 1 (proto len) + proto
            const alpn_ext_len: u16 = @intCast(2 + 1 + alpn_data.len);
            std.mem.writeInt(u16, out[pos..][0..2], alpn_ext_len, .big);
            pos += 2;
            // protocol list length
            const alpn_list_len: u16 = @intCast(1 + alpn_data.len);
            std.mem.writeInt(u16, out[pos..][0..2], alpn_list_len, .big);
            pos += 2;
            // protocol entry: length(1) + name
            out[pos] = @intCast(alpn_data.len);
            pos += 1;
            @memcpy(out[pos..][0..alpn_data.len], alpn_data);
            pos += alpn_data.len;
        }

        // PSK extensions (must be last — RFC 8446 §4.2.11)
        var binder_pos: usize = 0; // position of the binder for later fixup
        if (self.offer_ticket and self.has_ticket) {
            // psk_key_exchange_modes (0x002d): psk_dhe_ke(1)
            std.mem.writeInt(u16, out[pos..][0..2], 0x002d, .big);
            pos += 2;
            std.mem.writeInt(u16, out[pos..][0..2], 2, .big); // ext len
            pos += 2;
            out[pos] = 1; // modes list len
            pos += 1;
            out[pos] = 1; // psk_dhe_ke
            pos += 1;

            // early_data (0x002a): signal willingness for 0-RTT
            if (self.offer_early_data) {
                std.mem.writeInt(u16, out[pos..][0..2], 0x002a, .big);
                pos += 2;
                std.mem.writeInt(u16, out[pos..][0..2], 0, .big); // empty ext
                pos += 2;
            }

            // pre_shared_key (0x0029) — MUST be last
            std.mem.writeInt(u16, out[pos..][0..2], 0x0029, .big);
            pos += 2;
            const psk_ext_start = pos;
            pos += 2; // ext length placeholder

            // identities list: len(2) + [identity_len(2) + identity + obfuscated_age(4)]
            const id_entry_len: u16 = 2 + self.ticket_identity_len + 4;
            std.mem.writeInt(u16, out[pos..][0..2], id_entry_len, .big);
            pos += 2;
            std.mem.writeInt(u16, out[pos..][0..2], self.ticket_identity_len, .big);
            pos += 2;
            @memcpy(out[pos..][0..self.ticket_identity_len], self.ticket_identity[0..self.ticket_identity_len]);
            pos += self.ticket_identity_len;
            // obfuscated_ticket_age: ticket_age_ms + ticket_age_add (RFC 8446 §4.2.11.1)
            const age_ns = @max(self.current_time_ns - self.ticket_received_ns, 0);
            const age_ms: u32 = @truncate(@as(u64, @intCast(@divTrunc(age_ns, std.time.ns_per_ms))));
            std.mem.writeInt(u32, out[pos..][0..4], age_ms +% self.ticket_age_add, .big);
            pos += 4;

            // binders list: len(2) + [binder_len(1) + binder(32)]
            std.mem.writeInt(u16, out[pos..][0..2], 33, .big); // 1 + 32
            pos += 2;
            out[pos] = 32; // binder length
            pos += 1;
            binder_pos = pos;
            @memset(out[pos..][0..32], 0); // placeholder, computed below
            pos += 32;

            std.mem.writeInt(u16, out[psk_ext_start..][0..2], @intCast(pos - psk_ext_start - 2), .big);
        }

        // Fill extensions total length
        std.mem.writeInt(u16, out[ext_start..][0..2], @intCast(pos - ext_start - 2), .big);

        // Fill handshake header: type(1) + length(3)
        out[0] = HS_CLIENT_HELLO;
        const body_len = pos - 4;
        out[1] = @intCast((body_len >> 16) & 0xff);
        out[2] = @intCast((body_len >> 8) & 0xff);
        out[3] = @intCast(body_len & 0xff);

        // Compute PSK binder if offering a ticket
        if (self.offer_ticket and self.has_ticket and binder_pos > 0) {
            // early_secret = HKDF-Extract(0, PSK)
            const zero32 = @as([32]u8, @splat(0));
            const early_secret = HkdfSha256.extract(&zero32, &self.ticket_psk);

            // binder_key = Derive-Secret(early_secret, "res binder", "")
            var binder_key: [32]u8 = undefined;
            crypto.hkdfExpandLabel(&binder_key, early_secret, "res binder", &tls.sha256_empty);

            // finished_key = HKDF-Expand-Label(binder_key, "finished", "", 32)
            var finished_key: [32]u8 = undefined;
            crypto.hkdfExpandLabel(&finished_key, binder_key, "finished", "");

            // Transcript hash = H(truncated ClientHello) — everything before binders list
            // Layout before binder_pos: binders_list_len(2) + binder_len(1) = 3 bytes
            const truncated_len = binder_pos - 3; // up to (not including) binders list
            var trunc_hash: Sha256 = Sha256.init(.{});
            trunc_hash.update(out[0..truncated_len]);
            var trunc_digest: [32]u8 = undefined;
            trunc_hash.final(&trunc_digest);

            // binder = HMAC(finished_key, truncated_transcript_hash)
            var binder: [32]u8 = undefined;
            Hmac256.create(&binder, &trunc_digest, &finished_key);
            @memcpy(out[binder_pos..][0..32], &binder);
        }

        // Hash into transcript
        self.transcript.update(out[0..pos]);
        self.state = .wait_server_hello;

        // Derive 0-RTT keys if offering a PSK ticket (RFC 8446 §7.1).
        // client_early_traffic_secret = Derive-Secret(early_secret, "c e traffic", H(CH))
        // Must happen AFTER transcript includes ClientHello.
        if (self.offer_ticket and self.has_ticket and self.offer_early_data) {
            const zero32 = @as([32]u8, @splat(0));
            const early_secret = HkdfSha256.extract(&zero32, &self.ticket_psk);
            var ch_hash: [32]u8 = undefined;
            var ch_snap = self.transcript;
            ch_snap.final(&ch_hash);
            crypto.hkdfExpandLabel(&self.client_early_traffic_secret, early_secret, "c e traffic", &ch_hash);
            self.early_keys = crypto.derivePacketKeysWithSuite(
                self.client_early_traffic_secret,
                self.quic_version,
                self.negotiated_cipher,
            );
        }

        return pos;
    }

    // -----------------------------------------------------------------------
    // ServerHello processing
    // -----------------------------------------------------------------------

    /// Process ServerHello from Initial-epoch CRYPTO data.
    /// Computes ECDH shared secret, runs key schedule, derives handshake keys.
    pub fn processServerHello(self: *TlsClient, data: []const u8) !void {
        if (self.state != .wait_server_hello) return error.UnexpectedState;
        if (data.len < 4) return error.TooShort;
        if (data[0] != HS_SERVER_HELLO) return error.NotServerHello;

        const msg_len = readU24(data[1..4]);
        if (data.len < 4 + msg_len) return error.TooShort;
        const sh_end = 4 + msg_len;

        // Parse ServerHello fields
        var pos: usize = 4;
        pos += 2; // legacy_version
        pos += 32; // server_random
        if (pos >= sh_end) return error.TooShort;
        const sid_len: usize = data[pos];
        pos += 1 + sid_len; // session_id echo

        if (pos + 3 > sh_end) return error.TooShort;
        const cs = std.mem.readInt(u16, data[pos..][0..2], .big);
        if (cs == @backingInt(crypto.CipherSuite.aes_128_gcm)) {
            self.negotiated_cipher = .aes_128_gcm;
        } else if (cs == @backingInt(crypto.CipherSuite.chacha20_poly1305)) {
            self.negotiated_cipher = .chacha20_poly1305;
        } else {
            return error.UnsupportedCipher;
        }
        pos += 2;
        pos += 1; // compression

        // Parse extensions
        if (pos + 2 > sh_end) return error.TooShort;
        const ext_total = std.mem.readInt(u16, data[pos..][0..2], .big);
        pos += 2;
        const ext_end = @min(pos + ext_total, sh_end);

        var server_pub: [32]u8 = undefined;
        var has_key_share = false;
        var psk_accepted = false;

        while (pos + 4 <= ext_end) {
            const ext_type = std.mem.readInt(u16, data[pos..][0..2], .big);
            const ext_len = std.mem.readInt(u16, data[pos + 2 ..][0..2], .big);
            pos += 4;
            if (pos + ext_len > ext_end) break;

            if (ext_type == EXT_KEY_SHARE and ext_len >= 36) {
                const group = std.mem.readInt(u16, data[pos..][0..2], .big);
                const key_len = std.mem.readInt(u16, data[pos + 2 ..][0..2], .big);
                if (group == GROUP_X25519 and key_len == 32) {
                    @memcpy(&server_pub, data[pos + 4 ..][0..32]);
                    has_key_share = true;
                }
            } else if (ext_type == EXT_PRE_SHARED_KEY and ext_len == 2) {
                // pre_shared_key extension: server selected one of our PSKs. We
                // offer exactly one identity, so selected_identity must be 0
                // (RFC 8446 §4.2.11), and only if we offered one at all.
                const selected = std.mem.readInt(u16, data[pos..][0..2], .big);
                if (!(self.offer_ticket and self.has_ticket) or selected != 0) return error.IllegalParameter;
                psk_accepted = true;
            }
            pos += ext_len;
        }

        if (!has_key_share) return error.NoKeyShare;

        // ECDH shared secret
        const shared = try X25519.scalarmult(self.ecdh_kp.secret_key, server_pub);

        // Hash ServerHello into transcript (transcript = H(CH || SH))
        self.transcript.update(data[0..sh_end]);

        // Run TLS 1.3 key schedule (RFC 8446 §7.1)
        // When PSK is accepted, early_secret uses the PSK; otherwise zero.
        const psk_value: [32]u8 = if (psk_accepted) self.ticket_psk else @as([32]u8, @splat(0));
        try self.runKeySchedule(shared, psk_value);

        self.psk_accepted = psk_accepted;
        // A resumed session is as authenticated as the ticket it resumed from.
        self.session_verified = psk_accepted and self.ticket_verified;
        self.session_trust_store_id = if (self.session_verified) self.ticket_trust_store_id else @splat(0);
        self.hs_expect = .encrypted_extensions;
        self.cert_verified = false;
        self.state = .wait_encrypted;
    }

    fn runKeySchedule(self: *TlsClient, shared_secret: [32]u8, psk: [32]u8) !void {
        const zero32 = @as([32]u8, @splat(0));

        // Early Secret: HKDF-Extract(0, PSK) — PSK is zero for non-resumption.
        const early_secret = HkdfSha256.extract(&zero32, &psk);

        // Handshake Secret
        var derived: [32]u8 = undefined;
        crypto.hkdfExpandLabel(&derived, early_secret, "derived", &tls.sha256_empty);
        self.handshake_secret = HkdfSha256.extract(&derived, &shared_secret);

        // Transcript hash = H(CH || SH)
        var transcript_copy = self.transcript;
        var th_hello: [32]u8 = undefined;
        transcript_copy.final(&th_hello);

        // Handshake traffic secrets
        crypto.hkdfExpandLabel(&self.client_hs_secret, self.handshake_secret, "c hs traffic", &th_hello);
        crypto.hkdfExpandLabel(&self.server_hs_secret, self.handshake_secret, "s hs traffic", &th_hello);

        // Derive QUIC handshake packet keys
        self.handshake_keys = .{
            .client = crypto.derivePacketKeysWithSuite(self.client_hs_secret, self.quic_version, self.negotiated_cipher),
            .server = crypto.derivePacketKeysWithSuite(self.server_hs_secret, self.quic_version, self.negotiated_cipher),
        };

        // Master Secret
        var derived2: [32]u8 = undefined;
        crypto.hkdfExpandLabel(&derived2, self.handshake_secret, "derived", &tls.sha256_empty);
        self.master_secret = HkdfSha256.extract(&derived2, &zero32);
    }

    // -----------------------------------------------------------------------
    // Handshake messages: EE + Cert + CertVerify + Finished
    // -----------------------------------------------------------------------

    /// Process Handshake-epoch CRYPTO data: EncryptedExtensions, Certificate,
    /// CertificateVerify and Finished, strictly in that order (RFC 8446 §4.4).
    /// In a PSK-resumed handshake (server selected `pre_shared_key`) the only
    /// valid sequence is EncryptedExtensions → Finished. Any out-of-order,
    /// duplicate or unknown message fails with `error.UnexpectedMessage`. With
    /// `verify_peer`, Finished is only accepted after CertificateVerify has been
    /// verified against the leaf certificate. After this call completes the
    /// handshake, app_keys are available.
    ///
    /// Returns the number of bytes consumed from `data`.  Incomplete messages (not
    /// enough bytes yet) are signalled by returning the consumed count without
    /// advancing past the incomplete message — the caller should retry with more
    /// data starting at the returned offset.  Fatal errors are returned as errors.
    pub fn processHandshakeMessages(self: *TlsClient, data: []const u8) !usize {
        if (self.state != .wait_encrypted) return error.UnexpectedState;

        var pos: usize = 0;

        while (pos < data.len) {
            // Incomplete header — need more data.
            if (pos + 4 > data.len) return pos;
            const msg_type = data[pos];
            const msg_len = readU24(data[pos + 1 ..][0..3]);
            const msg_end = pos + 4 + msg_len;
            // Incomplete body — need more data.
            if (msg_end > data.len) return pos;
            const body = data[pos + 4 .. msg_end];

            switch (self.hs_expect) {
                .encrypted_extensions => {
                    if (msg_type != HS_ENCRYPTED_EXTENSIONS) return error.UnexpectedMessage;
                    try self.parseEncryptedExtensions(body);
                    // RFC 8446 §2.2: a PSK-resumed handshake has no certificate.
                    self.hs_expect = if (self.psk_accepted) .finished else .certificate;
                },
                .certificate => {
                    if (msg_type != HS_CERTIFICATE) return error.UnexpectedMessage;
                    // Remember the leaf for CertificateVerify.
                    try self.storeLeafCert(body);
                    // Chain, validity and name checks (RFC 5280 §6, RFC 9525).
                    if (self.verify_peer) {
                        const trust = self.trust_store orelse return error.UnknownCa;
                        try cert_verify.verifyChain(body, trust, self.serverName(), self.now_sec);
                        // Record the anchors the chain was verified under now:
                        // the store may change before CertificateVerify arrives.
                        self.chain_trust_store_id = cert_verify.trustStoreId(trust);
                    }
                    self.hs_expect = .certificate_verify;
                },
                .certificate_verify => {
                    if (msg_type != HS_CERTIFICATE_VERIFY) return error.UnexpectedMessage;
                    // Verify the signature over H(CH..Cert) BEFORE this message is
                    // folded into the transcript below.
                    if (self.verify_peer) {
                        try self.verifyCertVerify(body);
                        self.cert_verified = true;
                        self.session_verified = true;
                        self.session_trust_store_id = self.chain_trust_store_id;
                    }
                    self.hs_expect = .finished;
                },
                .finished => {
                    if (msg_type != HS_FINISHED) return error.UnexpectedMessage;
                    if (msg_len != 32) return error.BadFinished;
                    // Nothing may follow the server Finished in the Handshake
                    // epoch (RFC 8446 §5.1: messages must not span a key change).
                    if (msg_end != data.len) return error.UnexpectedMessage;
                    // Defense in depth: with verify_peer, a full handshake must have
                    // authenticated the server before we accept its Finished.
                    if (self.verify_peer and !self.psk_accepted and !self.cert_verified) {
                        return error.UnexpectedMessage;
                    }

                    // Transcript hash before Finished = H(CH || SH || EE || Cert || CV)
                    var snap = self.transcript;
                    var transcript_hash: [32]u8 = undefined;
                    snap.final(&transcript_hash);

                    // Verify server Finished
                    var finished_key: [32]u8 = undefined;
                    crypto.hkdfExpandLabel(&finished_key, self.server_hs_secret, "finished", "");
                    var expected: [32]u8 = undefined;
                    Hmac256.create(&expected, &transcript_hash, &finished_key);

                    if (!std.crypto.timing_safe.eql([32]u8, expected, data[pos + 4 ..][0..32].*)) {
                        return error.BadFinished;
                    }

                    // Add ServerFinished to transcript
                    self.transcript.update(data[pos..msg_end]);

                    // Derive application keys using H(CH || SH || ... || SF)
                    self.deriveAppKeys();
                    self.state = .established;
                    return msg_end;
                },
            }

            self.transcript.update(data[pos..msg_end]);
            pos = msg_end;
        }

        // Consumed all complete messages but no Finished yet.
        return pos;
    }

    fn deriveAppKeys(self: *TlsClient) void {
        var snap = self.transcript;
        var app_hash: [32]u8 = undefined;
        snap.final(&app_hash);

        crypto.hkdfExpandLabel(&self.client_app_secret, self.master_secret, "c ap traffic", &app_hash);
        crypto.hkdfExpandLabel(&self.server_app_secret, self.master_secret, "s ap traffic", &app_hash);

        self.app_keys = .{
            .client = crypto.derivePacketKeysWithSuite(self.client_app_secret, self.quic_version, self.negotiated_cipher),
            .server = crypto.derivePacketKeysWithSuite(self.server_app_secret, self.quic_version, self.negotiated_cipher),
        };
    }

    /// Store the leaf certificate DER from a TLS 1.3 Certificate message.
    /// struct { opaque certificate_request_context<0..255>;
    ///          CertificateEntry certificate_list<0..2^24-1>; }
    /// A Certificate the client cannot parse or hold is fatal (`bad_certificate`)
    /// rather than skipped, so a later CertificateVerify can never be checked
    /// against a stale or empty leaf.
    fn storeLeafCert(self: *TlsClient, body: []const u8) !void {
        if (body.len < 1) return error.BadCertificate;
        var p: usize = 1 + @as(usize, body[0]); // skip request context
        // RFC 8446 §4.4.2: the server's certificate_request_context is empty.
        if (body[0] != 0) return error.BadCertificate;
        if (p + 3 > body.len) return error.BadCertificate;
        const list_len = readU24(body[p..][0..3]);
        p += 3;
        if (p + list_len != body.len) return error.BadCertificate;
        if (p + 3 > body.len) return error.BadCertificate; // empty certificate_list
        const cert_len = readU24(body[p..][0..3]);
        p += 3;
        if (cert_len == 0 or p + cert_len > body.len) return error.BadCertificate;
        if (cert_len > self.server_leaf_der.len) return error.BadCertificate;
        @memcpy(self.server_leaf_der[0..cert_len], body[p..][0..cert_len]);
        self.server_leaf_der_len = cert_len;
    }

    /// Verify the server's CertificateVerify (RFC 8446 §4.4.3): a signature over
    /// the handshake transcript, made with the leaf certificate's private key.
    /// struct { SignatureScheme algorithm; opaque signature<0..2^16-1>; }
    fn verifyCertVerify(self: *TlsClient, body: []const u8) !void {
        if (self.server_leaf_der_len == 0) return error.CertVerifyFailed;
        if (body.len < 4) return error.CertVerifyFailed;
        const scheme = (@as(u16, body[0]) << 8) | body[1];
        const sig_len = (@as(usize, body[2]) << 8) | body[3];
        if (4 + sig_len > body.len) return error.CertVerifyFailed;
        const sig = body[4 .. 4 + sig_len];

        // Signed content: 64 octets of 0x20, the context string, 0x00, then the
        // transcript hash H(CH..Cert) — CertificateVerify is not yet in the hash.
        var snap = self.transcript;
        var th: [32]u8 = undefined;
        snap.final(&th);
        const ctx = "TLS 1.3, server CertificateVerify";
        var signed: [64 + ctx.len + 1 + 32]u8 = undefined;
        @memset(signed[0..64], 0x20);
        @memcpy(signed[64 .. 64 + ctx.len], ctx);
        signed[64 + ctx.len] = 0x00;
        @memcpy(signed[64 + ctx.len + 1 ..], &th);

        // The leaf is untrusted input: bounds-check its DER before std parses it.
        if (!cert_verify.certShapeOk(self.server_leaf_der[0..self.server_leaf_der_len])) return error.CertVerifyFailed;
        var padded: [cert_verify.max_cert_len + 64]u8 = @splat(0);
        @memcpy(padded[0..self.server_leaf_der_len], self.server_leaf_der[0..self.server_leaf_der_len]);
        const cert = std.crypto.Certificate{ .buffer = padded[0 .. self.server_leaf_der_len + 64], .index = 0 };
        const parsed = cert.parse() catch return error.CertVerifyFailed;
        if (parsed.pub_key_slice.end > self.server_leaf_der_len) return error.CertVerifyFailed;
        const pubkey = parsed.pubKey();

        switch (scheme) {
            0x0403 => { // ecdsa_secp256r1_sha256
                if (!leafKeyIs(parsed, .{ .X9_62_id_ecPublicKey = .X9_62_prime256v1 })) return error.CertVerifyFailed;
                const E = std.crypto.sign.ecdsa.EcdsaP256Sha256;
                const pk = E.PublicKey.fromSec1(pubkey) catch return error.CertVerifyFailed;
                const s = E.Signature.fromDer(sig) catch return error.CertVerifyFailed;
                s.verify(signed[0..], pk) catch return error.CertVerifyFailed;
            },
            0x0503 => { // ecdsa_secp384r1_sha384
                if (!leafKeyIs(parsed, .{ .X9_62_id_ecPublicKey = .secp384r1 })) return error.CertVerifyFailed;
                const E = std.crypto.sign.ecdsa.EcdsaP384Sha384;
                const pk = E.PublicKey.fromSec1(pubkey) catch return error.CertVerifyFailed;
                const s = E.Signature.fromDer(sig) catch return error.CertVerifyFailed;
                s.verify(signed[0..], pk) catch return error.CertVerifyFailed;
            },
            // rsa_pss_rsae_*: RSA key (rsaEncryption), PSS padding. RFC 8446
            // §4.2.3 forbids PKCS#1 v1.5 in CertificateVerify, so it is refused.
            0x0804 => try verifyRsaPss(std.crypto.hash.sha2.Sha256, parsed, sig, &signed),
            0x0805 => try verifyRsaPss(std.crypto.hash.sha2.Sha384, parsed, sig, &signed),
            0x0806 => try verifyRsaPss(std.crypto.hash.sha2.Sha512, parsed, sig, &signed),
            0x0807 => { // ed25519
                if (!leafKeyIs(parsed, .curveEd25519)) return error.CertVerifyFailed;
                const E = std.crypto.sign.Ed25519;
                if (pubkey.len != 32 or sig.len != 64) return error.CertVerifyFailed;
                const pk = E.PublicKey.fromBytes(pubkey[0..32].*) catch return error.CertVerifyFailed;
                const s = E.Signature.fromBytes(sig[0..64].*);
                s.verify(signed[0..], pk) catch return error.CertVerifyFailed;
            },
            else => return error.CertVerifyFailed, // unsupported signature scheme
        }
    }

    /// The signature scheme must match the leaf's key type and curve
    /// (RFC 8446 §4.4.3), not merely accept bytes that happen to decode.
    fn leafKeyIs(leaf: std.crypto.Certificate.Parsed, want: std.crypto.Certificate.Parsed.PubKeyAlgo) bool {
        return std.meta.eql(leaf.pub_key_algo, want);
    }

    fn verifyRsaPss(comptime Hash: type, leaf: std.crypto.Certificate.Parsed, sig: []const u8, msg: []const u8) error{CertVerifyFailed}!void {
        const rsa = std.crypto.Certificate.rsa;
        if (leaf.pub_key_algo != .rsaEncryption) return error.CertVerifyFailed;
        const pub_der = leaf.pubKey();
        if (!cert_verify.rsaPublicKeyOk(pub_der)) return error.CertVerifyFailed;
        const parts = rsa.PublicKey.parseDer(pub_der) catch return error.CertVerifyFailed;
        if (sig.len != parts.modulus.len) return error.CertVerifyFailed;
        switch (parts.modulus.len) {
            inline 256, 384, 512 => |modulus_len| { // 2048-4096-bit keys
                const key = rsa.PublicKey.fromBytes(parts.exponent, parts.modulus) catch return error.CertVerifyFailed;
                rsa.PSSSignature.verify(modulus_len, sig[0..modulus_len], msg, key, Hash) catch return error.CertVerifyFailed;
            },
            else => return error.CertVerifyFailed,
        }
    }

    // -----------------------------------------------------------------------
    // Client Finished
    // -----------------------------------------------------------------------

    /// Build the client Finished TLS message. Returns bytes written (always 36).
    pub fn buildClientFinished(self: *TlsClient, out: []u8) usize {
        var finished_key: [32]u8 = undefined;
        crypto.hkdfExpandLabel(&finished_key, self.client_hs_secret, "finished", "");

        // verify_data = HMAC(finished_key, H(CH || SH || ... || SF))
        var snap = self.transcript;
        var transcript_hash: [32]u8 = undefined;
        snap.final(&transcript_hash);

        var verify_data: [32]u8 = undefined;
        Hmac256.create(&verify_data, &transcript_hash, &finished_key);

        // Finished message: type(1) + length(3) + verify_data(32)
        out[0] = HS_FINISHED;
        out[1] = 0;
        out[2] = 0;
        out[3] = 32;
        @memcpy(out[4..][0..32], &verify_data);

        // Add client Finished to transcript for resumption_master_secret derivation.
        self.transcript.update(out[0..36]);

        // Derive resumption_master_secret (RFC 8446 §7.1):
        // res_master = Derive-Secret(master_secret, "res master", transcript_through_CF)
        var cf_snap = self.transcript;
        var cf_hash: [32]u8 = undefined;
        cf_snap.final(&cf_hash);
        crypto.hkdfExpandLabel(&self.resumption_master_secret, self.master_secret, "res master", &cf_hash);

        return 36;
    }

    // -----------------------------------------------------------------------
    // Unified interface (matches TlsServer API)
    // -----------------------------------------------------------------------

    /// Feed incoming CRYPTO frame bytes into the state machine.
    /// Returns the number of bytes written to `out` (to be sent as CRYPTO frames).
    pub fn processCrypto(self: *TlsClient, data: []const u8, out: []u8, io: std.Io) !usize {
        self.now_sec = self.fixed_now_sec orelse std.Io.Clock.real.now(io).toSeconds();

        // Cumulative CRYPTO cap (matches TlsServer).
        const incoming: u32 = @intCast(@min(data.len, std.math.maxInt(u32)));
        const new_total = self.crypto_bytes_total +| incoming;
        if (new_total > 65536) return error.CryptoDataTooLarge;
        self.crypto_bytes_total = new_total;

        // Accumulate data
        if (self.read_len + data.len > self.read_buf.len) return error.BufferOverflow;
        @memcpy(self.read_buf[self.read_len..][0..data.len], data);
        self.read_len += data.len;

        switch (self.state) {
            .idle => {
                // Build ClientHello — input data is ignored (there is none).
                const len = self.buildClientHello(out);
                self.read_len = 0;
                return len;
            },
            .wait_server_hello => {
                // ServerHello may arrive in fragments; wait until parseable.
                self.processServerHello(self.read_buf[0..self.read_len]) catch |err| switch (err) {
                    error.TooShort => return 0, // not enough data yet
                    else => return err,
                };
                self.read_len = 0;
                return 0;
            },
            .wait_encrypted => {
                // EE + Cert + CertVerify + Finished may arrive in fragments.
                // Pass only the bytes not yet added to the transcript to avoid
                // re-processing (and double-updating) messages already consumed.
                const consumed = try self.processHandshakeMessages(
                    self.read_buf[self.hs_processed_len..self.read_len],
                );
                self.hs_processed_len += consumed;
                if (self.state != .established) return 0; // still waiting for more data
                self.read_len = 0;
                self.hs_processed_len = 0;
                return self.buildClientFinished(out);
            },
            .established => {
                // Post-handshake messages: NewSessionTicket (type 4).
                self.processPostHandshake(self.read_buf[0..self.read_len]);
                self.read_len = 0;
                return 0;
            },
        }
    }

    pub fn isComplete(self: *const TlsClient) bool {
        return self.state == .established;
    }

    /// Zero all secret key material.
    pub fn deinit(self: *TlsClient) void {
        std.crypto.secureZero(u8, @as(*volatile [32]u8, @ptrCast(&self.handshake_secret)));
        std.crypto.secureZero(u8, @as(*volatile [32]u8, @ptrCast(&self.master_secret)));
        std.crypto.secureZero(u8, @as(*volatile [32]u8, @ptrCast(&self.client_hs_secret)));
        std.crypto.secureZero(u8, @as(*volatile [32]u8, @ptrCast(&self.server_hs_secret)));
        std.crypto.secureZero(u8, @as(*volatile [32]u8, @ptrCast(&self.client_app_secret)));
        std.crypto.secureZero(u8, @as(*volatile [32]u8, @ptrCast(&self.server_app_secret)));
        std.crypto.secureZero(u8, @as(*volatile [32]u8, @ptrCast(&self.ecdh_kp.secret_key)));
    }

    /// Parse post-handshake TLS messages (NewSessionTicket = type 4).
    fn processPostHandshake(self: *TlsClient, data: []const u8) void {
        var pos: usize = 0;
        while (pos + 4 <= data.len) {
            const msg_type = data[pos];
            const msg_len = readU24(data[pos + 1 ..][0..3]);
            const msg_end = pos + 4 + msg_len;
            if (msg_end > data.len) break;

            if (msg_type == 4) { // NewSessionTicket
                self.parseNewSessionTicket(data[pos + 4 .. msg_end]);
            }
            pos = msg_end;
        }
    }

    /// Parse NewSessionTicket body and store ticket for future resumption.
    fn parseNewSessionTicket(self: *TlsClient, body: []const u8) void {
        // ticket_lifetime(4) + ticket_age_add(4) + ticket_nonce_len(1) + nonce + ticket_len(2) + ticket + extensions
        if (body.len < 13) return;
        var p: usize = 0;

        // ticket_lifetime (4 bytes, seconds)
        _ = std.mem.readInt(u32, body[p..][0..4], .big);
        p += 4;

        // ticket_age_add (4 bytes)
        self.ticket_age_add = std.mem.readInt(u32, body[p..][0..4], .big);
        self.ticket_received_ns = self.current_time_ns;
        p += 4;

        // ticket_nonce (variable length)
        const nonce_len = body[p];
        p += 1;
        if (p + nonce_len > body.len) return;
        const nonce = body[p..][0..nonce_len];
        p += nonce_len;

        // ticket (variable length — this is the opaque identity)
        if (p + 2 > body.len) return;
        const ticket_len = @as(u16, body[p]) << 8 | body[p + 1];
        p += 2;
        if (p + ticket_len > body.len) return;
        if (ticket_len > self.ticket_identity.len) return; // too large
        @memcpy(self.ticket_identity[0..ticket_len], body[p..][0..ticket_len]);
        self.ticket_identity_len = ticket_len;
        p += ticket_len;

        // Derive PSK from resumption_master_secret + nonce (RFC 8446 §4.6.1)
        crypto.hkdfExpandLabel(&self.ticket_psk, self.resumption_master_secret, "resumption", nonce);

        self.has_ticket = true;
    }

    fn ticketUsable(self: *const TlsClient) bool {
        const name = self.ticket_server_name[0..self.ticket_server_name_len];
        if (!std.ascii.eqlIgnoreCase(name, self.serverName())) return false;
        if (!self.verify_peer) return true;
        // Verified under the same trust anchors this client would use now.
        const id = cert_verify.trustStoreId(self.trust_store);
        return self.ticket_verified and std.mem.eql(u8, &id, &self.ticket_trust_store_id);
    }

    /// Forget a ticket that must not be offered, so it can neither be used nor
    /// re-issued by getTicket stamped with this session's name and status.
    fn dropTicket(self: *TlsClient) void {
        self.has_ticket = false;
        self.offer_ticket = false;
        self.ticket_verified = false;
        self.ticket_server_name_len = 0;
        std.crypto.secureZero(u8, &self.ticket_psk);
    }

    /// Returns the stored session ticket for use in a future connection.
    /// Caller should save this and pass it to a new TlsClient via `setTicket()`.
    /// The ticket is bound to this session's server name and verification status.
    pub fn getTicket(self: *const TlsClient) ?SessionTicket {
        if (!self.has_ticket) return null;
        return .{
            .server_name = self.server_name,
            .server_name_len = self.server_name_len,
            .verified = self.session_verified,
            .trust_store_id = self.session_trust_store_id,
            .identity = self.ticket_identity,
            .identity_len = self.ticket_identity_len,
            .psk = self.ticket_psk,
            .age_add = self.ticket_age_add,
            .cipher = self.negotiated_cipher,
            .received_ns = self.ticket_received_ns,
            .max_streams_bidi = self.peer_transport_params.initial_max_streams_bidi,
            .max_streams_uni = self.peer_transport_params.initial_max_streams_uni,
            .max_data = self.peer_transport_params.initial_max_data,
            .max_stream_data_bidi_local = self.peer_transport_params.initial_max_stream_data_bidi_local,
            .max_stream_data_bidi_remote = self.peer_transport_params.initial_max_stream_data_bidi_remote,
            .max_stream_data_uni = self.peer_transport_params.initial_max_stream_data_uni,
            .max_udp_payload_size = self.peer_transport_params.max_udp_payload_size,
        };
    }

    /// Set a previously received session ticket for PSK resumption.
    pub fn setTicket(self: *TlsClient, ticket: SessionTicket) void {
        self.ticket_identity = ticket.identity;
        self.ticket_identity_len = ticket.identity_len;
        self.ticket_psk = ticket.psk;
        self.ticket_age_add = ticket.age_add;
        self.ticket_received_ns = ticket.received_ns;
        self.negotiated_cipher = ticket.cipher;
        self.ticket_server_name = ticket.server_name;
        self.ticket_server_name_len = ticket.server_name_len;
        self.ticket_verified = ticket.verified;
        self.ticket_trust_store_id = ticket.trust_store_id;
        self.has_ticket = true;
        self.offer_ticket = true;
    }

    pub fn peerTransportParams(self: *const TlsClient) transport_params.TransportParams {
        return self.peer_transport_params;
    }

    /// Parse EncryptedExtensions body to extract QUIC transport params and
    /// perform compatible version negotiation (RFC 9369).
    ///
    /// A malformed extension block is `decode_error`; a quic_transport_parameters
    /// extension that fails to decode is TRANSPORT_PARAMETER_ERROR; a missing one
    /// is `missing_extension` (RFC 9001 §8.2). None of these fall back to
    /// defaults.
    fn parseEncryptedExtensions(self: *TlsClient, body: []const u8) !void {
        if (body.len < 2) return error.DecodeError;
        const ext_list_len = @as(u16, body[0]) << 8 | body[1];
        if (2 + @as(usize, ext_list_len) != body.len) return error.DecodeError;
        var epos: usize = 2;
        const ext_end = body.len;
        var found = false;
        while (epos < ext_end) {
            if (epos + 4 > ext_end) return error.DecodeError;
            const ext_type = @as(u16, body[epos]) << 8 | body[epos + 1];
            const ext_len = @as(u16, body[epos + 2]) << 8 | body[epos + 3];
            epos += 4;
            if (epos + ext_len > ext_end) return error.DecodeError;
            if (ext_type == EXT_QUIC_TRANSPORT_PARAMS) {
                if (found) return error.IllegalParameter; // duplicate extension
                found = true;
                self.peer_transport_params = transport_params.decode(body[epos..][0..ext_len]) catch
                    return error.TransportParameterError;
                self.negotiateVersion();
            }
            epos += ext_len;
        }
        if (!found) return error.MissingExtension;
        self.has_peer_transport_params = true;
    }

    /// Compatible version negotiation (RFC 9369): if we sent version_information
    /// and the server's version_information contains our preferred version,
    /// upgrade quic_version so app keys use the negotiated version.
    fn negotiateVersion(self: *TlsClient) void {
        const our_vi = self.our_transport_params.version_information orelse return;
        const server_vi = self.peer_transport_params.version_information orelse return;
        const server_vi_len = self.peer_transport_params.version_information_len;
        // Our preferred version is the first entry in our version_information.
        const our_preferred = std.mem.readInt(u32, our_vi[0..4], .big);
        if (our_preferred == self.quic_version) return; // already using preferred
        // Check if server supports our preferred version.
        if (server_vi_len >= 4 and server_vi_len % 4 == 0) {
            var i: u8 = 0;
            while (i < server_vi_len) : (i += 4) {
                const ver = std.mem.readInt(u32, server_vi[i..][0..4], .big);
                if (ver == our_preferred) {
                    self.quic_version = our_preferred;
                    return;
                }
            }
        }
    }
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "tls_client: buildClientHello round-trips through parseClientHello" {
    const testing = std.testing;
    const io = std.testing.io;

    var client = TlsClient.init(io);
    var buf: [1024]u8 = undefined;
    const ch_len = client.buildClientHello(&buf);

    // Server's parseClientHello should successfully parse our ClientHello
    const ch = try tls.parseClientHello(buf[0..ch_len]);
    try testing.expect(ch.has_x25519);
    try testing.expect(ch.has_aes_128_gcm);
    try testing.expect(std.mem.eql(u8, &ch.client_x25519_pub, &client.ecdh_kp.public_key));
}

test "tls_client: full key schedule matches server" {
    const testing = std.testing;
    const io = std.testing.io;

    // Build a client and a server, run the handshake through TLS only (no packets).
    var client = TlsClient.init(io);
    client.verify_peer = false; // ephemeral self-signed server cert

    var ch_buf: [1024]u8 = undefined;
    const ch_len = client.buildClientHello(&ch_buf);

    // Server processes ClientHello
    var server = try tls.TlsServer.init(io);
    var server_out: [8192]u8 = undefined;
    const server_out_len = try server.processCrypto(ch_buf[0..ch_len], &server_out, io);

    // Server output: ServerHello + EE + Cert + CertVerify + Finished
    // Split at ServerHello boundary (type 0x02, length in bytes 1-3)
    const sh_len = 4 + readU24(server_out[1..4]);

    // Client processes ServerHello
    try client.processServerHello(server_out[0..sh_len]);

    // Verify handshake keys match
    try testing.expectEqualSlices(u8, &server.handshake_keys.client.key, &client.handshake_keys.client.key);
    try testing.expectEqualSlices(u8, &server.handshake_keys.server.key, &client.handshake_keys.server.key);

    // Client processes EE + Cert + CertVerify + Finished
    _ = try client.processHandshakeMessages(server_out[sh_len..server_out_len]);

    try testing.expect(client.state == .established);

    // Verify app keys match (server derives after verifying client Finished)
    // Build and feed client Finished to server
    var fin_buf: [36]u8 = undefined;
    _ = client.buildClientFinished(&fin_buf);
    _ = try server.processCrypto(&fin_buf, &server_out, io);

    try testing.expect(server.state == .established);
    try testing.expectEqualSlices(u8, &server.app_keys.client.key, &client.app_keys.client.key);
    try testing.expectEqualSlices(u8, &server.app_keys.server.key, &client.app_keys.server.key);
}

fn readU24(data: *const [3]u8) usize {
    return (@as(usize, data[0]) << 16) | (@as(usize, data[1]) << 8) | data[2];
}

fn isIpLiteral(name: []const u8) bool {
    if (std.Io.net.Ip4Address.parse(name, 0)) |_| return true else |_| {}
    if (std.Io.net.Ip6Address.parse(name, 0)) |_| return true else |_| {}
    return false;
}

test "verify_peer rejects a tampered CertificateVerify signature (#2)" {
    var c = TlsClient.init(std.testing.io);
    c.verify_peer = true;
    // A real, parseable P-256 leaf certificate (CN=localhost test cert).
    const leaf = [_]u8{
        48,  130, 1,   161, 48,  130, 1,   71,  160, 3,   2,   1,   2,   2,   20,  92,
        18,  84,  236, 65,  110, 53,  250, 115, 136, 9,   61,  184, 251, 68,  31,  199,
        25,  111, 109, 48,  10,  6,   8,   42,  134, 72,  206, 61,  4,   3,   2,   48,
        20,  49,  18,  48,  16,  6,   3,   85,  4,   3,   12,  9,   108, 111, 99,  97,
        108, 104, 111, 115, 116, 48,  30,  23,  13,  50,  54,  48,  54,  49,  54,  49,
        48,  51,  49,  52,  56,  90,  23,  13,  50,  56,  48,  57,  49,  56,  49,  48,
        51,  49,  52,  56,  90,  48,  20,  49,  18,  48,  16,  6,   3,   85,  4,   3,
        12,  9,   108, 111, 99,  97,  108, 104, 111, 115, 116, 48,  89,  48,  19,  6,
        7,   42,  134, 72,  206, 61,  2,   1,   6,   8,   42,  134, 72,  206, 61,  3,
        1,   7,   3,   66,  0,   4,   252, 91,  5,   151, 113, 143, 238, 3,   121, 231,
        152, 106, 72,  70,  215, 250, 49,  96,  229, 158, 54,  106, 125, 239, 233, 225,
        121, 36,  59,  40,  102, 95,  124, 157, 14,  228, 119, 67,  74,  244, 40,  123,
        234, 26,  87,  217, 104, 120, 96,  227, 190, 94,  7,   2,   234, 22,  67,  209,
        156, 85,  36,  6,   1,   41,  163, 119, 48,  117, 48,  29,  6,   3,   85,  29,
        14,  4,   22,  4,   20,  250, 160, 162, 184, 50,  180, 152, 55,  140, 80,  9,
        127, 47,  189, 217, 6,   2,   118, 210, 226, 48,  31,  6,   3,   85,  29,  35,
        4,   24,  48,  22,  128, 20,  250, 160, 162, 184, 50,  180, 152, 55,  140, 80,
        9,   127, 47,  189, 217, 6,   2,   118, 210, 226, 48,  15,  6,   3,   85,  29,
        19,  1,   1,   255, 4,   5,   48,  3,   1,   1,   255, 48,  34,  6,   3,   85,
        29,  17,  4,   27,  48,  25,  130, 9,   108, 111, 99,  97,  108, 104, 111, 115,
        116, 130, 6,   115, 101, 114, 118, 101, 114, 135, 4,   127, 0,   0,   1,   48,
        10,  6,   8,   42,  134, 72,  206, 61,  4,   3,   2,   3,   72,  0,   48,  69,
        2,   32,  76,  25,  154, 172, 200, 252, 135, 147, 210, 63,  66,  226, 215, 68,
        151, 181, 254, 208, 104, 86,  207, 53,  171, 148, 206, 223, 97,  209, 213, 233,
        94,  111, 2,   33,  0,   217, 227, 26,  64,  135, 205, 198, 138, 200, 191, 4,
        222, 47,  179, 42,  126, 110, 54,  2,   246, 11,  83,  63,  154, 52,  110, 113,
        13,  119, 7,   113, 68,
    };
    @memcpy(c.server_leaf_der[0..leaf.len], &leaf);
    c.server_leaf_der_len = leaf.len;
    // CertificateVerify: ecdsa_secp256r1_sha256 (0x0403), an 8-byte DER ECDSA
    // signature {r=1, s=1} — well-formed but does NOT match the cert's key.
    const cv = [_]u8{ 0x04, 0x03, 0x00, 0x08, 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01 };
    try std.testing.expectError(error.CertVerifyFailed, c.verifyCertVerify(&cv));
}

// ---------------------------------------------------------------------------
// Handshake message order / authentication regressions (issue #84)
// ---------------------------------------------------------------------------

/// A client that has processed a real TlsServer's ServerHello, plus the
/// server's Handshake-epoch flight split into its messages.
const TestFlight = struct {
    client: TlsClient,
    server: tls.TlsServer,
    buf: [8192]u8,
    ee: []const u8 = &.{},
    cert: []const u8 = &.{},
    cv: []const u8 = &.{},
    fin: []const u8 = &.{},

    /// With `verify_peer`, the server presents the test PKI chain
    /// (testdata/pki: leaf "localhost" <- intermediate <- root) and the client
    /// trusts the test root; otherwise the server's ephemeral self-signed cert.
    fn init(self: *TestFlight, io: std.Io, verify_peer: bool) !void {
        return self.initWith(io, verify_peer, &.{ test_pki.leaf, test_pki.inter }, test_pki.leaf_scalar);
    }

    fn initWith(self: *TestFlight, io: std.Io, verify_peer: bool, chain: []const []const u8, scalar: *const [32]u8) !void {
        self.client = TlsClient.init(io);
        self.client.verify_peer = verify_peer;
        var ch_buf: [1024]u8 = undefined;
        const ch_len = self.client.buildClientHello(&ch_buf);
        if (verify_peer) {
            self.client.trust_store = try test_pki.trustStore();
            try self.client.setServerName("localhost");
            self.client.now_sec = std.Io.Clock.real.now(io).toSeconds();
            self.server = try tls.TlsServer.initFromCert(chain[0], scalar.*, .p256, io);
            var entries: [8192]u8 = undefined;
            self.server.setCertChain(test_pki.entries(&entries, chain));
        } else {
            self.server = try tls.TlsServer.init(io);
        }
        const n = try self.server.processCrypto(ch_buf[0..ch_len], &self.buf, io);
        const sh_len = 4 + readU24(self.buf[1..4]);
        try self.client.processServerHello(self.buf[0..sh_len]);
        var pos = sh_len;
        while (pos < n) {
            const end = pos + 4 + readU24(self.buf[pos + 1 ..][0..3]);
            const msg = self.buf[pos..end];
            switch (msg[0]) {
                HS_ENCRYPTED_EXTENSIONS => self.ee = msg,
                HS_CERTIFICATE => self.cert = msg,
                HS_CERTIFICATE_VERIFY => self.cv = msg,
                HS_FINISHED => self.fin = msg,
                else => return error.UnexpectedTestMessage,
            }
            pos = end;
        }
    }
};

/// The test PKI generated by testdata/pki/gen.sh.
const test_pki = struct {
    const root = @embedFile("testdata/pki/root.der");
    const inter = @embedFile("testdata/pki/inter.der");
    const leaf = @embedFile("testdata/pki/leaf.der");
    const leaf_scalar = @embedFile("testdata/pki/leaf.scalar");
    const other_leaf = @embedFile("testdata/pki/other_leaf.der");
    const other_leaf_scalar = @embedFile("testdata/pki/other_leaf.scalar");
    const forged = @embedFile("testdata/pki/forged.der");
    const forged_scalar = @embedFile("testdata/pki/forged.scalar");

    var bundle: cert_verify.Bundle = .empty;
    var loaded = false;

    /// Trust store holding only the test root (process lifetime, never freed).
    fn trustStore() !*const cert_verify.Bundle {
        if (!loaded) {
            try cert_verify.addDerToBundle(&bundle, std.heap.page_allocator, root, 0);
            loaded = true;
        }
        return &bundle;
    }

    /// Format DER certificates as a TLS 1.3 certificate_list (no extensions).
    fn entries(buf: []u8, ders: []const []const u8) []const u8 {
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
};

/// What an on-path attacker that completed the ECDHE exchange can do: compute a
/// valid server Finished over whatever messages it chose to send (`prior`).
fn forgeServerFinished(client: *const TlsClient, prior: []const u8) [36]u8 {
    var t = client.transcript;
    t.update(prior);
    var th: [32]u8 = undefined;
    t.final(&th);
    var finished_key: [32]u8 = undefined;
    crypto.hkdfExpandLabel(&finished_key, client.server_hs_secret, "finished", "");
    var out: [36]u8 = .{ HS_FINISHED, 0, 0, 32 } ++ @as([32]u8, @splat(0));
    Hmac256.create(out[4..36], &th, &finished_key);
    return out;
}

fn concat(buf: []u8, parts: []const []const u8) []const u8 {
    var n: usize = 0;
    for (parts) |p| {
        @memcpy(buf[n..][0..p.len], p);
        n += p.len;
    }
    return buf[0..n];
}

test "tls_client #84: verify_peer accepts the honest EE→Cert→CV→Finished flight" {
    var f: TestFlight = undefined;
    try f.init(std.testing.io, true);
    var buf: [8192]u8 = undefined;
    const flight = concat(&buf, &.{ f.ee, f.cert, f.cv, f.fin });
    _ = try f.client.processHandshakeMessages(flight);
    try std.testing.expect(f.client.state == .established);
    try std.testing.expect(f.client.cert_verified);
}

test "tls_client #84: EE + forged Finished without Certificate/CertificateVerify is rejected" {
    // The authentication bypass: the attacker omits Cert and CV and sends a
    // Finished it computed itself. Rejected with and without verify_peer — a
    // full (non-PSK) handshake must authenticate the server (RFC 8446 §4.4).
    for ([_]bool{ true, false }) |verify| {
        var f: TestFlight = undefined;
        try f.init(std.testing.io, verify);
        const fin = forgeServerFinished(&f.client, f.ee);
        var buf: [8192]u8 = undefined;
        const flight = concat(&buf, &.{ f.ee, &fin });
        try std.testing.expectError(error.UnexpectedMessage, f.client.processHandshakeMessages(flight));
        try std.testing.expect(f.client.state != .established);
    }
}

test "tls_client #84: Certificate + forged Finished without CertificateVerify is rejected" {
    var f: TestFlight = undefined;
    try f.init(std.testing.io, true);
    var prior_buf: [8192]u8 = undefined;
    const prior = concat(&prior_buf, &.{ f.ee, f.cert });
    const fin = forgeServerFinished(&f.client, prior);
    var buf: [8192]u8 = undefined;
    const flight = concat(&buf, &.{ prior, &fin });
    try std.testing.expectError(error.UnexpectedMessage, f.client.processHandshakeMessages(flight));
    try std.testing.expect(f.client.state != .established);
}

test "tls_client #84: CertificateVerify before Certificate is rejected" {
    var f: TestFlight = undefined;
    try f.init(std.testing.io, true);
    var buf: [8192]u8 = undefined;
    const flight = concat(&buf, &.{ f.ee, f.cv, f.cert, f.fin });
    try std.testing.expectError(error.UnexpectedMessage, f.client.processHandshakeMessages(flight));
    try std.testing.expect(f.client.state != .established);
}

test "tls_client #84: a duplicate Certificate is rejected" {
    var f: TestFlight = undefined;
    try f.init(std.testing.io, true);
    var buf: [8192]u8 = undefined;
    const flight = concat(&buf, &.{ f.ee, f.cert, f.cert, f.cv, f.fin });
    try std.testing.expectError(error.UnexpectedMessage, f.client.processHandshakeMessages(flight));
}

test "tls_client #84: Certificate after CertificateVerify cannot replace the leaf" {
    var f: TestFlight = undefined;
    try f.init(std.testing.io, true);
    var buf: [8192]u8 = undefined;
    const flight = concat(&buf, &.{ f.ee, f.cert, f.cv, f.cert, f.fin });
    try std.testing.expectError(error.UnexpectedMessage, f.client.processHandshakeMessages(flight));
}

test "tls_client #84: unknown and misplaced handshake messages are rejected, not skipped" {
    const bogus = [_][]const u8{
        &.{ 99, 0, 0, 0 }, // unknown type
        &.{ 4, 0, 0, 0 }, // NewSessionTicket in the Handshake epoch
        &.{ 13, 0, 0, 0 }, // CertificateRequest (client auth unsupported)
    };
    for (bogus) |msg| {
        var f: TestFlight = undefined;
        try f.init(std.testing.io, true);
        var buf: [8192]u8 = undefined;
        const flight = concat(&buf, &.{ f.ee, msg, f.cert, f.cv, f.fin });
        try std.testing.expectError(error.UnexpectedMessage, f.client.processHandshakeMessages(flight));
    }
    // A second EncryptedExtensions.
    var f: TestFlight = undefined;
    try f.init(std.testing.io, true);
    var buf: [8192]u8 = undefined;
    const flight = concat(&buf, &.{ f.ee, f.ee });
    try std.testing.expectError(error.UnexpectedMessage, f.client.processHandshakeMessages(flight));
}

test "tls_client #84: a leaf certificate too large to hold fails instead of being skipped" {
    var f: TestFlight = undefined;
    try f.init(std.testing.io, true);
    // Certificate: context(0) + list_len(3) + [cert_len(3) + cert + ext_len(2)]
    const cert_len: usize = f.client.server_leaf_der.len + 1;
    const body_len: usize = 1 + 3 + 3 + cert_len + 2;
    var msg: [4 + 1 + 3 + 3 + cert_verify.max_cert_len + 1 + 2]u8 = @splat(0);
    msg[0] = HS_CERTIFICATE;
    msg[1] = @intCast(body_len >> 16);
    msg[2] = @intCast((body_len >> 8) & 0xff);
    msg[3] = @intCast(body_len & 0xff);
    const list_len = 3 + cert_len + 2;
    msg[5] = @intCast(list_len >> 16);
    msg[6] = @intCast((list_len >> 8) & 0xff);
    msg[7] = @intCast(list_len & 0xff);
    msg[8] = @intCast(cert_len >> 16);
    msg[9] = @intCast((cert_len >> 8) & 0xff);
    msg[10] = @intCast(cert_len & 0xff);
    var buf: [2 * cert_verify.max_cert_len]u8 = undefined;
    const flight = concat(&buf, &.{ f.ee, &msg });
    try std.testing.expectError(error.BadCertificate, f.client.processHandshakeMessages(flight));
}

test "tls_client #116: a flight over 8 KiB reaches the leaf cap through processCrypto" {
    // read_buf must hold a whole encrypted flight, so a chain whose leaf is just
    // over the cap fails with BadCertificate, not BufferOverflow.
    var f: TestFlight = undefined;
    try f.init(std.testing.io, true);
    try std.testing.expect(f.client.state == .wait_encrypted);
    const cert_len: usize = cert_verify.max_cert_len + 1;
    const body_len: usize = 1 + 3 + 3 + cert_len + 2;
    var msg: [4 + 1 + 3 + 3 + cert_verify.max_cert_len + 1 + 2]u8 = @splat(0);
    msg[0] = HS_CERTIFICATE;
    msg[1] = @intCast(body_len >> 16);
    msg[2] = @intCast((body_len >> 8) & 0xff);
    msg[3] = @intCast(body_len & 0xff);
    const list_len = 3 + cert_len + 2;
    msg[5] = @intCast(list_len >> 16);
    msg[6] = @intCast((list_len >> 8) & 0xff);
    msg[7] = @intCast(list_len & 0xff);
    msg[8] = @intCast(cert_len >> 16);
    msg[9] = @intCast((cert_len >> 8) & 0xff);
    msg[10] = @intCast(cert_len & 0xff);
    var buf: [2 * cert_verify.max_cert_len]u8 = undefined;
    const flight = concat(&buf, &.{ f.ee, &msg });
    try std.testing.expect(flight.len > 8192);
    var out: [256]u8 = undefined;
    try std.testing.expectError(error.BadCertificate, f.client.processCrypto(flight, &out, std.testing.io));
}

test "tls_client #84: EncryptedExtensions without transport parameters is missing_extension" {
    var f: TestFlight = undefined;
    try f.init(std.testing.io, true);
    const ee_empty = [_]u8{ HS_ENCRYPTED_EXTENSIONS, 0, 0, 2, 0, 0 };
    try std.testing.expectError(error.MissingExtension, f.client.processHandshakeMessages(&ee_empty));
}

test "tls_client #85: undecodable transport parameters abort instead of defaulting" {
    var f: TestFlight = undefined;
    try f.init(std.testing.io, true);
    // quic_transport_parameters with a truncated parameter (id=0x01, len=8, 1 byte).
    const ee_bad = [_]u8{ HS_ENCRYPTED_EXTENSIONS, 0, 0, 9, 0, 7, 0x00, 0x39, 0, 3, 0x01, 0x08, 0x00 };
    try std.testing.expectError(error.TransportParameterError, f.client.processHandshakeMessages(&ee_bad));
}

test "tls_client #84: PSK resumption EE→Finished still succeeds; a certificate there is rejected" {
    const io = std.testing.io;
    const ticket_key = @as([32]u8, @splat(0x42));

    // First connection: full handshake, then receive a NewSessionTicket.
    var f: TestFlight = undefined;
    f.client = TlsClient.init(io);
    f.client.verify_peer = false; // ephemeral self-signed server cert
    var ch_buf: [1024]u8 = undefined;
    var ch_len = f.client.buildClientHello(&ch_buf);
    f.server = try tls.TlsServer.init(io);
    f.server.ticket_key = &ticket_key;
    f.server.current_time_ns = 1_000_000_000;
    var n = try f.server.processCrypto(ch_buf[0..ch_len], &f.buf, io);
    var sh_len = 4 + readU24(f.buf[1..4]);
    try f.client.processServerHello(f.buf[0..sh_len]);
    _ = try f.client.processHandshakeMessages(f.buf[sh_len..n]);
    var fin_buf: [36]u8 = undefined;
    _ = f.client.buildClientFinished(&fin_buf);
    var scratch: [8192]u8 = undefined;
    _ = try f.server.processCrypto(&fin_buf, &scratch, io);
    var nst: [512]u8 = undefined;
    const nst_len = f.server.buildNewSessionTicket(&nst);
    f.client.processPostHandshake(nst[0..nst_len]);
    const ticket = f.client.getTicket() orelse return error.NoTicket;

    // Grab a real Certificate message to inject later.
    var full: TestFlight = undefined;
    try full.init(io, false);

    for ([_]bool{ false, true }) |inject_cert| {
        var c2 = TlsClient.init(io);
        // The ticket comes from an unverified session, so with verify_peer it
        // would not be offered (#86 ticket binding); this test is about the
        // resumed flight's message order.
        c2.verify_peer = false;
        c2.setTicket(ticket);
        ch_len = c2.buildClientHello(&ch_buf);
        var s2 = try tls.TlsServer.init(io);
        s2.ticket_key = &ticket_key;
        s2.current_time_ns = 1_000_000_000;
        var out: [8192]u8 = undefined;
        n = try s2.processCrypto(ch_buf[0..ch_len], &out, io);
        sh_len = 4 + readU24(out[1..4]);
        try c2.processServerHello(out[0..sh_len]);
        try std.testing.expect(c2.psk_accepted);
        const rest = out[sh_len..n];
        try std.testing.expectEqual(@as(u8, HS_ENCRYPTED_EXTENSIONS), rest[0]);
        const ee = rest[0 .. 4 + readU24(rest[1..4])];
        if (!inject_cert) {
            // Honest resumed flight is exactly EE + Finished.
            try std.testing.expectEqual(@as(u8, HS_FINISHED), rest[ee.len]);
            _ = try c2.processHandshakeMessages(rest);
            try std.testing.expect(c2.state == .established);
        } else {
            var buf: [8192]u8 = undefined;
            const flight = concat(&buf, &.{ ee, full.cert });
            try std.testing.expectError(error.UnexpectedMessage, c2.processHandshakeMessages(flight));
        }
    }
}

// ---------------------------------------------------------------------------
// Certificate chain / name / validity regressions (issue #86)
// ---------------------------------------------------------------------------

/// Run the honest flight for a TestFlight set up by `initWith`.
fn runFlight(f: *TestFlight) !void {
    var buf: [8192]u8 = undefined;
    const flight = concat(&buf, &.{ f.ee, f.cert, f.cv, f.fin });
    _ = try f.client.processHandshakeMessages(flight);
}

test "tls_client #86: leaf <- intermediate <- trusted root, matching name: accepted" {
    var f: TestFlight = undefined;
    try f.init(std.testing.io, true);
    try runFlight(&f);
    try std.testing.expect(f.client.state == .established);
}

test "tls_client #86: certificate from an unknown root is rejected" {
    var f: TestFlight = undefined;
    try f.initWith(std.testing.io, true, &.{test_pki.other_leaf}, test_pki.other_leaf_scalar);
    try std.testing.expectError(error.UnknownCa, runFlight(&f));
    try std.testing.expect(f.client.state != .established);
}

test "tls_client #86: leaf without its intermediate does not chain to the root" {
    var f: TestFlight = undefined;
    try f.initWith(std.testing.io, true, &.{test_pki.leaf}, test_pki.leaf_scalar);
    try std.testing.expectError(error.UnknownCa, runFlight(&f));
}

test "tls_client #86: expired and not-yet-valid certificates are rejected" {
    // The test PKI is valid for ~100 years from generation; move the clock.
    for ([_]i64{ 7_258_118_400, 0 }) |t| { // 2200-01-01, 1970-01-01
        var f: TestFlight = undefined;
        try f.init(std.testing.io, true);
        f.client.now_sec = t;
        try std.testing.expectError(error.CertificateExpired, runFlight(&f));
        try std.testing.expect(f.client.state != .established);
    }
}

test "tls_client #86: wrong server name is rejected; the CN is never used" {
    for ([_][]const u8{ "example.com", "zquic test intermediate CA", "127.0.0.2", "local" }) |name| {
        var f: TestFlight = undefined;
        try f.init(std.testing.io, true);
        try f.client.setServerName(name);
        try std.testing.expectError(error.CertificateHostMismatch, runFlight(&f));
    }
}

test "tls_client #86: a certificate signed by a non-CA leaf is rejected (basicConstraints)" {
    // forged ("victim.example") is validly signed by leaf's key, and leaf chains
    // to the trusted root — only the cA=FALSE check stops this chain.
    var f: TestFlight = undefined;
    try f.initWith(std.testing.io, true, &.{ test_pki.forged, test_pki.leaf, test_pki.inter }, test_pki.forged_scalar);
    try f.client.setServerName("victim.example");
    try std.testing.expectError(error.BadCertificate, runFlight(&f));
}

test "tls_client #86: chain presented out of order is rejected" {
    var f: TestFlight = undefined;
    try f.initWith(std.testing.io, true, &.{ test_pki.leaf, test_pki.root, test_pki.inter }, test_pki.leaf_scalar);
    try std.testing.expectError(error.BadCertificate, runFlight(&f));
}

test "tls_client #86: verification on with no trust store fails closed" {
    var f: TestFlight = undefined;
    try f.init(std.testing.io, true);
    f.client.trust_store = null;
    try std.testing.expectError(error.UnknownCa, runFlight(&f));
}

test "tls_client #86: the explicit opt-out accepts an untrusted server" {
    var f: TestFlight = undefined;
    try f.init(std.testing.io, false);
    try runFlight(&f);
    try std.testing.expect(f.client.state == .established);
}

test "tls_client #86: SNI carries DNS names only" {
    var c = TlsClient.init(std.testing.io);
    var buf: [1024]u8 = undefined;
    try c.setServerName("example.com");
    var n = c.buildClientHello(&buf);
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], &[_]u8{ 0x00, 0x00, 0x00, 0x10, 0x00, 0x0e, 0x00, 0x00, 0x0b } ++ "example.com".*) != null);
    try c.setServerName("127.0.0.1");
    n = c.buildClientHello(&buf);
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "127.0.0.1") == null);
}

// ---------------------------------------------------------------------------
// Session tickets are bound to the server they were verified for (#86,
// RFC 8446 §4.6.1)
// ---------------------------------------------------------------------------

const resumption_ticket_key = @as([32]u8, @splat(0x42));

/// A TlsServer presenting the test PKI chain (leaf "localhost", 127.0.0.1)
/// that issues and accepts session tickets.
fn pkiTicketServer(io: std.Io) !tls.TlsServer {
    var s = try tls.TlsServer.initFromCert(test_pki.leaf, test_pki.leaf_scalar.*, .p256, io);
    var entries: [8192]u8 = undefined;
    s.setCertChain(test_pki.entries(&entries, &.{ test_pki.leaf, test_pki.inter }));
    s.ticket_key = &resumption_ticket_key;
    s.current_time_ns = 1_000_000_000;
    return s;
}

/// A client configured like Connection.connect would: name, trust store, clock.
fn ticketClient(io: std.Io, verify: bool, name: []const u8) !TlsClient {
    var c = TlsClient.init(io);
    c.verify_peer = verify;
    try c.setServerName(name);
    c.trust_store = try test_pki.trustStore();
    c.now_sec = std.Io.Clock.real.now(io).toSeconds();
    return c;
}

/// Run `c`'s handshake against a fresh PKI ticket server. On success, also
/// deliver a NewSessionTicket and return the client's ticket.
fn handshakeWithPki(c: *TlsClient, io: std.Io) !SessionTicket {
    var ch_buf: [1024]u8 = undefined;
    const ch_len = c.buildClientHello(&ch_buf);
    var s = try pkiTicketServer(io);
    var out: [8192]u8 = undefined;
    const n = try s.processCrypto(ch_buf[0..ch_len], &out, io);
    const sh_len = 4 + readU24(out[1..4]);
    try c.processServerHello(out[0..sh_len]);
    _ = try c.processHandshakeMessages(out[sh_len..n]);
    if (c.state != .established) return error.NotEstablished;
    var fin_buf: [36]u8 = undefined;
    _ = c.buildClientFinished(&fin_buf);
    var scratch: [8192]u8 = undefined;
    _ = try s.processCrypto(&fin_buf, &scratch, io);
    var nst: [512]u8 = undefined;
    const nst_len = s.buildNewSessionTicket(&nst);
    c.processPostHandshake(nst[0..nst_len]);
    return c.getTicket() orelse error.NoTicket;
}

test "tls_client #86: a ticket from an unverified session is not used to skip verification" {
    const io = std.testing.io;
    // Session 1: verification off (e.g. a test or interop config) for bank.example.
    var c1 = try ticketClient(io, false, "bank.example");
    const ticket = try handshakeWithPki(&c1, io);
    try std.testing.expect(!ticket.verified);

    // Session 2: verification on, same name. The ticket must not be offered: a
    // resumed handshake carries no Certificate, so it would complete with the
    // server never authenticated. Instead a full handshake runs, and the
    // localhost certificate does not match bank.example.
    var c2 = try ticketClient(io, true, "bank.example");
    c2.setTicket(ticket);
    try std.testing.expectError(error.CertificateHostMismatch, handshakeWithPki(&c2, io));
    try std.testing.expect(!c2.psk_accepted);
    try std.testing.expect(c2.state != .established);
    // The dropped ticket cannot come back out re-stamped by this session.
    try std.testing.expect(c2.getTicket() == null);
}

test "tls_client #86: a ticket is only offered to the server name it was issued for" {
    const io = std.testing.io;
    // Session 1: verified for localhost.
    var c1 = try ticketClient(io, true, "localhost");
    const ticket = try handshakeWithPki(&c1, io);
    try std.testing.expect(ticket.verified);
    try std.testing.expectEqualStrings("localhost", ticket.server_name[0..ticket.server_name_len]);

    // Same name (case-insensitively): resumes, and the session counts as verified.
    var c2 = try ticketClient(io, true, "LocalHost");
    c2.setTicket(ticket);
    const ticket2 = try handshakeWithPki(&c2, io);
    try std.testing.expect(c2.psk_accepted);
    try std.testing.expect(ticket2.verified);

    // Another name: no resumption. The full handshake then checks the
    // certificate against that name, which it does not cover.
    for ([_]bool{ true, false }) |verify| {
        var c3 = try ticketClient(io, verify, "bank.example");
        c3.setTicket(ticket);
        if (verify) {
            try std.testing.expectError(error.CertificateHostMismatch, handshakeWithPki(&c3, io));
        } else {
            _ = try handshakeWithPki(&c3, io);
        }
        try std.testing.expect(!c3.psk_accepted);
    }
}

test "tls_client #86: a ticket verified under one trust store is not used under another" {
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    var c1 = try ticketClient(io, true, "localhost");
    const ticket = try handshakeWithPki(&c1, io);
    try std.testing.expect(ticket.verified);

    // Store B trusts only an unrelated root: no resumption, and the full
    // handshake cannot verify the server.
    var only_other: cert_verify.Bundle = .empty;
    defer only_other.deinit(gpa);
    try cert_verify.addDerToBundle(&only_other, gpa, @embedFile("testdata/pki/other_root.der"), 0);
    var c2 = try ticketClient(io, true, "localhost");
    c2.trust_store = &only_other;
    c2.setTicket(ticket);
    try std.testing.expectError(error.UnknownCa, handshakeWithPki(&c2, io));
    try std.testing.expect(!c2.psk_accepted);

    // Store C also trusts the server's root but is a different store: the
    // ticket is not reused, and a full verified handshake succeeds.
    var both: cert_verify.Bundle = .empty;
    defer both.deinit(gpa);
    try cert_verify.addDerToBundle(&both, gpa, test_pki.root, 0);
    try cert_verify.addDerToBundle(&both, gpa, @embedFile("testdata/pki/other_root.der"), 0);
    var c3 = try ticketClient(io, true, "localhost");
    c3.trust_store = &both;
    c3.setTicket(ticket);
    _ = try handshakeWithPki(&c3, io);
    try std.testing.expect(!c3.psk_accepted);
    try std.testing.expect(c3.cert_verified);

    // The same store resumes.
    var c4 = try ticketClient(io, true, "localhost");
    c4.setTicket(ticket);
    _ = try handshakeWithPki(&c4, io);
    try std.testing.expect(c4.psk_accepted);
}

test "tls_client: a ticket names the trust store the server was verified under" {
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    var store: cert_verify.Bundle = .empty;
    defer store.deinit(gpa);
    try cert_verify.addDerToBundle(&store, gpa, test_pki.root, 0);
    const verified_under = cert_verify.trustStoreId(&store);

    var c1 = try ticketClient(io, true, "localhost");
    c1.trust_store = &store;
    const ticket = try handshakeWithPki(&c1, io);
    try std.testing.expectEqualSlices(u8, &verified_under, &ticket.trust_store_id);

    // The store changes after verification: the ticket still records the
    // anchors the server was verified under, not the store as it is now.
    try cert_verify.addDerToBundle(&store, gpa, @embedFile("testdata/pki/other_root.der"), 0);
    const later = c1.getTicket() orelse return error.NoTicket;
    try std.testing.expectEqualSlices(u8, &verified_under, &later.trust_store_id);

    // A session resumed from that ticket passes the same digest on.
    var c2 = try ticketClient(io, true, "localhost");
    c2.setTicket(ticket);
    const resumed = try handshakeWithPki(&c2, io);
    try std.testing.expect(c2.psk_accepted);
    try std.testing.expectEqualSlices(u8, &verified_under, &resumed.trust_store_id);
}

test "tls_client: a store swapped between Certificate and CertificateVerify is not named in the ticket" {
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    var verified_store: cert_verify.Bundle = .empty;
    defer verified_store.deinit(gpa);
    try cert_verify.addDerToBundle(&verified_store, gpa, test_pki.root, 0);
    var other_store: cert_verify.Bundle = .empty;
    defer other_store.deinit(gpa);
    try cert_verify.addDerToBundle(&other_store, gpa, @embedFile("testdata/pki/other_root.der"), 0);

    // Session 1: the flight arrives split after Certificate, and the store is
    // swapped before CertificateVerify.
    var c1 = try ticketClient(io, true, "localhost");
    c1.trust_store = &verified_store;
    var ch_buf: [1024]u8 = undefined;
    const ch_len = c1.buildClientHello(&ch_buf);
    var s = try pkiTicketServer(io);
    var out: [8192]u8 = undefined;
    const n = try s.processCrypto(ch_buf[0..ch_len], &out, io);
    const sh_len = 4 + readU24(out[1..4]);
    try c1.processServerHello(out[0..sh_len]);
    const hs = out[sh_len..n];
    const ee_len = 4 + readU24(hs[1..4]);
    try std.testing.expectEqual(HS_CERTIFICATE, hs[ee_len]);
    const split = ee_len + 4 + readU24(hs[ee_len + 1 ..][0..3]);
    try std.testing.expectEqual(split, try c1.processHandshakeMessages(hs[0..split]));
    try std.testing.expect(c1.hs_expect == .certificate_verify);
    c1.trust_store = &other_store;
    _ = try c1.processHandshakeMessages(hs[split..]);
    try std.testing.expect(c1.state == .established);
    var fin_buf: [36]u8 = undefined;
    _ = c1.buildClientFinished(&fin_buf);
    var scratch: [8192]u8 = undefined;
    _ = try s.processCrypto(&fin_buf, &scratch, io);
    var nst: [512]u8 = undefined;
    const nst_len = s.buildNewSessionTicket(&nst);
    c1.processPostHandshake(nst[0..nst_len]);
    const ticket = c1.getTicket() orelse return error.NoTicket;
    const verified_id = cert_verify.trustStoreId(&verified_store);
    try std.testing.expectEqualSlices(u8, &verified_id, &ticket.trust_store_id);

    // Session 2 under the swapped-in store: the server was never verified
    // under it, so the ticket is not used and the full handshake fails.
    var c2 = try ticketClient(io, true, "localhost");
    c2.trust_store = &other_store;
    c2.setTicket(ticket);
    try std.testing.expectError(error.UnknownCa, handshakeWithPki(&c2, io));
    try std.testing.expect(!c2.psk_accepted);
}

test "tls_client #86: CertificateVerify scheme must match the leaf key type" {
    // A P-256 leaf with a CertificateVerify claiming Ed25519 or P-384.
    var f: TestFlight = undefined;
    try f.init(std.testing.io, true);
    var buf: [8192]u8 = undefined;
    _ = try f.client.processHandshakeMessages(concat(&buf, &.{ f.ee, f.cert }));
    for ([_]u16{ 0x0807, 0x0503 }) |scheme| {
        var cv: [4 + 64]u8 = @splat(0);
        std.mem.writeInt(u16, cv[0..2], scheme, .big);
        std.mem.writeInt(u16, cv[2..4], 64, .big);
        try std.testing.expectError(error.CertVerifyFailed, f.client.verifyCertVerify(&cv));
    }
}

// ---------------------------------------------------------------------------
// 0-RTT anti-replay (#87, RFC 8446 §8)
// ---------------------------------------------------------------------------

const replay_ticket_key = @as([32]u8, @splat(0x5a));

/// Full handshake with the server clock at `issued_ns`; the client receives
/// the NewSessionTicket at the same instant.
fn issueReplayTicket(io: std.Io, issued_ns: i64) !SessionTicket {
    var c = TlsClient.init(io);
    c.verify_peer = false;
    c.current_time_ns = issued_ns;
    var ch_buf: [1024]u8 = undefined;
    const ch_len = c.buildClientHello(&ch_buf);
    var s = try tls.TlsServer.init(io);
    s.ticket_key = &replay_ticket_key;
    s.current_time_ns = issued_ns;
    var out: [8192]u8 = undefined;
    const n = try s.processCrypto(ch_buf[0..ch_len], &out, io);
    const sh_len = 4 + readU24(out[1..4]);
    try c.processServerHello(out[0..sh_len]);
    _ = try c.processHandshakeMessages(out[sh_len..n]);
    var fin_buf: [36]u8 = undefined;
    _ = c.buildClientFinished(&fin_buf);
    var scratch: [8192]u8 = undefined;
    _ = try s.processCrypto(&fin_buf, &scratch, io);
    var nst: [512]u8 = undefined;
    const nst_len = s.buildNewSessionTicket(&nst);
    c.processPostHandshake(nst[0..nst_len]);
    return c.getTicket() orelse error.NoTicket;
}

/// Build a resumption ClientHello with the client clock at `client_ns`.
fn resumeHello(io: std.Io, ticket: SessionTicket, client_ns: i64, buf: []u8) usize {
    var c = TlsClient.init(io);
    c.verify_peer = false;
    c.current_time_ns = client_ns;
    c.setTicket(ticket);
    return c.buildClientHello(buf);
}

const ResumeResult = struct { psk: bool, early: bool };

/// Feed `ch` to a fresh server with its clock at `server_ns`.
fn serverSees(io: std.Io, ch: []const u8, server_ns: i64, cache: ?*tls.ReplayCache) !ResumeResult {
    var s = try tls.TlsServer.init(io);
    s.ticket_key = &replay_ticket_key;
    s.current_time_ns = server_ns;
    s.replay_cache = cache;
    var out: [8192]u8 = undefined;
    _ = try s.processCrypto(ch, &out, io);
    return .{ .psk = s.is_psk_handshake, .early = s.accept_early_data };
}

test "tls #87: obfuscated_ticket_age carries the ticket's age" {
    const io = std.testing.io;
    const ticket = try issueReplayTicket(io, 1_000_000_000);
    var c = TlsClient.init(io);
    c.verify_peer = false;
    c.current_time_ns = 1_000_000_000 + 3_500 * std.time.ns_per_ms;
    c.setTicket(ticket);
    var buf: [1024]u8 = undefined;
    const n = c.buildClientHello(&buf);
    const ch = try tls.parseClientHello(buf[0..n]);
    try std.testing.expectEqual(@as(u32, 3_500), ch.psk_obfuscated_age -% ticket.age_add);
}

test "tls #87: a fresh ticket's 0-RTT is accepted" {
    const io = std.testing.io;
    const t0: i64 = 1_000_000_000;
    const ticket = try issueReplayTicket(io, t0);
    var buf: [1024]u8 = undefined;
    // An hour later, client and server agree on the age.
    const later = t0 + 3600 * std.time.ns_per_s;
    const n = resumeHello(io, ticket, later, &buf);
    const r = try serverSees(io, buf[0..n], later + 50 * std.time.ns_per_ms, null);
    try std.testing.expect(r.psk and r.early);
}

test "tls #87: a stale or skewed ticket age declines 0-RTT but still resumes" {
    const io = std.testing.io;
    const t0: i64 = 1_000_000_000;
    const ticket = try issueReplayTicket(io, t0);
    var buf: [1024]u8 = undefined;
    const claimed = t0 + 20 * std.time.ns_per_s;
    const n = resumeHello(io, ticket, claimed, &buf);
    const ch = buf[0..n];
    const win = tls.TICKET_AGE_WINDOW_MS * std.time.ns_per_ms;
    // Server sees the ClientHello later than the client claims (a delayed replay).
    var r = try serverSees(io, ch, claimed + win + std.time.ns_per_ms, null);
    try std.testing.expect(r.psk and !r.early);
    // Client claims an age older than the server measures.
    r = try serverSees(io, ch, claimed - win - std.time.ns_per_ms, null);
    try std.testing.expect(r.psk and !r.early);
    // Just inside the window is still accepted.
    r = try serverSees(io, ch, claimed + win, null);
    try std.testing.expect(r.psk and r.early);
}

test "tls #87: a replayed ticket declines 0-RTT the second time" {
    const io = std.testing.io;
    const t0: i64 = 1_000_000_000;
    const ticket = try issueReplayTicket(io, t0);
    var entries: [4]tls.ReplayCache.Entry = undefined;
    var cache = tls.ReplayCache.init(&entries);
    var buf: [1024]u8 = undefined;
    const n = resumeHello(io, ticket, t0 + std.time.ns_per_s, &buf);
    const now = t0 + std.time.ns_per_s;
    var r = try serverSees(io, buf[0..n], now, &cache);
    try std.testing.expect(r.psk and r.early);
    // Same ClientHello replayed: falls back to 1-RTT.
    r = try serverSees(io, buf[0..n], now + std.time.ns_per_ms, &cache);
    try std.testing.expect(r.psk and !r.early);
    // A new ClientHello with the same ticket is also refused 0-RTT.
    const n2 = resumeHello(io, ticket, now + 2 * std.time.ns_per_s, &buf);
    r = try serverSees(io, buf[0..n2], now + 2 * std.time.ns_per_s, &cache);
    try std.testing.expect(r.psk and !r.early);
}

test "tls #87: replay cache is bounded and declines when full" {
    var entries: [2]tls.ReplayCache.Entry = undefined;
    var cache = tls.ReplayCache.init(&entries);
    const t: i64 = 5 * std.time.ns_per_s;
    try std.testing.expect(cache.insert("a", t));
    try std.testing.expect(cache.insert("b", t));
    try std.testing.expect(!cache.insert("a", t));
    // Full of live entries: decline rather than forget a ticket.
    try std.testing.expect(!cache.insert("c", t));
    // Once entries outlive the replay window their slots are reused.
    const later = t + 2 * tls.TICKET_AGE_WINDOW_MS * std.time.ns_per_ms;
    try std.testing.expect(cache.insert("c", later));
    try std.testing.expect(cache.insert("a", later));
}

test "tls #87: a 1-RTT resumption does not use up the ticket's 0-RTT" {
    const io = std.testing.io;
    const t0: i64 = 1_000_000_000;
    const ticket = try issueReplayTicket(io, t0);
    var entries: [4]tls.ReplayCache.Entry = undefined;
    var cache = tls.ReplayCache.init(&entries);
    var buf: [1024]u8 = undefined;
    const now = t0 + std.time.ns_per_s;
    var c = TlsClient.init(io);
    c.verify_peer = false;
    c.current_time_ns = now;
    c.setTicket(ticket);
    c.offer_early_data = false;
    var n = c.buildClientHello(&buf);
    var r = try serverSees(io, buf[0..n], now, &cache);
    try std.testing.expect(r.psk and !r.early);
    n = resumeHello(io, ticket, now + std.time.ns_per_s, &buf);
    r = try serverSees(io, buf[0..n], now + std.time.ns_per_s, &cache);
    try std.testing.expect(r.psk and r.early);
}

test "tls #87: ticket age de-obfuscates across u32 wrap" {
    const t0: i64 = 1_000_000_000;
    // age_add near the top of u32: age_ms + age_add wraps.
    const age_add: u32 = 0xFFFFFFF0;
    const claimed = t0 + 5 * std.time.ns_per_s;
    const age_ms: u32 = 5_000;
    const obf = age_ms +% age_add;
    try std.testing.expect(obf < age_add);
    try std.testing.expect(tls.ticketAgeFresh(obf, age_add, claimed - t0));
    try std.testing.expect(!tls.ticketAgeFresh(obf, age_add, claimed - t0 + (tls.TICKET_AGE_WINDOW_MS + 1) * std.time.ns_per_ms));
}
