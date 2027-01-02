//! QUIC connection state machine (RFC 9000).
//!
//! Sans-I/O design: the caller owns the UDP socket and event loop.
//! The connection is driven by:
//!
//!   connection.receive(data, src) — feed a received UDP datagram
//!   connection.send(out, now_ns)   — drain the next UDP datagram to transmit
//!   connection.nextTimeout()      — nanosecond deadline for tick()
//!   connection.tick(now_ns)       — drive timer-based events
//!
//! No sockets, no threads, no allocator in the hot path.

const std = @import("std");
const crypto = @import("crypto.zig");
const crypto_simd = @import("crypto_simd.zig");
const packet = @import("packet.zig");
const frame = @import("frame.zig");
const tls = @import("tls.zig");
const cert_verify = @import("cert_verify.zig");
const transport_params = @import("transport_params.zig");
const varint = @import("varint.zig");
const cid_mod = @import("connection_id.zig");
const stream_mod = @import("stream.zig");
const flow_control = @import("flow_control.zig");
const cc_mod = @import("congestion/cc.zig");
const loss_recovery_mod = @import("loss_recovery.zig");
const build_options = @import("build_options");

const ConnectionId = cid_mod.ConnectionId;

// ---------------------------------------------------------------------------
// Address (sans std.net — caller provides raw sockaddr bytes)
// ---------------------------------------------------------------------------

pub const SocketAddr = union(enum(u1)) {
    v4: struct { addr: [4]u8, port: u16 },
    v6: struct { addr: [16]u8, port: u16 },

    pub fn eql(a: SocketAddr, b: SocketAddr) bool {
        return switch (a) {
            .v4 => |av4| switch (b) {
                .v4 => |bv4| av4.port == bv4.port and std.mem.eql(u8, &av4.addr, &bv4.addr),
                .v6 => false,
            },
            .v6 => |av6| switch (b) {
                .v6 => |bv6| av6.port == bv6.port and std.mem.eql(u8, &av6.addr, &bv6.addr),
                .v4 => false,
            },
        };
    }

    /// Returns true if only the port differs (same address family + IP).
    /// RFC 9000 §9.4: port-only changes indicate NAT rebinding, not path migration.
    pub fn isPortOnlyChange(a: SocketAddr, b: SocketAddr) bool {
        return switch (a) {
            .v4 => |av4| switch (b) {
                .v4 => |bv4| std.mem.eql(u8, &av4.addr, &bv4.addr) and av4.port != bv4.port,
                .v6 => false,
            },
            .v6 => |av6| switch (b) {
                .v6 => |bv6| std.mem.eql(u8, &av6.addr, &bv6.addr) and av6.port != bv6.port,
                .v4 => false,
            },
        };
    }
};

// ---------------------------------------------------------------------------
// Event queue
// ---------------------------------------------------------------------------

pub const EVENT_QUEUE_DEPTH = 256;

pub const Event = union(enum) {
    stream_data: struct { stream_id: u62 },
    stream_reset: struct { stream_id: u62, error_code: u62 },
    /// `handshake_timed_out`: closed by Config.handshake_timeout_ns, without a
    /// CONNECTION_CLOSE from either side.
    connection_closed: struct { error_code: u62, is_app: bool, handshake_timed_out: bool = false },
    connected,
    stop_sending: struct { stream_id: u62, error_code: u62 },
    /// `peer_addr` changed: receive() followed the peer to a new address or back to
    /// an old one, or tick() returned to the last validated address because the new
    /// one was not validated in time. Also pushed by notePreferredAddressMigration().
    path_migrated,
    /// A Retry packet was sent; caller should drain send buf, then discard this connection object.
    retry_sent,
    /// Idle timeout expired (RFC 9000 §10.1) — connection closed silently, no CONNECTION_CLOSE sent.
    idle_timed_out,
};

pub const EventQueue = struct {
    items: [EVENT_QUEUE_DEPTH]Event = undefined,
    head: usize = 0,
    tail: usize = 0,

    pub fn push(self: *EventQueue, ev: Event) void {
        if (self.tail - self.head >= EVENT_QUEUE_DEPTH) return; // drop if full
        self.items[self.tail & (EVENT_QUEUE_DEPTH - 1)] = ev;
        self.tail += 1;
    }

    pub fn pop(self: *EventQueue) ?Event {
        if (self.head == self.tail) return null;
        const ev = self.items[self.head & (EVENT_QUEUE_DEPTH - 1)];
        self.head += 1;
        return ev;
    }

    pub fn isEmpty(self: *const EventQueue) bool {
        return self.head == self.tail;
    }
};

// ---------------------------------------------------------------------------
// Hot path struct — exactly 64 bytes, cache-line aligned
// ---------------------------------------------------------------------------

pub const ConnState = enum(u8) {
    idle = 0,
    handshake = 1,
    established = 2,
    closing = 3,
    draining = 4,
    closed = 5,
};

pub const ConnectionHot = struct {
    /// Largest received packet number per epoch [Initial, Handshake, 1-RTT].
    rx_pn: [3]u64,
    /// Next TX packet number per epoch.
    tx_pn: [3]u64,
    state: ConnState,
    /// Current crypto epoch (0=Initial, 1=Handshake, 2=1-RTT).
    epoch: u8,
    /// Whether we have seen at least one valid packet in each epoch.
    /// Used for simplified PN replay protection: once true, packets with
    /// pn <= rx_pn[epoch] are silently dropped (RFC 9000 §17 simplified).
    rx_pn_valid: [3]bool,
    _pad: [11]u8,

    comptime {
        std.debug.assert(@sizeOf(ConnectionHot) == 64);
    }
};

// ---------------------------------------------------------------------------
// Send queue
// ---------------------------------------------------------------------------

pub const MAX_PACKET_SIZE = 1500; // Maximum received packet size (standard MTU)
pub const MAX_SEND_PACKET_SIZE = 1452; // Maximum packet size for sending (UDP datagram limit)
/// Longest Retry token a client stores and echoes; a longer one is discarded.
pub const MAX_RETRY_TOKEN_LEN = 512;
pub const SEND_QUEUE_DEPTH: usize = build_options.send_queue_depth;
comptime {
    if (SEND_QUEUE_DEPTH < 1 or (SEND_QUEUE_DEPTH & (SEND_QUEUE_DEPTH - 1)) != 0)
        @compileError("send_queue_depth must be a power of 2 >= 1");
    if (SEND_QUEUE_DEPTH * 8 < loss_recovery_mod.MAX_SENT)
        @compileError("send_queue_depth is too small relative to max_sent; burst retransmits will stall. Set -Dsend_queue_depth >= max_sent/8.");
}

/// Maximum number of out-of-order CRYPTO fragments buffered per epoch.
const CRYPTO_STAGE_DEPTH = 16;
/// Maximum bytes in a single staged CRYPTO fragment (conservatively > max QUIC payload).
pub const CRYPTO_STAGE_FRAG = 1400;
/// Maximum number of separate lost ranges waiting to be sent again. Ranges that
/// touch are merged; when the list is full, the stream itself remembers what to
/// send again (Stream.lost), so nothing is forgotten.
/// Counters are u8 — changing this above 255 requires updating counter types too.
const MAX_PENDING_RETX = 128;
/// Datagrams a PTO sends before the handshake is confirmed (RFC 9002 §6.2.4).
const PTO_PROBES = 2;
const MAX_IDLE_PTO_PROBES = 30;
/// Time between probes without stream data once MAX_IDLE_PTO_PROBES are used up.
const SLOW_PROBE_INTERVAL_NS = 5_000_000_000;
/// Keep short-header probes above common peer stateless reset size thresholds.
const MIN_APP_PROBE_PAYLOAD = 21;
comptime {
    if (MAX_PENDING_RETX > std.math.maxInt(u8))
        @compileError("MAX_PENDING_RETX exceeds u8 range; update stream_pending_retx_count and crypto_pending_retx_count to u16");
}

/// Shortest limit for the data in a retransmitted STREAM frame. The packet stays
/// within the 1200 bytes every QUIC path carries (RFC 9000 §14.1): header 1 + 20 +
/// 4, tag 16, STREAM frame header at most 1 + 8 + 8 + 2.
const MIN_RETX_DATA = 1200 - 60;

/// A handshake's budget for sending saved CRYPTO data again: this many times
/// the saved length, or CRYPTO_RESEND_MIN bytes if that is more. A packet counts
/// its size, an Initial no less than the 1200 bytes it is padded to. With the
/// budget used up, each epoch sends one such packet per CRYPTO_SLOW_INTERVAL_NS,
/// which does not use budget. An ACK releases CRYPTO_RELEASE_FACTOR bytes of
/// budget for each byte of saved data that it is the first to acknowledge. The
/// Initial PINGs a client probes with use the same budget.
const CRYPTO_RESEND_FACTOR = 8;
const CRYPTO_RELEASE_FACTOR = 8;
const CRYPTO_RESEND_MIN = 64 * 1024;
const CRYPTO_SLOW_INTERVAL_NS = 1_000_000_000;

/// The acknowledged parts of the saved CRYPTO data of one epoch, sorted and
/// apart. When the list is full, further parts are not kept and may be sent again.
const AckedCrypto = struct {
    const Range = struct { start: u32, end: u32 };

    ranges: [16]Range = undefined,
    count: u8 = 0,

    fn total(self: *const AckedCrypto) u32 {
        var bytes: u32 = 0;
        for (self.ranges[0..self.count]) |r| bytes += r.end - r.start;
        return bytes;
    }

    /// Returns how many bytes are recorded that were not before.
    fn add(self: *AckedCrypto, start: u32, end: u32) u32 {
        if (start >= end) return 0;
        const before = self.total();
        var merged: Range = .{ .start = start, .end = end };
        var first: usize = 0;
        while (first < self.count and self.ranges[first].end < merged.start) first += 1;
        var last = first;
        while (last < self.count and self.ranges[last].start <= merged.end) : (last += 1) {
            merged.start = @min(merged.start, self.ranges[last].start);
            merged.end = @max(merged.end, self.ranges[last].end);
        }
        const count: usize = self.count;
        const new_count = count - (last - first) + 1;
        if (new_count > self.ranges.len) return 0;
        if (last == first) {
            std.mem.copyBackwards(Range, self.ranges[first + 1 .. new_count], self.ranges[first..count]);
        } else {
            std.mem.copyForwards(Range, self.ranges[first + 1 .. new_count], self.ranges[last..count]);
        }
        self.ranges[first] = merged;
        self.count = @intCast(new_count);
        return self.total() - before;
    }

    /// The first part of [from, to) that is not acknowledged.
    fn unacked(self: *const AckedCrypto, from: usize, to: usize) ?struct { start: usize, end: usize } {
        var start = from;
        for (self.ranges[0..self.count]) |r| {
            if (r.end <= start) continue;
            if (r.start > start) return if (start < to) .{ .start = start, .end = @min(to, r.start) } else null;
            start = r.end;
        }
        return if (start < to) .{ .start = start, .end = to } else null;
    }
};

/// A single buffered out-of-order CRYPTO fragment.
const CryptoStagedFrag = struct {
    offset: u64 = 0,
    len: u16 = 0,
    data: [CRYPTO_STAGE_FRAG]u8 = undefined,
};

const SendSlot = struct {
    buf: [MAX_SEND_PACKET_SIZE]u8,
    len: usize,
};

/// Per-slot metadata for deferred wire-time accounting.
/// Stored in parallel with SendSlot; consumed by send() to call
/// loss.onPacketSent at wire time rather than queue time.
const SendMeta = struct {
    pn: u64 = 0,
    epoch: u8 = 0,
    size: u16 = 0,
    ack_eliciting: bool = false,
    /// Queue-time timestamp for delivery rate computation.  Wire-time
    /// (now_ns in send()) is used for loss detection timing, but delivery
    /// rate must use queue-time to avoid pacing delays inflating
    /// send_elapsed and depressing BBR's bandwidth estimate.
    queued_ns: i64 = 0,
    frame_info: loss_recovery_mod.SentFrameInfo = .{},
    dcid_sequence: ?u62 = null,
    /// False while sequence 0 still means the DCID the client picked itself.
    peer_cid_known: bool = false,
    /// Path validation frame in this packet; not covered by frame_info.
    path_frame: PathFrame = .none,
    /// End of a retransmitted STREAM frame that no longer fit in this packet.
    /// It takes over the queue slot once this packet is sent.
    rest: ?loss_recovery_mod.FrameInfo = null,
    /// The slot holds frame_info only; send() has to build the packet.
    unbuilt: bool = false,
    /// Not yet counted against the limit of its destination: send() has to build
    /// the packet again, which counts it.
    uncounted: bool = false,
    /// Bytes counted against the address limit for this packet. send() counts what
    /// the datagram adds to it, such as PADDING, before the datagram leaves.
    charged: u16 = 0,
    /// Destination that does not follow the peer address: a PATH_RESPONSE goes to
    /// the address its PATH_CHALLENGE came from (RFC 9000 §8.2.2). Retry and Version
    /// Negotiation go to the sender of the Initial, as there is no peer yet.
    dest: ?SocketAddr = null,
};

/// The datagram receive() is working on. `src` is null outside receive().
const RxDatagram = struct {
    src: ?SocketAddr = null,
    len: usize = 0,
    ecn_bits: u2 = 0,
    /// A PATH_RESPONSE is queued for this datagram.
    responded: bool = false,
    /// A PATH_CHALLENGE queued for this datagram carries its 1-RTT ACK.
    acked: bool = false,
};

const PathFrame = union(enum) { none, challenge: [8]u8, response: [8]u8 };

/// How far queuePathFrame() may pad a datagram to 1200 bytes (RFC 9000 §8.2).
const Expand = enum { within_limit, always, never };

/// Smallest size of a datagram that validates the path MTU (RFC 9000 §14.1).
const PATH_DATAGRAM_SIZE = 1200;

/// A PATH_CHALLENGE that has left send().
const SentChallenge = struct { data: [8]u8, expanded: bool };

/// Longest wait before a PATH_CHALLENGE is sent again.
const PATH_CHALLENGE_MAX_INTERVAL_NS = 1_000_000_000;

/// Number of sent PATH_CHALLENGEs a PATH_RESPONSE can still answer. At a small
/// RTT, PTOs send one about every 32 ms, so this covers a 3 s validation period.
const SENT_CHALLENGES = 128;

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

pub const Config = struct {
    /// True when this endpoint is acting as a server (passive open).
    is_server: bool = true,
    /// Receive window for the connection: the peer may send this much more than
    /// the application has read, on all streams together.
    initial_max_data: u64 = flow_control.DEFAULT_MAX_DATA,
    /// Receive window per stream, at most stream.STREAM_BUF_SIZE: larger values
    /// are advertised as that.
    initial_max_stream_data: u64 = flow_control.DEFAULT_MAX_STREAM_DATA,
    /// Local idle timeout in nanoseconds. Zero leaves the choice to the peer.
    idle_timeout_ns: u64 = 30_000_000_000, // 30s
    /// Time a handshake has to be confirmed (RFC 9001 §4.1.2), from the first
    /// datagram sent or received, before the connection is closed without a
    /// CONNECTION_CLOSE (0 = no limit). It does not depend on the idle timer.
    handshake_timeout_ns: u64 = 60_000_000_000, // 60s
    /// Enable address validation with Retry tokens (RFC 9000 §8.1).
    validate_addr: bool = false,
    /// 32-byte secret for token derivation via HKDF-Expand.
    token_secret: [32]u8 = @as([32]u8, @splat(0)),
    /// Token validity window in nanoseconds (default 5 minutes).
    token_validity_ns: i64 = 5 * 60 * std.time.ns_per_s,
    /// ALPN protocol to require. Static/caller-owned slice; "" = no ALPN check.
    alpn: []const u8 = "",
    /// Client: the server's identity — a DNS name (sent as SNI) or an IP
    /// literal. The server certificate must match it (RFC 9525). Required unless
    /// `insecure_skip_server_verification` is set.
    server_name: []const u8 = "",
    /// Client: trust anchors for the server's certificate chain (e.g. a custom CA
    /// bundle from `cert_verify.loadPemFile`). Caller-owned; must outlive the
    /// connection. null = the operating system's trust store, loaded once per
    /// process.
    trust_store: ?*const std.crypto.Certificate.Bundle = null,
    /// Client: INSECURE. Accept any server certificate without checking the chain,
    /// validity, name or CertificateVerify signature — anyone on the path can then
    /// impersonate the server. For tests and interop harnesses only.
    insecure_skip_server_verification: bool = false,
    /// Pre-loaded DER certificate (null = use ephemeral self-signed).
    cert_der: ?[]const u8 = null,
    /// 32-byte private key material for cert_der: Ed25519 seed or P-256 scalar.
    cert_seed: ?[32]u8 = null,
    /// Key algorithm for cert_der (ignored when cert_der is null).
    cert_key_algorithm: tls.KeyAlgorithm = .ed25519,
    /// Pre-formatted TLS CertificateEntry list for the full cert chain.
    /// When non-null, buildCertificateMessage sends this instead of just cert_der.
    /// Format: [3-byte len][DER][2-byte ext(0)] repeated for each cert.
    cert_chain: ?[]const u8 = null,
    /// Initial QUIC version (0x00000001 = v1, 0x6b3343cf = v2).
    /// Overridden by client's version in first Initial packet.
    initial_quic_version: u32 = packet.QUIC_VERSION_1,
    /// Session ticket from a previous connection for PSK resumption.
    session_ticket: ?tls.SessionTicket = null,
    /// Advertise QUIC v2 support in version_information (RFC 9369).
    /// When true, the server may negotiate to v2 via compatible version negotiation.
    advertise_v2: bool = false,
    /// Maximum number of client-initiated bidirectional streams to advertise.
    /// The stream table (the `Connection(max_streams)` comptime parameter) is a
    /// SINGLE shared pool across both directions, so `initial_max_streams_bidi +
    /// initial_max_streams_uni` should not exceed `max_streams`. The streams we open
    /// take slots too. While the table is full, packets with a frame for a further
    /// stream of the peer are not acknowledged, so the peer sends that data again
    /// until a slot is free. The defaults assume a table sized to match.
    initial_max_streams_bidi: u64 = 100,
    /// Maximum number of client-initiated unidirectional streams to advertise.
    /// See `initial_max_streams_bidi`: the two share one fixed-size stream table.
    initial_max_streams_uni: u64 = 100,
    /// IPv4 address for preferred_address transport parameter (RFC 9000 §18.2.3).
    /// When non-null, the server advertises this as its preferred migration target.
    /// The alt_local_cid and alt_local_reset_token are used automatically.
    preferred_addr_ipv4: ?[4]u8 = null,
    preferred_addr_ipv4_port: u16 = 0,
    /// IPv6 address for preferred_address transport parameter (RFC 9000 §18.2.3).
    preferred_addr_ipv6: [16]u8 = @as([16]u8, @splat(0)),
    preferred_addr_ipv6_port: u16 = 0,
    /// Preferred AEAD cipher suite. The server negotiates this when the client offers it.
    preferred_cipher: crypto.CipherSuite = .aes_128_gcm,
    /// 32-byte key for session ticket encryption (enables resumption/0-RTT).
    /// When null, session tickets are not issued.
    ticket_key: ?*const [32]u8 = null,
    /// Single-use store for 0-RTT tickets (RFC 8446 §8.1), shared by every
    /// server connection using the same ticket_key. When null, replay of
    /// 0-RTT is limited only by the 10 s ticket-age window; set it if 0-RTT
    /// requests are not idempotent. Size it at about peak 0-RTT attempts per
    /// second × 20; when full it declines all 0-RTT. It is not thread-safe and
    /// is per process: servers sharing a ticket_key behind a load balancer need
    /// a shared store or session affinity. See tls.ReplayCache.
    replay_cache: ?*tls.ReplayCache = null,
    /// 32-byte key for deterministic stateless reset token derivation via
    /// HMAC-SHA256(key, cid)[:16] (RFC 9000 §10.3.1). When null, tokens are
    /// random (per-connection, no stateless reset after state loss).
    reset_key: ?[32]u8 = null,
};

// ---------------------------------------------------------------------------
// Peer CID table
// ---------------------------------------------------------------------------

const PEER_CID_LIMIT = 2;
const MAX_PENDING_CID_RETIREMENTS = 2 * PEER_CID_LIMIT;
/// Retired peer IDs remembered for duplicate checks.
const RETIRED_PEER_CID_HISTORY = 16;

const PeerCid = struct {
    bytes: [20]u8 = @splat(0),
    len: u8 = cid_mod.len,

    fn init(bytes: []const u8) PeerCid {
        var cid: PeerCid = .{ .len = @intCast(bytes.len) };
        @memcpy(cid.bytes[0..bytes.len], bytes);
        return cid;
    }

    fn slice(self: *const PeerCid) []const u8 {
        return self.bytes[0..self.len];
    }
};

const PeerCidEntry = struct {
    cid: PeerCid = .{},
    seq: u62 = 0,
    reset_token: ?[16]u8 = null,
    valid: bool = false,
    /// A packet was sent to this ID, so its reset token may be matched
    /// (RFC 9000 §10.3.1).
    used: bool = false,
};

const CidRetirement = struct {
    seq: u62,
    state: enum { pending, queued, in_flight } = .pending,
    packet_number: u64 = 0,
};

/// A RESET_STREAM of ours that is not acknowledged. `packet_number` is that of its
/// newest copy, or null when it has to be sent (again).
const Reset = struct {
    stream_id: u62,
    error_code: u62,
    final_size: u62,
    packet_number: ?u64 = null,
};

// ---------------------------------------------------------------------------
// Connection
// ---------------------------------------------------------------------------

pub fn Connection(comptime max_streams: usize) type {
    return struct {
        const Self = @This();

        hot: ConnectionHot align(64),

        // Identity
        local_cid: ConnectionId,
        peer_cid: ConnectionId,
        /// Client's SCID as received in the first Initial packet (0–20 bytes).
        /// RFC 9000 §7.2: server DCID in long-header packets must equal client SCID.
        peer_scid: [20]u8 = @as([20]u8, @splat(0)),
        peer_scid_len: u8 = 0,
        /// Current address of the peer. Unset (0.0.0.0:0) until the first Initial
        /// packet is decrypted, also on a client.
        peer_addr: SocketAddr,
        /// Peer address before the last change.
        prev_peer_addr: ?SocketAddr,
        /// Last peer address that completed validation: the one to go back to when
        /// validation of a newer address fails (RFC 9000 §9.3.2).
        validated_peer_addr: ?SocketAddr = null,
        /// When validation of a changed peer address fails (RFC 9000 §8.2.4).
        path_validation_deadline_ns: ?i64 = null,
        /// While validation runs: when to resend the PATH_CHALLENGE, and the interval.
        path_challenge_resend_ns: i64 = 0,
        path_challenge_interval_ns: i64 = 0,
        /// A PATH_CHALLENGE is to be sent and none has gone with an ACK yet, so the
        /// next datagram of the peer may send it (see sendEncryptedAck).
        path_challenge_due: bool = false,
        /// Data of the PATH_CHALLENGEs sent on this path. Each one sent is new
        /// (RFC 9000 §13.3), and a response to any of them counts.
        sent_challenges: [SENT_CHALLENGES]SentChallenge = undefined,
        sent_challenge_count: usize = 0,
        /// Secret and counter the data of a resent PATH_CHALLENGE comes from.
        path_challenge_key: [32]u8,
        path_challenge_seq: u64 = 0,
        /// The address is validated, but not yet with a 1200-byte datagram
        /// (RFC 9000 §8.2.1).
        path_mtu_check: bool = false,
        /// Destination of the datagram send() returned last; see sendAddr().
        last_send_addr: ?SocketAddr = null,
        /// Highest 1-RTT packet number so far among packets that are not probing
        /// packets (RFC 9000 §9.3). It changes in receive() only when the datagram
        /// carried such a packet, so the owner of several sockets can tell whether
        /// the peer has moved to the one the datagram arrived on.
        largest_nonprobing_pn: ?u64 = null,
        rx: RxDatagram = .{},

        // Crypto
        initial_keys: crypto.InitialKeys,
        tls_state: tls.TlsRole,
        /// Initial QUIC version from client's first Initial packet.
        /// Used for encoding Initial response packets (always matches client's version).
        initial_version: u32,
        /// QUIC version negotiated for this connection (v1 or v2).
        /// Used for Handshake and 1-RTT packets (may differ from initial_version).
        quic_version: u32,

        // Per-epoch packet keys (null until negotiated)
        hs_keys: ?tls.HandshakeKeys,
        app_keys: ?tls.AppKeys,

        // Stream layer
        streams: stream_mod.StreamTable(max_streams),

        // Flow control
        conn_flow: flow_control.FlowController,
        /// Received stream bytes the application is done with. MAX_DATA is this
        /// plus the connection window.
        recv_released: u64 = 0,

        // Congestion control
        congestion: cc_mod.CongestionControl,

        // Loss recovery (RTT estimation, sent-packet tracking, PTO)
        loss: loss_recovery_mod.LossRecovery,
        /// Monotonic time updated by receive() and tick().
        current_time_ns: i64,
        /// Cached max_ack_delay from peer transport params (ns). Default 25 ms.
        cached_max_ack_delay_ns: u64,
        /// Cached ack_delay_exponent from peer transport params. Default 3 (RFC 9000 §18.2).
        cached_ack_delay_exp: u6,

        // Send queue (ring buffer of ready-to-send packets)
        sq: [SEND_QUEUE_DEPTH]SendSlot,
        sq_meta: [SEND_QUEUE_DEPTH]SendMeta,
        sq_head: usize,
        sq_tail: usize,
        /// Bytes in the send queue (ack-eliciting only) that have not yet
        /// been handed to the socket.  Complements loss.bytes_in_flight which
        /// counts wire-sent bytes only.
        bytes_queued: u64,

        // Timers
        idle_deadline_ns: ?i64,
        /// RFC 9000 §10.1: idle timer resets on first ack-eliciting send since last
        /// receive, but NOT on subsequent sends until the next receive. Set by
        /// send(), when that packet leaves.
        idle_sent_ae: bool = false,
        pto_deadline_ns: ?i64,
        /// The PTO fired before address validation and was set again from the backoff.
        /// The next packet may lift the anti-amplification limit, so it runs then. A
        /// waiting PATH_CHALLENGE keeps to the backoff.
        pto_held: bool = false,
        /// A packet of the current datagram was decrypted.
        rx_decrypted: bool = false,
        /// Deadline for transitioning out of closing/draining state.
        drain_deadline_ns: ?i64,
        /// RFC 9002 §6.1.2 time-threshold loss detection alarm.
        /// Fires when unacked packets behind largest_acked have aged past the time threshold.
        time_loss_alarm_ns: ?i64,

        // Stats
        bytes_sent: u64,
        bytes_recv: u64,
        pkts_sent: u64,
        pkts_recv: u64,

        // Config
        config: Config,

        // Event queue
        events: EventQueue,

        // Connection close
        closing_frame_buf: [128]u8,
        closing_frame_len: usize,
        /// Datagrams received while closing.
        closing_recv_count: u64,
        /// Set while CONNECTION_CLOSE is queued: nothing else gets a slot of the
        /// send queue once the connection is closed.
        queueing_close: bool,

        // Scratch buffer for frame serialisation (plaintext before encryption).
        // Safe to share because send helpers are never called re-entrantly.
        pkt_scratch: [MAX_SEND_PACKET_SIZE]u8,

        // Receive-path: in-place decrypt on caller's mutable buffer (zero copy).
        // rx_hp_buf and rx_plaintext eliminated — saves 3000 bytes per connection.

        /// Stream ID with an active inline borrow (at most one at a time).
        inline_borrow_stream: ?u62 = null,
        /// Consecutive PTO probes without stream data, including credit probes.
        /// Reset when a packet is acknowledged.
        idle_ping_count: u8 = 0,
        /// When the last of them was sent.
        idle_probe_ns: i64 = 0,

        // Peer stream limits (updated by MAX_STREAMS frames and transport params)
        peer_max_streams_bidi: u62,
        peer_max_streams_uni: u62,

        // Local stream limits: how many client-initiated streams we allow the peer to open.
        // Initialized from TransportParams defaults; must match what we advertise in TLS.
        local_max_streams_bidi: u62,
        local_max_streams_uni: u62,

        /// One past the highest stream number of the bidirectional streams we have
        /// opened. All streams below it are open too (RFC 9000 §3.2).
        local_bidi_opened: u64 = 0,
        /// The same for unidirectional streams of ours.
        local_uni_opened: u64 = 0,

        // Pending MAX_STREAMS frames to send when slots become available (RFC 9000 §4.6)
        pending_max_streams_bidi: ?u62 = null,
        pending_max_streams_uni: ?u62 = null,
        acked_max_data: u62 = 0,
        acked_max_streams_bidi: u62 = 0,
        acked_max_streams_uni: u62 = 0,

        // Per-stream flow control limits advertised by the peer (RFC 9000 §7.3, §18.2).
        // initial_max_stream_data_bidi_local: the peer's send limit on bidi streams they initiate
        // (= how many bytes we allow them to send on client-initiated bidi streams).
        // Used to initialize stream.send_max when a new stream is created.
        peer_max_stream_data_bidi_local: u64,
        /// The same for the bidirectional and unidirectional streams we initiate.
        peer_max_stream_data_bidi_remote: u64,
        peer_max_stream_data_uni: u64,
        /// DATA_BLOCKED throttle: the limit last reported, and when.
        blocked_data_max: u64 = std.math.maxInt(u64),
        blocked_data_sent_ns: i64 = 0,

        // Peer connection ID table (NEW_CONNECTION_ID)
        peer_cid_table: [PEER_CID_LIMIT]PeerCidEntry = @splat(.{}),
        peer_cid_retire_prior: u62 = 0,
        peer_dcid_sequence: u62 = 0,
        cid_retirements: [MAX_PENDING_CID_RETIREMENTS]?CidRetirement = @splat(null),
        // Ring of the most recently retired IDs, for duplicate checks. The history
        // is limited: an older ID that comes back is below Retire Prior To and is
        // simply retired again.
        retired_peer_cids: [RETIRED_PEER_CID_HISTORY]PeerCidEntry = @splat(.{}),
        retired_peer_next: usize = 0,
        local_cid_retired: bool = false,
        alt_local_cid_issued: bool = false,
        alt_local_cid_retired: bool = false,

        // Amplification limit tracking (RFC 9000 §8.1.2).
        /// True once the client address has been validated (handshake complete).
        path_validated: bool,
        /// Bytes received from the unvalidated peer (stops counting post-validation).
        bytes_unvalidated_recv: u64,
        /// Bytes sent to the unvalidated peer (stops counting post-validation).
        bytes_unvalidated_sent: u64,

        // ECN (Explicit Congestion Notification) tracking (RFC 9001 Appendix A).
        /// Count of ECT(0) packets received in each epoch [Initial, Handshake, 1-RTT].
        ecn_ect0_recv: [3]u64,
        /// Count of CE (Congestion Experienced) packets received in each epoch.
        ecn_ce_recv: [3]u64,

        /// Outstanding PATH_CHALLENGE data we sent; null if none pending (RFC 9000 §9.2).
        pending_path_challenge: ?[8]u8,

        // Key update state (RFC 9001 §6) ------------------------------------------

        /// True once we have sent a key update and are waiting for the peer to ACK
        /// with the new key_phase bit.
        key_update_pending: bool,
        /// Current key_phase bit used in Short Header TX/RX (RFC 9001 §6).
        current_key_phase: bool,
        /// Pre-computed next-generation app keys (ready to use on peer-initiated update).
        next_app_keys: ?tls.AppKeys,
        /// Old-generation RX keys retained during a locally-initiated key update so
        /// that in-flight packets from the peer (sent before it saw our new key phase)
        /// can still be decrypted.  Cleared on first same-phase RX success confirming
        /// the peer has rotated (RFC 9001 §6.1).
        old_app_keys: ?tls.AppKeys,

        // Cached AES contexts — pre-expanded key schedule for multi-buffer SIMD.
        // Avoids ~200ns key expansion per packet on the 1-RTT hot path.
        cached_app_keys: ?crypto_simd.CachedKeyCtx,
        cached_next_keys: ?crypto_simd.CachedKeyCtx,

        /// Next-generation client traffic secret (source for key derivation).
        next_client_secret: [32]u8,
        /// Next-generation server traffic secret.
        next_server_secret: [32]u8,
        /// Current key generation number (0 = initial, 1 = first rotation, etc).
        /// Used for SSLKEYLOG tracking of rotated secrets.
        current_key_generation: u32,
        /// Number of 1-RTT packets encrypted under the CURRENT app send key (RFC 9001
        /// §6.6 confidentiality accounting). Reset to 0 on every key rotation; when it
        /// reaches the negotiated AEAD's confidentiality limit, a key update is forced.
        app_tx_pkts: u64 = 0,
        /// Running total of received packets that failed AEAD authentication over the
        /// connection's lifetime, across all secret keys (RFC 9001 §6.6 integrity
        /// accounting). When it exceeds the negotiated AEAD's integrity limit, the
        /// connection is closed with AEAD_LIMIT_REACHED.
        aead_auth_failures: u64 = 0,

        // Path migration state (RFC 9000 §9) ----------------------------------------

        /// True when the peer transport parameters include disable_active_migration:
        /// this endpoint must not send from a new local address. The peer's own
        /// address may still change (RFC 9000 §18.2).
        peer_disable_migration: bool,

        // Path MTU Discovery (RFC 9000 §14) -----------------------------------------

        /// Current discovered path MTU (bytes). Starts at QUIC minimum (1200).
        /// Increased when probes are successfully ACKed, decreased on loss.
        path_mtu: u16 = 1200,
        /// Largest datagram the peer accepts: its max_udp_payload_size (RFC 9000
        /// §18.2), or that of the earlier session during 0-RTT (§7.4.1). No limit
        /// until one is known. Never below 1200.
        peer_max_udp_payload: u16 = std.math.maxInt(u16),
        /// In-flight PMTUD probe state (null if no probe active).
        pmtud_probing: ?struct {
            target_size: u16, // size we're probing
            packet_number: u64, // packet number of the probe
            epoch: u2, // encryption epoch (0=Initial, 1=Handshake, 2=1-RTT)
            sent_ns: i64, // when we sent the probe
        } = null,
        /// Deadline for the next PMTUD probe (nanoseconds). Initially 0 (inactive).
        pmtud_next_probe_ns: i64 = 0,

        // ECN state (RFC 9000 §12.1, RFC 9002 §B.1) ------------------------------------

        /// Monotonically increasing ECN CE count seen per epoch [Initial, Handshake, 1-RTT].
        /// When a peer ACK reports a higher CE count, we treat it as a congestion event.
        ecn_ce_seen: [3]u62,
        /// Per-epoch sliding-window bitmap of received packet numbers (RFC 9000 §13.2).
        /// Bit i of rx_pn_bitmap[e] is set when packet (rx_pn[e] − i) was received.
        /// Bit 0 is always set when rx_pn_valid[e] is true (= largest received packet).
        /// Window covers the most recent 64 packet numbers; older PNs are treated as
        /// duplicates (safe: RFC 9000 §13.2.3 only requires tracking a recent window).
        rx_pn_bitmap: [3]u64,
        /// Same layout: received packets with a frame that was not recorded. They
        /// are left out of ACK frames, so the peer sends their content again.
        rx_pn_unrecorded: [3]u64 = @splat(0),
        /// Packet number whose frames are being processed.
        rx_pn_current: u64 = 0,

        // Retry token state (RFC 9000 §8.1) ------------------------------------------

        /// Connection ID we chose for Retry packet (null if no Retry sent).
        retry_scid: ?ConnectionId = null,
        /// Original DCID from validated Retry token (null if no token validation).
        /// Variable length 0–20 bytes (quic-go sends 20-byte initial DCIDs).
        original_dcid: ?[20]u8 = null,
        original_dcid_len: u8 = 0,
        /// DCID from the client's very first Initial packet (set on first receive, idle→handshake).
        /// Used for original_destination_connection_id (RFC 9000 §7.3):
        /// the server MUST always include this parameter, even without Retry.
        first_initial_dcid: [20]u8 = @as([20]u8, @splat(0)),
        first_initial_dcid_len: u8 = 0,

        // Handshake CID authentication (RFC 9000 §7.3) ------------------------------

        /// Client-mode: DCID of the client's first Initial. Unlike first_initial_dcid
        /// it is NOT replaced by a Retry, so it is what the server's
        /// original_destination_connection_id must equal.
        client_odcid: [20]u8 = @as([20]u8, @splat(0)),
        client_odcid_len: u8 = 0,
        /// Client-mode: SCID of the Retry packet accepted (if any). The server's
        /// retry_source_connection_id must equal it, and must be absent without one.
        client_retry_scid: [20]u8 = @as([20]u8, @splat(0)),
        client_retry_scid_len: u8 = 0,
        client_got_retry: bool = false,
        /// SCID of the first Initial received from the peer. The peer's
        /// initial_source_connection_id must equal it.
        peer_initial_scid: [20]u8 = @as([20]u8, @splat(0)),
        peer_initial_scid_len: u8 = 0,
        peer_initial_scid_set: bool = false,
        /// Set once the peer's transport parameters passed validation.
        peer_tp_validated: bool = false,

        /// Retry token received from server (client-mode only, RFC 9000 §17.2.5).
        /// Included in subsequent Initial packets after receiving a Retry.
        /// Token from an accepted Retry, echoed in every later Initial.
        retry_token: [MAX_RETRY_TOKEN_LEN]u8 = @as([MAX_RETRY_TOKEN_LEN]u8, @splat(0)),
        retry_token_len: u16 = 0,
        /// Set after the client successfully processes a Version Negotiation packet.
        /// Prevents infinite VN loops: once a version switch occurs, any subsequent
        /// VN is ignored.
        vn_handled: bool = false,

        /// Local CID with sequence 1, issued in preferred_address or NEW_CONNECTION_ID.
        /// Helps tshark track 1-RTT packets when the primary CID appears in client
        /// long-header DCID before the server's Initial SCID in the trace.
        alt_local_cid: ConnectionId,
        /// Stateless reset token for alt_local_cid (RFC 9000 §10.3.1).
        alt_local_reset_token: [16]u8,

        // Pending retransmit flags
        pending_handshake_done: bool,
        /// The PTO fired: what is queued now is a probe.
        probing: bool = false,
        /// Packet number of the most recently sent HANDSHAKE_DONE (epoch 2).
        /// Non-null while the packet is still in the sent table (not yet ACKed).
        /// Used by PTO to detect unacknowledged HANDSHAKE_DONE without relying
        /// on largest_acked[2], which quiche updates via 1-RTT ACKs even before
        /// confirming the handshake (RFC 9001 §4.1.2 deadlock workaround).
        handshake_done_pn: ?u64,
        /// RFC 9001 §4.1.2: handshake confirmed. The server confirms when the
        /// handshake completes; the client when it receives HANDSHAKE_DONE.
        /// Handshake keys and epoch-1 recovery state are kept until then
        /// (RFC 9001 §4.9.2) so a lost client Finished can be resent.
        handshake_confirmed: bool,
        /// A client has sent a Handshake packet.
        sent_handshake_packet: bool = false,
        /// First epoch-2 packet number sent with 1-RTT keys (lower ones are
        /// 0-RTT). An ACK at or above it confirms the client's handshake.
        first_1rtt_pn: ?u64,
        /// Deadline to retransmit HANDSHAKE_DONE if not yet ACKed (server only).
        /// Set when HSDONE is queued; fires at 2× PTO so that even if bytes_in_flight
        /// stays 0 (FIN ACKed before the first PTO fired), HSDONE is retransmitted.
        hsdone_retransmit_deadline_ns: ?i64,
        pending_max_data: bool,
        /// Our RESET_STREAMs that are not acknowledged. They do not need the stream,
        /// whose slot can be freed before.
        resets: [max_streams]?Reset = @splat(null),
        /// How many resets are to be sent: in `resets`, or in a stream that waits for
        /// room there. Avoids a scan in tick().
        pending_reset_count: u8,
        /// Per-version DoS protection: track last 4 unknown versions + response times.
        /// Prevents attackers from spamming different versions (RFC 9000 §5.1 rate-limiting).
        unknown_versions: [4]u32,
        unknown_version_times: [4]i64,
        unknown_version_idx: u8,

        // Per-epoch TLS send offset (for FrameInfo tracking)
        crypto_send_offset: [3]u64,
        /// Rotating retransmit position for CRYPTO PTO retransmissions.
        /// Each PTO cycle continues from where the last left off, ensuring
        /// all CRYPTO data is eventually delivered under amplification limits.
        crypto_retx_pos: [2]usize,
        /// Parts of the saved data the peer acknowledged; not sent again.
        crypto_acked: [2]AckedCrypto = .{ .{}, .{} },
        /// What this handshake has used of its CRYPTO resend budget.
        crypto_resent_bytes: u32 = 0,
        /// Budget that acknowledgements of saved CRYPTO data released.
        crypto_released_bytes: u32 = 0,
        /// When saved CRYPTO data of each epoch was last sent again.
        crypto_resent_ns: [2]?i64 = .{ null, null },
        /// When a connection whose handshake is not confirmed is closed.
        handshake_deadline_ns: ?i64 = null,
        /// Buffer storing outgoing CRYPTO data (epochs 0 and 1) for PTO retransmission.
        /// Populated by sendCryptoChunk; retransmitted by the PTO handler in tick().
        /// Sized to match the TLS output buffer so overflow is structurally impossible.
        crypto_send_saved: [2][32768]u8,
        crypto_send_saved_len: [2]u16,
        /// Handshake CRYPTO data (EncryptedExtensions through Finished) buffered during
        /// amplification limit, awaiting budget to send. Allows retry when more client
        /// packets arrive and grow the budget (RFC 9000 §8.1.2).
        tls_pending_hs: [32768]u8,
        /// Number of bytes in tls_pending_hs awaiting transmission.
        tls_pending_hs_len: usize,
        /// Read offset in tls_pending_hs (bytes already sent from this buffer).
        tls_pending_hs_offset: usize,
        /// Lost stream ranges that are not queued again yet. No two ranges of one
        /// stream touch. Drained on ACKs and in tick() as the limits allow.
        stream_pending_retx: [MAX_PENDING_RETX]struct {
            stream_id: u62,
            offset: u62,
            len: u32,
            fin: bool,
        },
        stream_pending_retx_count: u8,
        /// Some stream only waits for its data to be read before its slot is freed.
        unread_ended_streams: bool = false,
        /// Some stream has a range in Stream.lost.
        stream_lost_pending: bool = false,
        /// CRYPTO frames that failed to retransmit (send queue full). Drained in tick().
        crypto_pending_retx: [MAX_PENDING_RETX]struct {
            epoch: u8,
            offset: u62,
            len: u16,
        },
        crypto_pending_retx_count: u8,
        /// The NewSessionTicket message, sent at CRYPTO offset 0 of the 1-RTT space.
        nst_saved: [512]u8 = undefined,
        nst_saved_len: u16 = 0,
        /// Per-epoch expected CRYPTO receive offset (RFC 9000 §19.6).
        /// Out-of-order/duplicate CRYPTO frames are rejected or trimmed against this.
        crypto_recv_offset: [3]u64,
        /// Out-of-order CRYPTO fragment staging (RFC 9000 §19.6).
        /// Stores fragments that arrived before their predecessors; drained in-order.
        crypto_staged: [3][CRYPTO_STAGE_DEPTH]CryptoStagedFrag,
        crypto_staged_count: [3]u8,
        /// Total bytes currently staged per epoch (DoS defense: prevents unbounded memory pinning).
        /// Limit: 16KB per epoch. Packets with frames exceeding this are not acknowledged.
        crypto_staged_bytes: [3]u32 = [_]u32{ 0, 0, 0 },

        /// Deferred ACK flags: set when an ack-eliciting frame is received in an epoch.
        /// Flushed to encrypted ACK packets at the end of receive().
        pending_ack: [3]bool,
        /// Local idle timeout before negotiation, then the negotiated duration
        /// before applying the PTO floor. Zero when idle timeout is disabled.
        idle_timeout_i64: i64,

        // Session resumption / 0-RTT state
        /// Set after handshake completes when ticket_key is configured; triggers NST send.
        pending_new_session_ticket: bool = false,
        /// 0-RTT decryption keys derived from client_early_traffic_secret.
        zero_rtt_keys: ?crypto.PacketKeys = null,
        /// True when we are accepting 0-RTT data (STREAM frames allowed before established).
        accepting_early_data: bool = false,

        /// Create a server-side connection.  Call `receive()` with the first
        /// datagram to start the handshake.
        /// Create a server-side connection by value. Convenience wrapper for
        /// small Connection(N) (e.g. tests); large N should use `acceptInto` to
        /// avoid a multi-MB stack temporary for the return value (issue #3).
        pub fn accept(config: Config, io: std.Io) !Self {
            var self: Self = undefined;
            try self.acceptInto(config, io);
            return self;
        }

        /// Initialize a server-side connection in place (constructs directly into
        /// `self`, so there is no by-value return temporary on the stack).
        pub fn acceptInto(self: *Self, config: Config, io: std.Io) !void {
            var tls_server = if (config.cert_der) |der|
                try tls.TlsServer.initFromCert(der, config.cert_seed.?, config.cert_key_algorithm, io)
            else
                try tls.TlsServer.init(io);
            if (config.cert_chain) |chain| tls_server.setCertChain(chain);
            // NOTE: Do NOT set tls_server.quic_version here. Let it default to V1.
            // The connection layer will set it to the client's Initial version (line 962).
            // TLS will only switch versions if version_information indicates support (RFC 9368).
            tls_server.server_configured_version = config.initial_quic_version;
            tls_server.preferred_cipher = config.preferred_cipher;
            tls_server.ticket_key = config.ticket_key;
            tls_server.replay_cache = config.replay_cache;
            if (config.alpn.len > 0) {
                const n = @min(config.alpn.len, 32);
                @memcpy(tls_server.required_alpn[0..n], config.alpn[0..n]);
                tls_server.required_alpn_len = @intCast(n);
            }
            const local_cid = ConnectionId.generate(0, io);
            const alt_local_cid = ConnectionId.generate(0, io);
            var alt_local_reset_token: [16]u8 = undefined;
            if (config.reset_key) |key| {
                // Derive token deterministically: HMAC-SHA256(key, cid)[:16].
                // This allows stateless reset after state loss (RFC 9000 §10.3.1).
                var hmac_out: [std.crypto.auth.hmac.sha2.HmacSha256.mac_length]u8 = undefined;
                std.crypto.auth.hmac.sha2.HmacSha256.create(&hmac_out, &alt_local_cid.bytes, &key);
                @memcpy(&alt_local_reset_token, hmac_out[0..16]);
            } else {
                io.random(&alt_local_reset_token);
            }
            const idle_timeout_i64: i64 = if (config.idle_timeout_ns > 0)
                @intCast(@min(config.idle_timeout_ns, @as(u64, std.math.maxInt(i64))))
            else
                0;

            self.* = Self{
                .hot = .{
                    .rx_pn = @as([3]u64, @splat(0)),
                    .tx_pn = @as([3]u64, @splat(0)),
                    .state = .idle,
                    .epoch = 0,
                    .rx_pn_valid = .{ false, false, false },
                    ._pad = @as([11]u8, @splat(0)),
                },
                .local_cid = local_cid,
                .alt_local_cid = alt_local_cid,
                .alt_local_reset_token = alt_local_reset_token,
                .peer_cid = ConnectionId.zero,
                .peer_addr = .{ .v4 = .{ .addr = @as([4]u8, @splat(0)), .port = 0 } },
                .prev_peer_addr = null,
                .initial_keys = .{
                    .client = .{ .key = @as([32]u8, @splat(0)), .iv = @as([12]u8, @splat(0)), .hp = @as([32]u8, @splat(0)), .suite = .aes_128_gcm },
                    .server = .{ .key = @as([32]u8, @splat(0)), .iv = @as([12]u8, @splat(0)), .hp = @as([32]u8, @splat(0)), .suite = .aes_128_gcm },
                },
                .tls_state = .{ .server = tls_server },
                .initial_version = packet.QUIC_VERSION_1,
                .quic_version = packet.QUIC_VERSION_1,
                .hs_keys = null,
                .app_keys = null,
                .streams = .{},
                .conn_flow = flow_control.FlowController.init(
                    config.initial_max_data,
                    config.initial_max_data,
                ),
                .congestion = cc_mod.CongestionControl.init(),
                .loss = loss_recovery_mod.LossRecovery.init(),
                .current_time_ns = 0,
                .cached_max_ack_delay_ns = 25_000_000,
                .cached_ack_delay_exp = 3,
                .idle_timeout_i64 = idle_timeout_i64,
                .sq = undefined,
                .sq_meta = @as([SEND_QUEUE_DEPTH]SendMeta, @splat(.{})),
                .sq_head = 0,
                .sq_tail = 0,
                .bytes_queued = 0,
                .idle_deadline_ns = null,
                .pto_deadline_ns = null,
                .drain_deadline_ns = null,
                .time_loss_alarm_ns = null,
                .bytes_sent = 0,
                .bytes_recv = 0,
                .pkts_sent = 0,
                .pkts_recv = 0,
                .config = config,
                .events = .{},
                .closing_frame_buf = undefined,
                .closing_frame_len = 0,
                .closing_recv_count = 0,
                .queueing_close = false,
                .pkt_scratch = undefined,
                // rx_hp_buf and rx_plaintext removed (in-place decrypt)
                .inline_borrow_stream = null,
                .idle_ping_count = 0,
                .peer_max_streams_bidi = 0,
                .peer_max_streams_uni = 0,
                .local_max_streams_bidi = @min(config.initial_max_streams_bidi, frame.MAX_STREAM_COUNT),
                .local_max_streams_uni = @min(config.initial_max_streams_uni, frame.MAX_STREAM_COUNT),
                .peer_max_stream_data_bidi_local = flow_control.DEFAULT_MAX_STREAM_DATA,
                .peer_max_stream_data_bidi_remote = stream_mod.STREAM_BUF_SIZE,
                .peer_max_stream_data_uni = stream_mod.STREAM_BUF_SIZE,
                .path_validated = false,
                .bytes_unvalidated_recv = 0,
                .bytes_unvalidated_sent = 0,
                .ecn_ect0_recv = .{ 0, 0, 0 },
                .ecn_ce_recv = .{ 0, 0, 0 },
                .pending_path_challenge = null,
                .path_challenge_key = randomKey(io),
                .key_update_pending = false,
                .current_key_phase = false,
                .next_app_keys = null,
                .old_app_keys = null,
                .cached_app_keys = null,
                .cached_next_keys = null,
                .next_client_secret = @as([32]u8, @splat(0)),
                .next_server_secret = @as([32]u8, @splat(0)),
                .current_key_generation = 0,
                .peer_disable_migration = false,
                .pending_handshake_done = false,
                .handshake_done_pn = null,
                .handshake_confirmed = false,
                .first_1rtt_pn = null,
                .hsdone_retransmit_deadline_ns = null,
                .pending_max_data = false,
                .pending_reset_count = 0,
                .unknown_versions = @as([4]u32, @splat(0)),
                .unknown_version_times = @as([4]i64, @splat(std.math.minInt(i64))),
                .unknown_version_idx = 0,
                .crypto_send_offset = .{ 0, 0, 0 },
                .crypto_retx_pos = .{ 0, 0 },
                .crypto_send_saved = @import("std").mem.zeroes([2][32768]u8),
                .crypto_send_saved_len = .{ 0, 0 },
                .tls_pending_hs = std.mem.zeroes([32768]u8),
                .tls_pending_hs_len = 0,
                .tls_pending_hs_offset = 0,
                .stream_pending_retx = undefined,
                .stream_pending_retx_count = 0,
                .crypto_pending_retx = undefined,
                .crypto_pending_retx_count = 0,
                .crypto_recv_offset = .{ 0, 0, 0 },
                .crypto_staged = @import("std").mem.zeroes([3][CRYPTO_STAGE_DEPTH]CryptoStagedFrag),
                .crypto_staged_count = .{ 0, 0, 0 },
                .pending_ack = .{ false, false, false },
                .ecn_ce_seen = .{ 0, 0, 0 },
                .rx_pn_bitmap = @as([3]u64, @splat(0)),
            };
        }

        /// The receive window of a stream. No more than the buffer behind it can
        /// be advertised.
        fn streamRecvWindow(config: *const Config) u64 {
            return @min(config.initial_max_stream_data, stream_mod.STREAM_BUF_SIZE);
        }

        /// Create a client-mode Connection and initiate the QUIC handshake.
        /// Derives initial keys from `server_dcid` (or a random one) and queues a
        /// ClientHello in an Initial packet, ready to be sent via `send()`.
        /// Create a client-side connection by value. Convenience wrapper; large
        /// Connection(N) should use `connectInto` to avoid a stack temporary (#3).
        pub fn connect(config: Config, io: std.Io) !Self {
            var self: Self = undefined;
            try self.connectInto(config, io);
            return self;
        }

        /// Initialize a client-side connection in place (no by-value return).
        pub fn connectInto(self: *Self, config: Config, io: std.Io) !void {
            var client_config = config;
            client_config.is_server = false;

            var tls_client = tls.TlsClient.init(io);
            // Server authentication (RFC 8446 §4.4.2, RFC 9525) is on unless the
            // caller explicitly opted out.
            tls_client.verify_peer = !config.insecure_skip_server_verification;
            if (config.server_name.len > 0) try tls_client.setServerName(config.server_name);
            if (tls_client.verify_peer) {
                if (config.server_name.len == 0) return error.ServerNameRequired;
                tls_client.trust_store = config.trust_store orelse try cert_verify.systemTrustStore(io);
            }

            // Set ALPN from config
            if (config.alpn.len > 0) {
                const n = @min(config.alpn.len, @as(usize, 32));
                @memcpy(tls_client.alpn[0..n], config.alpn[0..n]);
                tls_client.alpn_len = @intCast(n);
            }

            // Set session ticket for PSK resumption
            if (config.session_ticket) |ticket| {
                tls_client.setTicket(ticket);
            }

            const local_cid = ConnectionId.generate(0, io);
            const alt_local_cid = ConnectionId.generate(0, io);
            var alt_local_reset_token: [16]u8 = undefined;
            if (config.reset_key) |key| {
                var hmac_out: [std.crypto.auth.hmac.sha2.HmacSha256.mac_length]u8 = undefined;
                std.crypto.auth.hmac.sha2.HmacSha256.create(&hmac_out, &alt_local_cid.bytes, &key);
                @memcpy(&alt_local_reset_token, hmac_out[0..16]);
            } else {
                io.random(&alt_local_reset_token);
            }
            const idle_timeout_i64: i64 = if (config.idle_timeout_ns > 0)
                @intCast(@min(config.idle_timeout_ns, @as(u64, std.math.maxInt(i64))))
            else
                0;

            // Generate a random DCID to use in the Initial (RFC 9000 §7.2).
            // This becomes the server's initial_destination_connection_id.
            var initial_dcid: [cid_mod.len]u8 = undefined;
            io.random(&initial_dcid);

            // Derive initial keys from the DCID we'll send (client-generated).
            const initial_version = config.initial_quic_version;
            const initial_keys = crypto.deriveInitialKeys(&initial_dcid, initial_version);

            // Set up transport params for ClientHello.
            const scid_bytes = &local_cid.bytes;
            var isci: [20]u8 = @as([20]u8, @splat(0));
            @memcpy(isci[0..scid_bytes.len], scid_bytes);
            const stream_window = streamRecvWindow(&config);
            var our_params = transport_params.TransportParams{
                .max_idle_timeout_ms = advertisedIdleTimeoutMs(config.idle_timeout_ns),
                .active_connection_id_limit = PEER_CID_LIMIT,
                .initial_max_streams_bidi = @min(config.initial_max_streams_bidi, frame.MAX_STREAM_COUNT),
                .initial_max_streams_uni = @min(config.initial_max_streams_uni, frame.MAX_STREAM_COUNT),
                .initial_source_connection_id = isci,
                .initial_source_connection_id_len = @intCast(scid_bytes.len),
                .initial_max_stream_data_bidi_local = stream_window,
                .initial_max_stream_data_bidi_remote = stream_window,
                .initial_max_stream_data_uni = stream_window,
                .initial_max_data = @min(config.initial_max_data, @as(u64, std.math.maxInt(u62))),
            };
            // RFC 9369: version_information — advertise supported versions for negotiation.
            {
                var vi: [20]u8 = undefined;
                std.mem.writeInt(u32, vi[0..4], initial_version, .big);
                std.mem.writeInt(u32, vi[4..8], packet.QUIC_VERSION_1, .big);
                if (config.advertise_v2) {
                    std.mem.writeInt(u32, vi[8..12], packet.QUIC_VERSION_2, .big);
                    our_params.version_information = vi;
                    our_params.version_information_len = 12;
                } else {
                    our_params.version_information = vi;
                    our_params.version_information_len = 8;
                }
            }
            tls_client.our_transport_params = our_params;

            // Snapshot real time so idle/PTO timers start from the correct epoch.
            // Without this, the deadline set below would be 0 + 30s (1970),
            // which fires immediately when the caller later assigns the real time.
            // The ClientHello also uses it for the PSK's obfuscated_ticket_age.
            const now_ns: i64 = @truncate(std.Io.Clock.awake.now(io).nanoseconds);
            tls_client.current_time_ns = now_ns;

            // Build ClientHello via processCrypto (data is ignored in idle state).
            var ch_buf: [32768]u8 = undefined;
            const ch_len = try tls_client.processCrypto(&.{}, &ch_buf, io);

            self.* = Self{
                .hot = .{
                    .rx_pn = @as([3]u64, @splat(0)),
                    .tx_pn = @as([3]u64, @splat(0)),
                    .state = .handshake,
                    .epoch = 0,
                    .rx_pn_valid = .{ false, false, false },
                    ._pad = @as([11]u8, @splat(0)),
                },
                .local_cid = local_cid,
                .alt_local_cid = alt_local_cid,
                .alt_local_reset_token = alt_local_reset_token,
                .peer_cid = ConnectionId.zero,
                .peer_addr = .{ .v4 = .{ .addr = @as([4]u8, @splat(0)), .port = 0 } },
                .prev_peer_addr = null,
                .initial_keys = initial_keys,
                .tls_state = .{ .client = tls_client },
                .initial_version = initial_version,
                .quic_version = initial_version,
                .hs_keys = null,
                .app_keys = null,
                .streams = .{},
                .conn_flow = flow_control.FlowController.init(
                    config.initial_max_data,
                    config.initial_max_data,
                ),
                .congestion = cc_mod.CongestionControl.init(),
                .loss = loss_recovery_mod.LossRecovery.init(),
                .current_time_ns = now_ns,
                .cached_max_ack_delay_ns = 25_000_000,
                .cached_ack_delay_exp = 3,
                .idle_timeout_i64 = idle_timeout_i64,
                .sq = undefined,
                .sq_meta = @as([SEND_QUEUE_DEPTH]SendMeta, @splat(.{})),
                .sq_head = 0,
                .sq_tail = 0,
                .bytes_queued = 0,
                .idle_deadline_ns = null,
                .pto_deadline_ns = null,
                .drain_deadline_ns = null,
                .time_loss_alarm_ns = null,
                .bytes_sent = 0,
                .bytes_recv = 0,
                .pkts_sent = 0,
                .pkts_recv = 0,
                .config = client_config,
                .events = .{},
                .closing_frame_buf = undefined,
                .closing_frame_len = 0,
                .closing_recv_count = 0,
                .queueing_close = false,
                .pkt_scratch = undefined,
                .inline_borrow_stream = null,
                .idle_ping_count = 0,
                .peer_max_streams_bidi = 0,
                .peer_max_streams_uni = 0,
                .local_max_streams_bidi = @min(config.initial_max_streams_bidi, frame.MAX_STREAM_COUNT),
                .local_max_streams_uni = @min(config.initial_max_streams_uni, frame.MAX_STREAM_COUNT),
                .peer_max_stream_data_bidi_local = flow_control.DEFAULT_MAX_STREAM_DATA,
                .peer_max_stream_data_bidi_remote = stream_mod.STREAM_BUF_SIZE,
                .peer_max_stream_data_uni = stream_mod.STREAM_BUF_SIZE,
                .path_validated = true, // Client is not amplification-limited
                .bytes_unvalidated_recv = 0,
                .bytes_unvalidated_sent = 0,
                .ecn_ect0_recv = .{ 0, 0, 0 },
                .ecn_ce_recv = .{ 0, 0, 0 },
                .pending_path_challenge = null,
                .path_challenge_key = randomKey(io),
                .key_update_pending = false,
                .current_key_phase = false,
                .next_app_keys = null,
                .old_app_keys = null,
                .cached_app_keys = null,
                .cached_next_keys = null,
                .next_client_secret = @as([32]u8, @splat(0)),
                .next_server_secret = @as([32]u8, @splat(0)),
                .current_key_generation = 0,
                .peer_disable_migration = false,
                .pending_handshake_done = false,
                .handshake_done_pn = null,
                .handshake_confirmed = false,
                .first_1rtt_pn = null,
                .hsdone_retransmit_deadline_ns = null,
                .pending_max_data = false,
                .pending_reset_count = 0,
                .unknown_versions = @as([4]u32, @splat(0)),
                .unknown_version_times = @as([4]i64, @splat(std.math.minInt(i64))),
                .unknown_version_idx = 0,
                .crypto_send_offset = .{ 0, 0, 0 },
                .crypto_retx_pos = .{ 0, 0 },
                .crypto_send_saved = @import("std").mem.zeroes([2][32768]u8),
                .crypto_send_saved_len = .{ 0, 0 },
                .tls_pending_hs = std.mem.zeroes([32768]u8),
                .tls_pending_hs_len = 0,
                .tls_pending_hs_offset = 0,
                .stream_pending_retx = undefined,
                .stream_pending_retx_count = 0,
                .crypto_pending_retx = undefined,
                .crypto_pending_retx_count = 0,
                .crypto_recv_offset = .{ 0, 0, 0 },
                .crypto_staged = @import("std").mem.zeroes([3][CRYPTO_STAGE_DEPTH]CryptoStagedFrag),
                .crypto_staged_count = .{ 0, 0, 0 },
                .pending_ack = .{ false, false, false },
                .ecn_ce_seen = .{ 0, 0, 0 },
                .rx_pn_bitmap = @as([3]u64, @splat(0)),
            };

            // The connection times out also if send() is never called. The first
            // Initial that send() returns restarts the timer.
            if (idle_timeout_i64 > 0) self.idle_deadline_ns = self.idleDeadlineFrom(now_ns);

            // Store the DCID we're sending to (peer_scid for packet building)
            @memcpy(self.peer_scid[0..cid_mod.len], &initial_dcid);
            self.peer_scid_len = cid_mod.len;
            // Also store in first_initial_dcid for key derivation in retransmits
            @memcpy(self.first_initial_dcid[0..cid_mod.len], &initial_dcid);
            self.first_initial_dcid_len = cid_mod.len;
            // RFC 9000 §7.3: the server must echo this as original_destination_connection_id.
            @memcpy(self.client_odcid[0..cid_mod.len], &initial_dcid);
            self.client_odcid_len = cid_mod.len;

            // If PSK was offered, set 0-RTT keys for early data sending.
            if (tls_client.early_keys) |ek| {
                self.zero_rtt_keys = ek;
                // Pre-populate the peer stream limit from the remembered transport
                // parameters so the client can open streams as 0-RTT early data
                // (RFC 9000 §7.4.1: 0-RTT uses params from the prior session).
                if (config.session_ticket) |st| {
                    self.applyPeerSendLimits(.{
                        .initial_max_data = st.max_data,
                        .initial_max_stream_data_bidi_local = st.max_stream_data_bidi_local,
                        .initial_max_stream_data_bidi_remote = st.max_stream_data_bidi_remote,
                        .initial_max_stream_data_uni = st.max_stream_data_uni,
                        .initial_max_streams_bidi = st.max_streams_bidi,
                        .initial_max_streams_uni = st.max_streams_uni,
                        .max_udp_payload_size = st.max_udp_payload_size,
                    });
                }
            }

            // Queue the ClientHello as an Initial CRYPTO frame.
            try self.queueTlsOutput(ch_buf[0..ch_len]);
        }

        // -----------------------------------------------------------------------
        // Public API
        // -----------------------------------------------------------------------

        /// Feed a received UDP datagram into the connection.
        /// `data`    — raw UDP payload (may contain coalesced QUIC packets).
        /// `src`     — sender address. `peer_addr` follows it when a 1-RTT packet is
        ///             accepted that is not a probing packet and has the highest
        ///             number so far among those.
        /// `now_ns`  — current monotonic time in nanoseconds.
        /// `ecn_bits` — ECN field of the IP header: 0=not-ECT, 1=ECT(1), 2=ECT(0), 3=CE.
        /// `io`      — I/O handle (needed for TLS key generation).
        ///
        /// `data` is decrypted in place. Stream data is copied before receive()
        /// returns, also with an error, so the caller can reuse the buffer.
        pub fn receive(self: *Self, data: []u8, src: SocketAddr, now_ns: i64, ecn_bits: u2, io: std.Io) !void {
            defer self.armHandshakeDeadline(now_ns);
            defer self.startClosingPeriod(now_ns);
            self.current_time_ns = now_ns;
            if (data.len > cid_mod.len and data[0] & 0x80 == 0 and
                self.isRetiredLocalCid(data[1..][0..cid_mod.len])) return;

            // A slice borrowed through processFrames() is copied before this datagram.
            self.flushAllInlineBorrows();
            self.closeReadStreams();
            // `data` belongs to the caller again on return, errors included.
            defer self.flushAllInlineBorrows();

            // Address, idle timer and ECN counters change only once a packet of this
            // datagram is accepted: see onPacketAccepted() and updatePeerAddr().
            self.rx = .{ .src = src, .len = data.len, .ecn_bits = ecn_bits };
            defer self.rx = .{};

            // Closing: answer with CONNECTION_CLOSE, do not process the datagram.
            // Only the 1st, 2nd, 4th, 8th, ... datagram is answered (RFC 9000
            // §10.2.1), so two closing endpoints do not keep answering each other.
            if (self.hot.state == .closing) {
                // It still adds to what an unvalidated peer address may be sent.
                if (!self.path_validated and self.peer_addr.eql(src)) self.bytes_unvalidated_recv +|= data.len;
                self.closing_recv_count +|= 1;
                if (std.math.isPowerOfTwo(self.closing_recv_count)) self.queueConnectionClose() catch {};
                return;
            }

            // Draining / closed: silently discard.
            if (self.hot.state == .draining or self.hot.state == .closed) return;

            // Before the first accepted packet there is no timer to refresh, but an
            // object that never gets one must still time out.
            if (self.hot.state == .idle and self.idle_deadline_ns == null and self.idle_timeout_i64 > 0) {
                self.idle_deadline_ns = self.idleDeadlineFrom(now_ns);
            }

            // Amplification limit: track bytes received before path validation. The
            // budget belongs to the peer address (RFC 9000 §8, §9.3.1), so other sources
            // do not add to it.
            if (!self.path_validated and (self.hot.state == .idle or self.peer_addr.eql(src))) {
                self.bytes_unvalidated_recv +|= data.len;
                // Try to flush any CRYPTO data buffered during previous amplification limits
                self.drainPendingCryptoRetx();
                self.flushPendingHsCrypto();
                // RFC 9002 §6.2.2.1: restart PTO when anti-amplification budget grows.
                // The PTO was suppressed (set to null) when the server was fully limited;
                // now that we have more budget, re-arm it so retransmits can proceed.
                if (self.pto_deadline_ns == null and self.loss.bytes_in_flight > 0) {
                    self.pto_deadline_ns = self.loss.ptoDeadline(self.cached_max_ack_delay_ns);
                }
            }

            // Process all coalesced packets in the datagram
            self.rx_decrypted = false;
            var remaining = data;
            while (remaining.len > 0) {
                const consumed = try self.processOnePacket(remaining, src, io);
                if (consumed == 0 or self.isClosed()) break;
                remaining = remaining[consumed..];
            }

            if (self.isClosed()) return;

            if (self.pto_held and self.rx_decrypted and
                (self.path_validated or self.pending_path_challenge == null))
            {
                self.pto_held = false;
                if (self.pto_deadline_ns) |d| self.pto_deadline_ns = @min(d, now_ns);
            }

            // Flush deferred ACKs — at most one encrypted ACK per packet-number space
            // per datagram (RFC 9000 §13.2.1).
            //
            // Exception: suppress the Initial-epoch (epoch 0) ACK if TLS has not yet
            // produced any output (hs_keys == null).  When the client sends a
            // fragmented ClientHello across two Initial packets, responding to the
            // first with a standalone ACK-only packet delays ServerHello and causes
            // tshark to see the client's first 1-RTT packet before the ServerHello
            // in the left-node trace, breaking decryption.  Holding the ACK means
            // it will be included (along with ServerHello) on the next datagram.
            if (self.pending_ack[0]) {
                if (self.hs_keys != null and self.hot.state != .established) {
                    self.pending_ack[0] = false;
                    self.sendEncryptedAck(0) catch {};
                } else if (self.hot.state == .established) {
                    // Initial keys already zeroed; drop the pending ACK.
                    self.pending_ack[0] = false;
                }
            }
            self.flushHandshakeAck();
            if (self.pending_ack[2]) {
                self.pending_ack[2] = false;
                if (!self.rx.acked) self.sendEncryptedAck(2) catch {};
            }
            // Flush MAX_STREAM_DATA / MAX_DATA / MAX_STREAMS on every receive so the
            // peer learns immediately when our flow-control window opens.  Without this,
            // the server can exhaust the initial 32 KB window and stall until the client's
            // idle timer fires (~30 s) — by which point the oracle test has timed out.
            self.flushCidRetirements();
            if (self.hot.state == .established) self.flushControlFrames() catch {};

            // A PATH_CHALLENGE is resent on PTO, also with nothing else in flight.
            if (self.path_validation_deadline_ns != null and self.pto_deadline_ns == null and
                self.hot.state == .established) self.pto_deadline_ns = self.challengePto();
        }

        /// Store per-packet metadata for deferred wire-time accounting.
        /// Called immediately after enqueueSend() succeeds (sq_tail already
        /// advanced), so the metadata is written to the slot that was just filled.
        fn storeSendMeta(self: *Self, pn: u64, epoch: u8, size: usize, ack_eliciting: bool, fi: loss_recovery_mod.SentFrameInfo) void {
            const idx = (self.sq_tail -% 1) & (SEND_QUEUE_DEPTH - 1);
            const sz: u16 = @intCast(@min(size, 0xffff));
            self.sq_meta[idx] = .{
                .charged = self.sq_meta[idx].charged,
                .pn = pn,
                .epoch = epoch,
                .size = sz,
                .ack_eliciting = ack_eliciting,
                .queued_ns = self.current_time_ns,
                .frame_info = fi,
                .dcid_sequence = self.peer_dcid_sequence,
                .peer_cid_known = self.peer_initial_scid_set,
            };
            if (ack_eliciting) {
                self.bytes_queued += sz;
            }
        }

        /// Write the next UDP payload to `out`. Returns bytes written (0 = nothing pending).
        /// `now_ns` is the wall-clock time used for wire-time accounting (loss recovery,
        /// pacing, and PTO arming).
        ///
        /// RFC 9000 §12.2: coalesces consecutive long-header packets (Initial +
        /// Handshake) into a single UDP datagram so they share one loss event
        /// instead of being independently dropped.
        ///
        /// The datagram goes to `sendAddr()`.
        pub fn send(self: *Self, out: []u8, now_ns: i64) usize {
            self.armHandshakeDeadline(now_ns);
            defer self.startClosingPeriod(now_ns);
            // RFC 9000 §10.2: nothing is sent while draining, nor after the end.
            if (self.hot.state == .draining or self.hot.state == .closed) return 0;
            // Data read since the last receive() or tick() can have made credit
            // due. No timer would send it, and a peer that waits for it sends nothing.
            if (self.sq_head == self.sq_tail and self.hot.state == .established)
                self.flushControlFrames() catch {};
            if (self.sq_head == self.sq_tail) {
                // Nothing to send — if cwnd has room, we are app-limited.
                if (self.loss.bytes_in_flight + self.bytes_queued < self.congestion.cwnd) {
                    self.loss.delivery.app_limited = true;
                }
                return 0;
            }
            const mask = SEND_QUEUE_DEPTH - 1;
            self.rebuildStalePackets();
            if (self.sq_head == self.sq_tail) return 0;
            const meta = self.sq_meta[self.sq_head & mask];
            // Pacing gate: refill tokens and check if we can send.
            // Bypass pacing when nothing is in flight — there is no congestion
            // to pace for, and blocking here creates a death spiral where the
            // delivery rate collapses (no data sent → no ACKs → rate drops →
            // pacing blocks even harder).
            const pacing_tokens = self.congestion.pacing.refill(self.congestion.cwnd, now_ns);
            if (self.needsRebuild(meta)) {
                self.armBlockedPto(now_ns);
                return 0;
            }
            if (meta.ack_eliciting and pacing_tokens < meta.size and
                self.congestion.pacing.rate > 0 and self.congestion.shouldPace() and
                self.loss.bytes_in_flight > 0)
            {
                return 0;
            }
            const slot = &self.sq[self.sq_head & mask];
            var total = @min(slot.len, out.len);
            // RFC 9000 §14.1: datagrams carrying ack-eliciting Initial packets
            // MUST be at least 1200 bytes.
            // A coalesced packet can raise it.
            var min_len: usize = if (meta.epoch == 0 and meta.ack_eliciting and out.len >= 1200) 1200 else 0;
            // RFC 9000 §8.1: the whole datagram counts against the limit of an
            // unvalidated address. One that does not fit stays queued.
            const limited = self.addressLimited() and
                (meta.dest == null or meta.dest.?.eql(self.peer_addr));
            const room = (self.bytes_unvalidated_recv *| 3) -| self.bytes_unvalidated_sent;
            var charged: usize = meta.charged;
            if (limited and @max(total, min_len) -| charged > room) {
                self.armBlockedPto(now_ns);
                return 0;
            }
            self.last_send_addr = meta.dest;
            @memcpy(out[0..total], slot.buf[0..total]);
            // Wire-time accounting for the first packet.
            self.recordSent(meta, now_ns);
            switch (meta.path_frame) {
                .challenge => |data| self.noteChallengeSent(data, total >= PATH_DATAGRAM_SIZE),
                else => {},
            }
            if (meta.ack_eliciting) {
                self.bytes_queued -|= meta.size;
                self.pto_deadline_ns = self.loss.ptoDeadline(self.cached_max_ack_delay_ns);
                self.pto_held = false;
            }
            self.sq_head +%= 1;
            if (meta.rest) |rest| self.queueUnbuilt(rest);

            // Coalesce: append consecutive long-header packets (epoch 0/1) into
            // the same UDP datagram (RFC 9000 §12.2).  This halves handshake loss
            // probability under lossy networks.  Do NOT coalesce 1-RTT packets —
            // that breaks connection migration (Handshake ACK + 1-RTT data in one
            // datagram confuses path validation).
            if (meta.epoch < 2) {
                while (self.sq_head != self.sq_tail) {
                    const next_meta = self.sq_meta[self.sq_head & mask];
                    if (next_meta.epoch >= 2 or self.needsRebuild(next_meta)) break;
                    const next_slot = &self.sq[self.sq_head & mask];
                    if (total + next_slot.len > @min(out.len, self.maxDatagramSize())) break;
                    const counted = charged + next_meta.charged;
                    const next_min_len: usize = if (next_meta.epoch == 0 and next_meta.ack_eliciting and out.len >= 1200) 1200 else min_len;
                    if (limited and @max(total + next_slot.len, next_min_len) -| counted > room) break;
                    charged = counted;
                    min_len = next_min_len;
                    @memcpy(out[total..][0..next_slot.len], next_slot.buf[0..next_slot.len]);
                    self.recordSent(next_meta, now_ns);
                    if (next_meta.ack_eliciting) {
                        self.bytes_queued -|= next_meta.size;
                        self.pto_deadline_ns = self.loss.ptoDeadline(self.cached_max_ack_delay_ns);
                    }
                    total += next_slot.len;
                    self.sq_head +%= 1;
                }
            }

            // Pad after coalescing so the Handshake portion fills the datagram
            // (reducing the number of separate packets needed for the cert chain)
            // instead of wasting space on PADDING frames.
            if (total < min_len) {
                @memset(out[total..min_len], 0);
                total = min_len;
            }
            if (limited) self.bytes_unvalidated_sent += total -| charged;

            if (self.congestion.pacing.rate > 0) {
                self.congestion.pacing.consume(total);
            }
            self.bytes_sent += total;
            self.pkts_sent += 1;
            return total;
        }

        /// A server confirms the handshake when it completes; a client is
        /// established before its handshake is confirmed.
        fn awaitsConfirmation(self: *const Self) bool {
            if (self.handshake_confirmed) return false;
            return self.hot.state == .handshake or self.hot.state == .established;
        }

        fn armHandshakeDeadline(self: *Self, now_ns: i64) void {
            if (self.handshake_deadline_ns != null or !self.awaitsConfirmation()) return;
            const timeout = self.config.handshake_timeout_ns;
            if (timeout == 0) return;
            self.handshake_deadline_ns = now_ns +| @as(i64, @intCast(@min(timeout, std.math.maxInt(i64))));
        }

        /// Exponent of the PTO backoff, as a multiple of ptoBase. It stops at 8x
        /// until the handshake is confirmed and at 32x after it.
        fn ptoShift(self: *const Self) u6 {
            const max: u32 = if (self.handshake_confirmed) 5 else 3;
            return @intCast(@min(self.loss.pto_count, max));
        }

        /// The handshake ran out of time: close without sending anything more.
        fn abandonHandshake(self: *Self) void {
            self.endConnection(.closed);
            self.crypto_pending_retx_count = 0;
            self.tls_pending_hs_len = 0;
            self.tls_pending_hs_offset = 0;
            self.events.push(.{ .connection_closed = .{ .error_code = 0, .is_app = false, .handshake_timed_out = true } });
        }

        /// The anti-amplification limit blocks the head of the send queue. The next
        /// datagram raises it; keep a PTO armed so path validation is retried. tick()
        /// fires a deadline that has passed and sets the next one.
        fn armBlockedPto(self: *Self, now_ns: i64) void {
            if (self.pto_deadline_ns != null) return;
            const pto = self.loss.rtt.ptoBase(self.cached_max_ack_delay_ns) *|
                (@as(u64, 1) << self.ptoShift());
            self.pto_deadline_ns = now_ns +| @as(i64, @intCast(@min(pto, std.math.maxInt(i64))));
        }

        /// Destination of the datagram the last send() call returned. Read it before
        /// the next call to send(), receive() or tick().
        ///
        /// A client sends to the server address until the `connected` event, then to
        /// sendAddr(): connect() is not told that address.
        pub fn sendAddr(self: *const Self) SocketAddr {
            return self.last_send_addr orelse self.peer_addr;
        }

        /// True when a queued packet cannot be sent as it is: it is addressed to a
        /// retired peer ID, it is not counted against the address limit, it is larger
        /// than the peer accepts, or its slot only describes the frame to send.
        fn needsRebuild(self: *const Self, meta: SendMeta) bool {
            if (meta.unbuilt or meta.uncounted or meta.size > self.maxDatagramSize()) return true;
            return (meta.dcid_sequence orelse return false) < self.peer_cid_retire_prior;
        }

        /// Take the packets at the head of the queue that need a rebuild and queue
        /// their frames again for the current peer ID. Each one frees the slot its
        /// replacement uses, so only the anti-amplification limit or a full list of
        /// pending CRYPTO retransmissions can stop this; the packet then stays queued,
        /// and current packets behind it go first.
        fn rebuildStalePackets(self: *Self) void {
            const mask = SEND_QUEUE_DEPTH - 1;
            var acks: [3]bool = @splat(false);
            var rebuilt = false;
            while (self.sq_head != self.sq_tail) {
                const meta = self.sq_meta[self.sq_head & mask];
                if (!self.needsRebuild(meta)) break;
                self.sq_head +%= 1;
                if (meta.ack_eliciting) self.bytes_queued -|= meta.size;
                // Older epochs have no keys any more (see recordSent).
                if (self.isClosed() or meta.epoch < self.firstLossEpoch()) continue;
                if (!self.recoverUnsentPacket(meta, &acks)) {
                    self.sq_head -%= 1;
                    if (meta.ack_eliciting) self.bytes_queued += meta.size;
                    self.promoteCurrentPacket();
                    break;
                }
                rebuilt = true;
            }
            if (!rebuilt) return;

            // One new ACK per packet number space replaces all discarded ones.
            for (acks, 0..) |discarded, epoch| {
                if (discarded) self.sendEncryptedAck(@intCast(epoch)) catch {
                    self.pending_ack[epoch] = true;
                };
            }
            self.drainPendingCryptoRetx();
            self.flushCidRetirements();
            if (self.pending_reset_count > 0) self.flushPendingResets() catch {};
            if (self.hot.state == .established) self.flushControlFrames() catch {};
        }

        /// Swap the first packet that can be sent as it is to the head of the queue.
        fn promoteCurrentPacket(self: *Self) void {
            const mask = SEND_QUEUE_DEPTH - 1;
            const head = self.sq_head & mask;
            var next = self.sq_head +% 1;
            while (next != self.sq_tail) : (next +%= 1) {
                const index = next & mask;
                if (self.needsRebuild(self.sq_meta[index])) continue;
                std.mem.swap(SendSlot, &self.sq[head], &self.sq[index]);
                std.mem.swap(SendMeta, &self.sq_meta[head], &self.sq_meta[index]);
                return;
            }
        }

        /// Queue a STREAM frame that send() turns into a packet later. The caller
        /// has just freed a slot, so this cannot fail.
        fn queueUnbuilt(self: *Self, fi: loss_recovery_mod.FrameInfo) void {
            std.debug.assert(self.sendQueueLen() < SEND_QUEUE_DEPTH);
            self.commitSendSlot(0);
            const meta = &self.sq_meta[(self.sq_tail -% 1) & (SEND_QUEUE_DEPTH - 1)];
            meta.* = .{ .epoch = 2, .size = fi.stream.len, .ack_eliciting = true, .unbuilt = true };
            meta.frame_info.frames[0] = fi;
            meta.frame_info.count = 1;
            self.bytes_queued += meta.size;
        }

        /// Returns the nanosecond deadline when `tick()` must be called,
        /// or null if no timer is active.  Includes the pacing deadline when
        /// the send queue is non-empty so the event loop wakes to drain it.
        /// A closed connection needs no more timers. After close() it is the time of the
        /// last receive() or tick(), so due at once, until the next send(), receive() or
        /// tick() starts the closing period.
        pub fn nextTimeout(self: *const Self) ?i64 {
            if (self.hot.state == .closed) return null;
            // tick() looks at no other timer once the connection is closed.
            if (self.isClosed()) return self.drain_deadline_ns orelse self.current_time_ns;
            const idle = self.idle_deadline_ns orelse std.math.maxInt(i64);
            const pto = self.pto_deadline_ns orelse std.math.maxInt(i64);
            const drain = self.drain_deadline_ns orelse std.math.maxInt(i64);
            const tl = self.time_loss_alarm_ns orelse std.math.maxInt(i64);
            const hsdone = self.hsdone_retransmit_deadline_ns orelse std.math.maxInt(i64);
            const validation = if (self.path_validation_deadline_ns) |d| @min(d, self.path_challenge_resend_ns) else std.math.maxInt(i64);
            const pacing: i64 = if (self.sq_head != self.sq_tail)
                self.congestion.pacing.nextSendTime() orelse std.math.maxInt(i64)
            else
                std.math.maxInt(i64);
            const handshake = if (self.awaitsConfirmation())
                self.handshake_deadline_ns orelse std.math.maxInt(i64)
            else
                std.math.maxInt(i64);
            const m = @min(idle, pto, drain, tl, hsdone, validation, pacing, handshake);
            return if (m == std.math.maxInt(i64)) null else m;
        }

        /// First epoch that time-threshold loss detection still runs for: once
        /// established, Initial/Handshake keys are gone and tick() skips them,
        /// so the alarm must not be armed from them either (#133).
        fn firstLossEpoch(self: *const Self) usize {
            return switch (self.hot.state) {
                .idle, .handshake => 0,
                .established, .closing, .draining, .closed => if (self.handshake_confirmed) 2 else 1,
            };
        }

        /// Record a packet leaving the wire in the sent table. This is the only
        /// caller of loss.onPacketSent. Packets of an epoch whose keys were
        /// already discarded (Initial once established, Handshake once
        /// confirmed) can still be queued; they can never be retransmitted or
        /// loss-detected, so recording them would leave stale slots (#136).
        fn recordSent(self: *Self, meta: anytype, now_ns: i64) void {
            // RFC 9000 §10.1: the first ack-eliciting packet since the last receive
            // restarts the idle timer. Later ones (probes, retransmits, PINGs) into a
            // silent peer do not.
            // A timer that has run out stays so until tick(), except before the first
            // datagram: a new client is timed from that one.
            const expired = self.pkts_sent > 0 and
                now_ns >= (self.idle_deadline_ns orelse std.math.maxInt(i64));
            if (meta.ack_eliciting and !self.idle_sent_ae and !expired and self.idle_timeout_i64 > 0) {
                self.idle_deadline_ns = self.idleDeadlineFrom(now_ns);
                self.idle_sent_ae = true;
            }
            if (meta.peer_cid_known) {
                for (&self.peer_cid_table) |*entry| {
                    if (entry.valid and entry.seq == meta.dcid_sequence) entry.used = true;
                }
            }
            if (meta.epoch < self.firstLossEpoch()) return;
            // RFC 9002 §6.4: the client leaves the Initial space with its first
            // Handshake packet, and the PTO backoff starts again.
            if (!self.config.is_server and meta.epoch == 1 and !self.sent_handshake_packet) {
                self.sent_handshake_packet = true;
                self.loss.resetPtoCount();
            }
            if (meta.ack_eliciting) self.recoverEvicted(meta.epoch);
            self.loss.onPacketSent(meta.pn, meta.epoch, meta.size, meta.ack_eliciting, now_ns, meta.queued_ns, meta.frame_info);
            for (meta.frame_info.frames[0..meta.frame_info.count]) |fi| {
                if (fi == .retire_connection_id) {
                    if (self.findCidRetirement(fi.retire_connection_id)) |slot| {
                        if (slot.*.?.packet_number == meta.pn) slot.*.?.state = .in_flight;
                    }
                }
            }
        }

        /// Slots of the sent table that 1-RTT packets use, or will once they are sent.
        fn openPackets(self: *const Self) usize {
            return self.loss.sent.used(2) + self.sendQueueLen();
        }

        /// Only probes are queued now, and a PATH_RESPONSE, which then takes no slot.
        fn sentTableFull(self: *const Self) bool {
            return self.openPackets() >= loss_recovery_mod.SentPacketTable.EPOCH_SIZES[2];
        }

        /// Stream data, new or lost, leaves the last slots to the other frames.
        fn streamDataWaits(self: *const Self) bool {
            return self.openPackets() >= loss_recovery_mod.SentPacketTable.DATA_LIMIT;
        }

        /// The sent table is full and a probe is sent: the oldest packet makes room. An
        /// ACK of it can no longer be matched, so its frames are treated as lost.
        /// Nothing is queued for Initial and Handshake packets: the PTO sends their
        /// CRYPTO data from the saved copy.
        fn recoverEvicted(self: *Self, epoch: u8) void {
            const sent = &self.loss.sent;
            if (epoch < 2) return;
            const fi = sent.frame_info[sent.oldestIfFull(epoch) orelse return];
            var unused: [0]u8 = .{};
            for (fi.frames[0..fi.count]) |f| {
                // `resets` keeps the packet number of a RESET_STREAM.
                if (f != .ping and f != .reset_stream) _ = self.recoverLostFrame(f, epoch, &unused, false);
            }
        }

        /// tick() runs neither PTO nor time-threshold loss detection while
        /// closing/draining, so a deadline left armed from before would stay in
        /// the past and make nextTimeout() ask for zero-length waits until the
        /// drain timer fires. Disarm both on entering those states, and path
        /// validation with them.
        fn disarmLossTimers(self: *Self) void {
            self.path_validation_deadline_ns = null;
            self.time_loss_alarm_ns = null;
            self.pto_deadline_ns = null;
            self.hsdone_retransmit_deadline_ns = null;
        }

        /// Drive timer events. Call when `nextTimeout()` deadline has passed.
        /// Can return `peer_addr` to the last validated address (see `path_migrated`).
        pub fn tick(self: *Self, now_ns: i64) void {
            self.current_time_ns = now_ns;
            defer self.startClosingPeriod(now_ns);
            self.armHandshakeDeadline(now_ns);
            if (self.awaitsConfirmation()) {
                if (self.handshake_deadline_ns) |d| {
                    if (now_ns >= d) return self.abandonHandshake();
                }
            }

            // Drain timer: closing/draining → closed.
            if (self.drain_deadline_ns) |d| {
                if (now_ns >= d) {
                    self.endConnection(.closed);
                    self.events.push(.{ .connection_closed = .{ .error_code = 0, .is_app = false } });
                }
            }

            // Only CONNECTION_CLOSE is sent now, in answer to a packet (RFC 9000 §10.2.1).
            // The closing or draining period ends it, not the idle timeout.
            if (self.isClosed()) return;

            // Idle timeout → closed (RFC 9000 §10.1).
            if (self.idle_deadline_ns) |d| {
                if (now_ns >= d) {
                    self.endConnection(.closed);
                    self.events.push(.idle_timed_out);
                    return;
                }
            }

            if (self.path_validation_deadline_ns) |d| {
                if (now_ns >= d) {
                    self.onPathValidationFailed();
                } else if (now_ns >= self.path_challenge_resend_ns) {
                    // The PTO alone does not do it: data that is still acknowledged
                    // keeps moving it forward.
                    self.path_challenge_interval_ns = @min(self.path_challenge_interval_ns *| 2, PATH_CHALLENGE_MAX_INTERVAL_NS);
                    self.path_challenge_resend_ns = now_ns +| self.path_challenge_interval_ns;
                    self.resendPathChallenge();
                }
            }

            // HANDSHAKE_DONE retransmit timer (server only, RFC 9001 §4.1.2).
            // If the original HSDONE or its retransmit was not ACKed within 2× the
            // smoothed PTO, schedule a fresh retransmit.  This fires even when
            // bytes_in_flight == 0 (PTO is disarmed), covering the case where the
            // transfer completes so fast that the first PTO never gets a chance to
            // fire before the congestion window empties.
            if (self.hsdone_retransmit_deadline_ns) |d| {
                if (now_ns >= d and (self.handshake_done_pn != null or self.pending_handshake_done)) {
                    self.pending_handshake_done = true;
                    // For a frame that cannot be queued below: try again after a PTO,
                    // at most 1 s from now.
                    self.hsdone_retransmit_deadline_ns = @min(self.nextPtoFromNow(), now_ns +| 1_000_000_000);
                }
            }

            // Flush any Handshake CRYPTO that was buffered when amplification limit
            // blocked the initial send.  This must run on every tick — not just in
            // receive() — because under high loss the client's packets may never
            // arrive to trigger receive(), leaving the pending HS data unsent.
            self.flushPendingHsCrypto();

            // Drain any deferred CRYPTO and stream retransmits before generating new traffic
            self.drainPendingCryptoRetx();
            self.drainPendingStreamRetx();

            // Re-arm PTO if drain sent packets but PTO was null (e.g., processAck set
            // pto_deadline_ns to null when bytes_in_flight dropped to 0, then loss
            // detection queued CRYPTO retransmits that drainPendingCryptoRetx just sent).
            // Not while closing/draining: PTO is suppressed there (see below and
            // disarmLossTimers), so a re-armed deadline would only go stale.
            if (self.pto_deadline_ns == null and !self.isClosed()) self.armPto();

            // PTO: suppress in closing/draining/closed states.
            if (self.hot.state != .closing and
                self.hot.state != .draining and
                self.hot.state != .closed)
            {
                if (self.pto_deadline_ns) |d| {
                    if (now_ns >= d) {
                        self.loss.onPtoFired();
                        if (self.hot.state == .established) {
                            // RFC 9001 §4.1.2: server MUST retransmit HANDSHAKE_DONE until ACKed.
                            // Normal loss detection (packet/time threshold) cannot detect a lost
                            // HANDSHAKE_DONE when the client sends 1-RTT ACKs before confirming
                            // the handshake (advancing largest_acked[2] without processing
                            // HANDSHAKE_DONE). Instead, track the specific packet number and
                            // check the sent table directly: if the packet is still in-flight
                            // (not ACKed, not yet detected as lost), PTO re-queues it.
                            // The idle_ping_count guard ensures a permanently-silent peer
                            // (e.g. no network path) cannot prevent idle-timeout via endless retransmits.
                            // Retransmit HANDSHAKE_DONE until its ACK is received.
                            // We don't check the sent table here because a probe can push
                            // the packet out of a full one, and HSDONE would silently stop
                            // being retransmitted. Instead, processAckedFrames clears handshake_done_pn when
                            // the ACK arrives; non-null means "sent but not yet ACKed".
                            if (self.config.is_server and !self.pending_handshake_done) {
                                if (self.handshake_done_pn != null) {
                                    self.pending_handshake_done = true;
                                }
                            }
                            // Post-handshake PTO: retransmit PATH_CHALLENGE if pending (RFC 9000 §9.2),
                            // drain pending stream retransmits, probe with unacked stream data,
                            // or send a 1-RTT PING probe (RFC 9002 §6.2).
                            // RFC 9001 §4.9.2 / RFC 9002 §6.2.4: until the handshake is
                            // confirmed the client keeps Handshake keys, so a PTO probes
                            // in the Handshake space with the saved CRYPTO (Finished).
                            if (!self.handshake_confirmed) _ = self.probeCrypto(1, PTO_PROBES);
                            // Re-probe outstanding retirements even when the original
                            // packet could not be declared lost (e.g. no ACKs yet).
                            for (&self.cid_retirements) |*slot| {
                                if (slot.*) |*retirement| {
                                    if (retirement.state == .in_flight) retirement.state = .pending;
                                }
                            }
                            self.flushCidRetirements();
                            self.probing = true;
                            // The MTU check of a validated address has its own timer
                            // and does not hold back data.
                            if (self.pending_path_challenge != null and !self.path_mtu_check) {
                                self.resendPathChallenge();
                                self.pto_deadline_ns = self.challengePto();
                            } else {
                                self.drainPendingStreamRetx();
                                // After draining, if nothing remains queued, probe with the
                                // oldest unacked in-flight 1-RTT stream data. This handles
                                // RACK time-threshold declaring old packets lost and adding
                                // them to pending_retx with offsets already below send_acked:
                                // drain discards all of them, then we must still probe the
                                // actually-missing in-flight packet (RFC 9002 §6.2).
                                // So it must when the lost ranges wait for the sent table.
                                if (!self.streamRetxPending() or self.streamDataWaits()) {
                                    if (!self.probeUnackedStreamData()) {
                                        // No in-flight stream packet to probe. Before falling to
                                        // idle PINGs, send unacknowledged data or a lone FIN again:
                                        // PINGs only elicit ACKs, they never deliver the missing
                                        // bytes, so the idle-PING cap must NOT apply while a stream
                                        // still has unacked data.
                                        if (!self.probeStalledStreamTail()) {
                                            // An outstanding credit update can unblock the peer.
                                            // Share the idle probe budget with PINGs.
                                            // It is refilled when something is acknowledged. Once
                                            // used up the probes get rare but go on: whatever was
                                            // lost is found with the ACK of one (RFC 9002 §6.2.4).
                                            const slow = self.idle_probe_ns +| SLOW_PROBE_INTERVAL_NS;
                                            if (self.idle_ping_count < MAX_IDLE_PTO_PROBES or now_ns >= slow) {
                                                const tail = self.sq_tail;
                                                if (!self.probeControl()) self.queuePing() catch {};
                                                // Packets this old have left the path. If they still
                                                // counted, the probes would fill the congestion window.
                                                // Without a new probe the old ones keep the PTO armed.
                                                if (self.idle_ping_count == MAX_IDLE_PTO_PROBES and self.sq_tail != tail)
                                                    self.loss.releaseInflight(now_ns -| SLOW_PROBE_INTERVAL_NS);
                                                self.idle_ping_count = @min(self.idle_ping_count + 1, MAX_IDLE_PTO_PROBES);
                                                self.idle_probe_ns = now_ns;
                                            } else {
                                                self.pto_deadline_ns = slow;
                                            }
                                        }
                                    } else {
                                        // RFC 9002 §6.2: SHOULD send two full-sized datagrams per
                                        // PTO to expedite loss recovery. A second probe targets the
                                        // same missing data with a fresh pn so quiche can ACK it
                                        // even if the first probe datagram is dropped.
                                        _ = self.probeUnackedStreamData();
                                    }
                                }
                            }
                            self.flushHandshakeDone() catch {};
                            self.probing = false;
                        } else {
                            // During handshake: flush pending buffered HS data first (covers the case
                            // where amplification limit blocked the initial Handshake send), then
                            // retransmit previously-sent CRYPTO data as probe packets (RFC 9002 §6.2.4).
                            // Prioritize Handshake over Initial: once we have HS keys, the client
                            // must have processed our Initial, so retransmitting Initial wastes budget.
                            self.flushPendingHsCrypto();
                            // Retransmit CRYPTO data as PTO probes (RFC 9002 §6.2.4).
                            // Once we have Handshake keys, the client has already processed
                            // our ServerHello — skip Initial retransmit to preserve scarce
                            // amplification budget for the Handshake CRYPTO (cert chain)
                            // that the client actually needs. Under 30% corruption with
                            // the 3× amplification limit, each wasted 149-byte Initial
                            // starves the 753-byte Handshake, causing permanent deadlock.
                            // Skip Initial retransmit if the client has already proven it
                            // has our ServerHello (by sending a Handshake-epoch packet).
                            // Each wasted 149-byte Initial starves the Handshake CRYPTO
                            // retransmit under the 3× amplification limit.
                            const client_has_sh = self.hot.rx_pn_valid[1];
                            // A PTO sends at most PTO_PROBES datagrams. The saved
                            // data is sent in turns, from crypto_retx_pos.
                            const ping = !self.config.is_server and self.txHsKeys() != null;
                            var initial: usize = 0;
                            if (!client_has_sh) {
                                const more = ping or self.crypto_send_saved_len[1] > 0;
                                initial = self.probeCrypto(0, if (more) PTO_PROBES - 1 else PTO_PROBES);
                            }
                            var room: usize = PTO_PROBES -| initial;
                            // The first Handshake packet goes in the PADDING of an
                            // Initial, where the limit leaves only that.
                            if (initial > 0 and self.countedPadding() > self.cryptoOverhead(1) + 32) room += 1;
                            const handshake = self.probeCrypto(1, room);
                            // RFC 9002 §6.2.2.1: with Handshake keys the client probes
                            // in the Handshake space, also while its ClientHello is in
                            // flight. Without them the ClientHello above is the probe.
                            if (ping and handshake < room) self.queueHandshakePing() catch {};
                            // Without Handshake keys a client whose PTO sent no
                            // ClientHello probes with an Initial PING, so that a
                            // server at its limit can go on.
                            if (!self.config.is_server and !client_has_sh and initial == 0 and
                                self.txHsKeys() == null and self.crypto_send_saved_len[0] > 0 and
                                self.mayResendCrypto(0))
                            {
                                if (self.queueInitialPing()) |_| self.noteCryptoResent(0, 1200) else |_| {}
                            }
                            // Schedule next PTO from current time with exponential backoff.
                            // We can't use ptoDeadline() here because last_ack_eliciting_ns
                            // hasn't been updated yet (the retransmit is queued but not yet
                            // sent via drainSend).  Computing from current_time_ns avoids
                            // deadline-in-the-past stalls.
                            {
                                const pto_base = self.loss.rtt.ptoBase(self.cached_max_ack_delay_ns);
                                const shift: u6 = self.ptoShift();
                                const backoff: u64 = pto_base *| (@as(u64, 1) << shift);
                                const max_i64: u64 = @as(u64, std.math.maxInt(i64));
                                self.pto_deadline_ns = self.current_time_ns +| @as(i64, @intCast(@min(backoff, max_i64)));
                            }
                        }
                    }
                }
            }

            // The PTO above may have sent nothing, or only a packet that does not arm
            // it. Set the next one from now.
            if (self.pto_deadline_ns) |d| {
                if (d <= now_ns and !self.isClosed()) {
                    self.pto_deadline_ns = self.nextPtoFromNow();
                    self.pto_held = !self.path_validated;
                }
            }

            // Time-threshold loss alarm (RFC 9002 §6.1.2): fire when unacked packets
            // behind largest_acked have aged past 9/8×RTT, without waiting for PTO.
            if (self.hot.state != .closing and
                self.hot.state != .draining and
                self.hot.state != .closed)
            {
                if (self.time_loss_alarm_ns) |tl| {
                    if (now_ns >= tl) {
                        self.time_loss_alarm_ns = null;
                        const tns = self.loss.timeThresholdNs();
                        var tl_result = loss_recovery_mod.AckResult{};
                        for (0..3) |epoch_idx| {
                            // Skip epochs whose keys are discarded: any retransmit
                            // would panic on an invalid suite.
                            if (epoch_idx < self.firstLossEpoch()) continue;
                            const la = self.loss.largest_acked[epoch_idx];
                            if (la == 0) continue;
                            self.loss.sent.detectLoss(
                                la,
                                tns,
                                now_ns,
                                @intCast(epoch_idx),
                                &tl_result,
                                &self.loss.bytes_in_flight,
                            );
                        }
                        if (tl_result.newly_lost > 0) {
                            self.congestion.onPacketLost(tl_result.bytes_lost, tl_result.latest_lost_sent_ns, now_ns);
                            self.processLostFrames(tl_result);
                        }
                        // Reschedule if there are still candidates.
                        self.time_loss_alarm_ns = self.loss.timeLossAlarmFromEpoch(self.cached_max_ack_delay_ns, self.firstLossEpoch());
                    }
                }
            }

            // PMTUD: periodically probe for larger MTU (RFC 9000 §14).
            // Start probing after handshake completes; probe every 10 seconds.
            if (self.hot.state == .established and self.app_keys != null) {
                if (self.pmtud_probing == null and now_ns >= self.pmtud_next_probe_ns) {
                    const next_size = self.getNextPmtudSize();
                    if (next_size > self.path_mtu) {
                        if (self.queuePmtudProbe(next_size)) {
                            self.pmtud_next_probe_ns = now_ns + 10_000_000_000;
                        } else |err| {
                            if (err == error.PacketTooLarge) {
                                self.path_mtu = (1200 + next_size) / 2;
                            }
                            self.pmtud_next_probe_ns = now_ns + 1_000_000_000;
                        }
                    }
                }
                if (self.pmtud_probing) |probe| {
                    const pto_ns = self.loss.rtt.ptoBase(self.cached_max_ack_delay_ns);
                    if (now_ns - probe.sent_ns > 3 *| pto_ns) {
                        self.path_mtu = (1200 + probe.target_size) / 2;
                        self.pmtud_probing = null;
                        self.pmtud_next_probe_ns = now_ns + 1_000_000_000;
                    }
                }
            }

            // Send NewSessionTicket if pending (post-handshake, 1-RTT CRYPTO).
            if (self.pending_new_session_ticket and self.app_keys != null) {
                if (self.sendNewSessionTicket()) {
                    self.pending_new_session_ticket = false;
                } else |_| {}
            }

            self.closeReadStreams();

            // Flush pending stream resets (fast-path: skip scan when nothing is pending).
            if (self.pending_reset_count > 0) self.flushPendingResets() catch {};

            // Batch MAX_DATA + MAX_STREAM_DATA into a single 1-RTT packet (coalescing).
            self.flushCidRetirements();
            if (self.hot.state == .established) self.flushControlFrames() catch {};
        }

        pub fn isClosed(self: *const Self) bool {
            return self.hot.state == .closed or
                self.hot.state == .draining or
                self.hot.state == .closing;
        }

        pub fn isDraining(self: *const Self) bool {
            return self.hot.state == .draining;
        }

        pub fn isEstablished(self: *const Self) bool {
            return self.hot.state == .established;
        }

        /// Drain the next application event, or null if none pending.
        pub fn pollEvent(self: *Self) ?Event {
            return self.events.pop();
        }

        /// How many bytes streamSend() can take on `stream_id` within the peer's
        /// flow control limits (RFC 9000 §4.1). It grows when the peer raises them.
        /// It is 0 for a stream that streamSend() would refuse to open, and for a
        /// unidirectional stream of the peer. The congestion
        /// window, the sent table and the send buffer can still refuse a write.
        pub fn streamSendCredit(self: *Self, stream_id: u62) u64 {
            const stream_credit = if (self.receiveOnly(stream_id))
                0
            else if (self.streams.get(stream_id)) |st|
                (if (st.canSend(0)) st.send_max - st.send_offset else 0)
            else if (self.streams.wasClosed(stream_id) or self.exceedsPeerStreamLimit(stream_id) or
                self.streams.count >= max_streams)
                0
            else
                self.initialSendMax(stream_id);
            return @min(stream_credit, self.conn_flow.send_max -| self.conn_flow.send_total);
        }

        /// Buffer stream data for sending and queue a packet, or two when the data
        /// does not fit a datagram within the peer's max_udp_payload_size.
        ///
        /// Data beyond the peer's flow control limits is refused as a whole with
        /// error.StreamNotWritable: retry once the peer has raised them, or write
        /// no more than streamSendCredit() allows.
        /// error.TooManyStreams also means that the peer does not yet allow us to
        /// open this stream. A unidirectional stream of the peer is receive-only:
        /// error.StreamNotWritable.
        ///
        /// error.StreamNotWritable also means that the stream takes no more data:
        /// after a STOP_SENDING of the peer (see the stop_sending event), after a
        /// reset by either end (see stream_reset), and once the slot is freed. After
        /// a reset by the peer, call resetStream() to end our direction, or the slot
        /// stays in use and the peer gets no new stream for it.
        ///
        /// After the peer moves to a new port, this can return
        /// error.AmplificationLimitExceeded until that port is validated
        /// (RFC 9000 §8).
        ///
        /// What is queued here is lost if the connection is closed too early: see close().
        pub fn streamSend(self: *Self, stream_id: u62, data: []const u8, fin: bool) !void {
            if (self.isClosed()) return error.StreamNotWritable;
            // RFC 9000 §2.1: only the peer sends on its unidirectional streams.
            if (self.receiveOnly(stream_id)) return error.StreamNotWritable;
            // A stream whose slot was freed is not opened again.
            if (self.streams.get(stream_id) == null) {
                if (self.streams.wasClosed(stream_id)) return error.StreamNotWritable;
                // RFC 9000 §4.6: stay within the peer's limit on streams we open.
                if (self.exceedsPeerStreamLimit(stream_id)) return error.TooManyStreams;
            }
            const st = (try self.openStream(stream_id)) orelse return error.TooManyStreams;
            if (!st.canSend(@intCast(data.len))) {
                // Not for a stream that takes no more data whatever the limit.
                if (self.hot.state == .established and !st.send_reset and st.state != .reset and
                    data.len > st.send_max -| st.send_offset)
                    self.reportStreamBlocked(st);
                return error.StreamNotWritable;
            }
            // RFC 9000 §4.1: and within the limit on all streams together.
            if (data.len > self.conn_flow.send_max -| self.conn_flow.send_total) {
                if (self.hot.state == .established) self.reportDataBlocked();
                return error.StreamNotWritable;
            }
            // Check buffer capacity before any mutation so the operation is all-or-nothing.
            if (st.sendBufferFree() < data.len) return error.BufferFull;
            if (self.hot.state != .established and self.zero_rtt_keys == null) return error.StreamNotWritable;
            // Congestion window gate for new sends only (RFC 9002 §7).
            // Retransmissions (processLostFrames) bypass this check so loss recovery
            // is never blocked by a temporarily-reduced cwnd after a loss event.
            // Estimate packet size as data.len + 64 bytes of header/AEAD overhead.
            // The sent table must keep every open packet until its ACK arrives.
            if (self.loss.bytes_in_flight + self.bytes_queued + data.len + 64 > self.congestion.cwnd or
                self.streamDataWaits())
            {
                return error.CongestionWindowFull;
            }
            // Clear app-limited flag: we are actively sending.
            self.loss.delivery.app_limited = false;
            try self.queueStreamData(stream_id, data, fin);
        }

        /// Read received data from a stream into `out`. Returns the number of bytes read.
        /// The call can free the stream, once both directions have ended and all data
        /// is read: do not use a pointer from `streams.get()` afterwards. Freeing a
        /// stream the peer opened queues a MAX_STREAMS, so send() may have a packet.
        /// Advances the flow control windows so the peer can send more; a due
        /// MAX_DATA is queued at once, and other due credit by the next `send`
        /// that finds nothing else queued, so call `send` after reading. That
        /// includes data read through the pointer from `streams.get()`.
        pub fn streamRecv(self: *Self, stream_id: u62, out: []u8) usize {
            const st = self.streams.get(stream_id) orelse return 0;

            // First drain any inline-borrowed data by flushing to ring buffer
            if (st.inline_recv != null) {
                st.flushInline();
            }

            // Read from ring buffer (updates flow control window)
            const n = st.read(out);
            self.closeIfDone(st);
            self.flushStreamCredit();
            return n;
        }

        /// Returns true if the given stream has data available to read.
        pub fn streamReadable(self: *Self, stream_id: u62) bool {
            const st = self.streams.get(stream_id) orelse return false;
            return st.isReadable();
        }

        /// Returns true if the stream has received FIN and all data before it, some of
        /// which may still be unread. Also true after the slot of such a stream is
        /// freed, while the stream is remembered: within 1024 stream numbers of the
        /// highest closed one of its type, or among the last 64 that closed more than
        /// 512 numbers behind it. False after a RESET_STREAM of the peer unless its
        /// FIN and all data were received.
        pub fn streamFinished(self: *Self, stream_id: u62) bool {
            const st = self.streams.get(stream_id) orelse return self.streams.wasFinished(stream_id);
            return st.isFinished();
        }

        /// Diagnostic (investigation): dump loss-recovery + flow-control state for a
        /// send stream, to distinguish a send-side stall (send_offset frozen) from a
        /// retransmit failure (send_offset complete but send_acked frozen).
        pub fn debugSendState(self: *Self, stream_id: u62, now_ns: i64, tag: []const u8) void {
            const st = self.streams.get(stream_id) orelse return;
            const pto_in_ms: i64 = if (self.pto_deadline_ns) |d| @divTrunc(d - now_ns, 1_000_000) else -999999;
            std.debug.print("[{s}] sid={d} off={d} acked={d} smax={d} unacked={d} cwnd={d} bif={d} queued={d} pto_ms={d} ptoc={d} retx={d} ping={d}\n", .{
                tag,                             stream_id,                      st.send_offset,            st.send_acked,     st.send_max,
                st.send_offset -| st.send_acked, self.congestion.cwnd,           self.loss.bytes_in_flight, self.bytes_queued, pto_in_ms,
                self.loss.pto_count,             self.stream_pending_retx_count, self.idle_ping_count,
            });
        }

        /// Returns the stored session ticket (if server sent NewSessionTicket).
        pub fn getSessionTicket(self: *const Self) ?tls.SessionTicket {
            return switch (self.tls_state) {
                .client => |*c| c.getTicket(),
                .server => null,
            };
        }

        /// Initiate a connection close.  Transitions to closing and queues a
        /// CONNECTION_CLOSE. A `reason` that does not fit the frame buffer is truncated at
        /// a UTF-8 character boundary.
        ///
        /// Call send() next. The closing period (3 PTOs) starts at the first send(),
        /// receive() or tick() after this, and nextTimeout() is due at once until then.
        ///
        /// Nothing but CONNECTION_CLOSE is sent from now on (RFC 9000 §10.2.1): packets
        /// that are still queued are dropped, and lost data is not sent again. To let
        /// the peer get everything first, go on calling receive(), tick() and send()
        /// until, for each stream written to, `streams.get(id)` is null or its
        /// `hasUnacked()` is false. Only then has the peer acknowledged all data and
        /// the FIN, unless the stream was reset.
        ///
        /// Stop waiting when isClosed() is true (see the connection_closed and
        /// idle_timed_out events): nothing is acknowledged any more, `hasUnacked()` stays
        /// true and nextTimeout() can be null. Give the wait a time limit of your own as
        /// well, and wake up for it: a peer that stays alive but acknowledges nothing
        /// would hold you for ever.
        pub fn close(self: *Self, error_code: u62, is_app: bool, reason: []const u8) !void {
            if (self.hot.state == .closing or
                self.hot.state == .draining or
                self.hot.state == .closed) return;
            self.endConnection(.closing);

            // Serialize CONNECTION_CLOSE into the persistent frame buffer. The other
            // fields of the frame take at most 12 bytes.
            var reason_len = @min(reason.len, self.closing_frame_buf.len - 12);
            if (reason_len < reason.len) {
                while (reason_len > 0 and reason[reason_len] & 0xc0 == 0x80) reason_len -= 1;
            }
            const cc_frame: frame.Frame = .{ .connection_close = .{
                .error_code = error_code,
                .frame_type = 0,
                .reason = reason[0..reason_len],
                .is_app = is_app,
            } };
            self.closing_frame_len = frame.encodeFrame(&self.closing_frame_buf, cc_frame);

            // Queue the CONNECTION_CLOSE frame.
            self.queueConnectionClose() catch {};

            // Notify the application.
            self.events.push(.{ .connection_closed = .{ .error_code = error_code, .is_app = is_app } });
        }

        /// Zero all cryptographic key material held by this connection.
        /// Must be called when the connection is no longer needed.
        /// Uses volatile writes (secureZero) to prevent compiler elision.
        /// Return the send buffer capacity for new streams: max(SEND_BUF_SIZE, ceil_pow2(2×BDP)).
        /// Falls back to SEND_BUF_SIZE before RTT is measured (BBR returns INITIAL_CWND ≈ 14 KB).
        fn sendBufCap(self: *const Self) usize {
            const bdp: u64 = self.congestion.bdp();
            const doubled: u64 = bdp *| 2;
            const capped: usize = @intCast(@min(doubled, 128 * 1024 * 1024));
            const target: usize = @max(stream_mod.SEND_BUF_SIZE, capped);
            var p: usize = 1;
            while (p < target) p <<= 1;
            return p;
        }

        pub fn deinit(self: *Self) void {
            self.streams.deinit();
            self.tls_state.deinit();
            std.crypto.secureZero(u8, @as(*volatile [@sizeOf(crypto.InitialKeys)]u8, @ptrCast(&self.initial_keys)));
            std.crypto.secureZero(u8, @as(*volatile [32]u8, @ptrCast(&self.next_client_secret)));
            std.crypto.secureZero(u8, @as(*volatile [32]u8, @ptrCast(&self.next_server_secret)));
            if (self.hs_keys) |*ks| {
                std.crypto.secureZero(u8, @as(*volatile [@sizeOf(tls.HandshakeKeys)]u8, @ptrCast(ks)));
                self.hs_keys = null;
            }
            if (self.app_keys) |*ks| {
                std.crypto.secureZero(u8, @as(*volatile [@sizeOf(tls.AppKeys)]u8, @ptrCast(ks)));
                self.app_keys = null;
            }
            if (self.next_app_keys) |*ks| {
                std.crypto.secureZero(u8, @as(*volatile [@sizeOf(tls.AppKeys)]u8, @ptrCast(ks)));
                self.next_app_keys = null;
            }
            if (self.zero_rtt_keys) |*ks| {
                std.crypto.secureZero(u8, @as(*volatile [@sizeOf(crypto.PacketKeys)]u8, @ptrCast(ks)));
                self.zero_rtt_keys = null;
            }
            self.accepting_early_data = false;
        }

        /// Reset a stream and queue a RESET_STREAM frame, which is sent again until it
        /// is acknowledged. No stream data is sent after it. Only the first reset of a
        /// stream sends one, and the answer to a STOP_SENDING counts as a reset.
        /// When our FIN was already sent, or the peer has reset the stream, unread data
        /// of the peer is dropped, and so is what still arrives. Otherwise the slot
        /// stays in use until that data is read.
        /// The call can free the stream: do not use a pointer from `streams.get()`
        /// afterwards. Returns error.StreamNotFound once the slot is freed. Any other
        /// error means that a RESET_STREAM could not be queued now; it follows later.
        /// It also follows later, without an error, while as many RESET_STREAMs as the
        /// table has slots are not acknowledged: the stream keeps its slot until then.
        ///
        /// Also needed after a RESET_STREAM of the peer on a stream we can still
        /// send on: the slot is not freed until our direction has ended.
        pub fn resetStream(self: *Self, stream_id: u62, error_code: u62) !void {
            const st = self.streams.get(stream_id) orelse return error.StreamNotFound;
            st.initiateReset(error_code);
            if (st.drop_unread) {
                if (st.inline_recv != null) {
                    st.flushInline();
                    self.inline_borrow_stream = null;
                }
                st.consumeRecv(st.recv_buf.readable());
            }
            try self.flushPendingResets();
            self.flushStreamCredit();
        }

        /// Queue the MAX_STREAMS of a stream that was freed, and the MAX_DATA of
        /// data that was read, outside receive() and tick(): no timer is due that
        /// would send them later.
        fn flushStreamCredit(self: *Self) void {
            if (self.pending_max_streams_bidi == null and self.pending_max_streams_uni == null and
                !self.pending_max_data) return;
            if (self.hot.state == .established) self.flushControlFrames() catch {};
        }

        // -----------------------------------------------------------------------
        // Key direction helpers (server: RX=client, TX=server; client: reversed)
        // -----------------------------------------------------------------------

        inline fn rxInitialKeys(self: *const Self) crypto.PacketKeys {
            return if (self.config.is_server) self.initial_keys.client else self.initial_keys.server;
        }

        inline fn txInitialKeys(self: *const Self) crypto.PacketKeys {
            return if (self.config.is_server) self.initial_keys.server else self.initial_keys.client;
        }

        inline fn rxHsKeys(self: *const Self) ?crypto.PacketKeys {
            const ks = self.hs_keys orelse return null;
            return if (self.config.is_server) ks.client else ks.server;
        }

        inline fn txHsKeys(self: *const Self) ?crypto.PacketKeys {
            const ks = self.hs_keys orelse return null;
            return if (self.config.is_server) ks.server else ks.client;
        }

        inline fn rxAppKeys(self: *const Self) ?crypto.PacketKeys {
            const ks = self.app_keys orelse return null;
            return if (self.config.is_server) ks.client else ks.server;
        }

        inline fn txAppKeys(self: *const Self) ?crypto.PacketKeys {
            const ks = self.app_keys orelse return null;
            return if (self.config.is_server) ks.server else ks.client;
        }

        inline fn rxNextAppKeys(self: *const Self) ?crypto.PacketKeys {
            const ks = self.next_app_keys orelse return null;
            return if (self.config.is_server) ks.client else ks.server;
        }

        inline fn rxOldAppKeys(self: *const Self) ?crypto.PacketKeys {
            const ks = self.old_app_keys orelse return null;
            return if (self.config.is_server) ks.client else ks.server;
        }

        // -----------------------------------------------------------------------
        // Internal packet processing
        // -----------------------------------------------------------------------

        /// Compute the wire size of a long-header QUIC packet from its unprotected
        /// header fields.  Used to skip an unprocessable packet in a coalesced
        /// datagram without dropping the subsequent packets.
        fn skipLongHeaderPacket(data: []const u8, raw_dcid_len: u8, raw_pkt_type: packet.PacketType) usize {
            // Position after: first_byte(1) + version(4) + dcid_len(1) + dcid + scid_len(1) + scid
            var pos: usize = 6 + @as(usize, raw_dcid_len);
            if (pos >= data.len) return data.len;
            const scid_len = data[pos];
            pos += 1 + @as(usize, scid_len);
            if (pos > data.len) return data.len;
            // Initial packets carry a token before the Length field.
            if (raw_pkt_type == .initial) {
                const tok_r = varint.decode(data[pos..]) orelse return data.len;
                pos += tok_r.len + @as(usize, @intCast(tok_r.value));
                if (pos > data.len) return data.len;
            }
            // Length varint: covers PN bytes + ciphertext + AEAD tag.
            const len_r = varint.decode(data[pos..]) orelse return data.len;
            pos += len_r.len;
            return @min(pos + @as(usize, @intCast(len_r.value)), data.len);
        }

        pub fn processOnePacket(self: *Self, data: []u8, src: SocketAddr, io: std.Io) !usize {
            if (data.len == 0) return 0;

            if (packet.isLongHeader(data[0])) {
                return self.processLongHeaderPacket(data, src, io);
            } else {
                return self.processShortHeaderPacket(data, io);
            }
        }

        pub fn processLongHeaderPacket(self: *Self, data: []u8, src: SocketAddr, io: std.Io) !usize {
            // RFC 9000 §6 + RFC 9368: Version negotiation with compatible version support.
            // Check the version field before full parsing — VN packets (version 0) have
            // a different wire format that parseLongHeader cannot handle.
            if (data.len >= 5) {
                const ver = std.mem.readInt(u32, data[1..5], .big);

                // RFC 9368: Compatible version negotiation.
                // v1 and v2 can negotiate together. Client chooses version by sending with that version.
                // Server must respond with matching version (initial keys are version-specific).
                if (self.hot.state == .idle) {
                    // VN packets (ver=0) must never be processed as regular packets.
                    // RFC 9000 §6.1: A server MUST NOT send VN in response to another VN.
                    if (ver == 0) return data.len;
                    // Check if version is supported (v1 or v2).
                    if (ver != packet.QUIC_VERSION_1 and ver != packet.QUIC_VERSION_2) {
                        // Unsupported version; send Version Negotiation.
                        if (!self.shouldThrottleVersionNeg(ver)) {
                            self.sendVersionNeg(data) catch {};
                        }
                        return data.len;
                    }
                    // RFC 9368: Compatible version negotiation.
                    // For idle connections, respond with our configured version,
                    // not the client's version. The client's version was used to decrypt this Initial
                    // (initial keys are version-specific), but our response uses our configured version.
                    // Version negotiation for idle connections happens in the Initial packet
                    // block below (line ~987), where we set quic_version = ver (client's version).
                    // The quic_version tracks the version being used for the handshake and will
                    // be updated by the TLS layer if compatible version negotiation negotiates a
                    // different version via version_information transport parameter.
                } else {
                    // RFC 9000 §6: Version Negotiation packet (ver=0).
                    // Servers MUST NOT respond to VN packets; clients handle them during handshake.
                    if (ver == 0) {
                        if (!self.config.is_server and self.hot.state == .handshake and !self.vn_handled and
                            // RFC 9000 §6.2: discard VN once any other packet (Retry or
                            // server Initial) has been processed.
                            !self.client_got_retry and !self.peer_initial_scid_set)
                        {
                            self.handleVersionNegotiation(data, io) catch {};
                        }
                        return data.len;
                    }
                    // RFC 9369: During handshake, allow version changes for compatible version negotiation.
                    // Only reject version mismatches after the handshake is complete (connection established).
                    if (self.hot.state == .established and ver != self.quic_version) {
                        return data.len; // Silently drop mismatched version during 1-RTT
                    }
                    // During handshake, reject packets with unsupported versions (not v1 or v2).
                    // This prevents garbage packets with random version bytes from corrupting handshake.
                    if (ver != packet.QUIC_VERSION_1 and ver != packet.QUIC_VERSION_2) {
                        return data.len; // Silently drop unsupported version during handshake
                    }
                }
            }

            // Reject packets larger than MAX_PACKET_SIZE (RFC 9000 compliance).
            if (data.len > MAX_PACKET_SIZE) return error.PacketTooLarge;

            // Read raw header fields (not HP-protected: version, DCID, SCID are in the clear).
            if (data.len < 7) return error.PacketTooShort;
            const ver = std.mem.readInt(u32, data[1..5], .big);
            const raw_dcid_len = data[5];
            if (raw_dcid_len > 20) return data.len; // invalid CID length; silently drop
            if (data.len < 6 + raw_dcid_len) return error.PacketTooShort;
            const raw_dcid = data[6..][0..raw_dcid_len];

            // Packet type bits 5–4 are NOT header-protected (RFC 9001 §5.4.1).
            const raw_pkt_type = packet.longHeaderType(data[0], ver);
            if (self.isRetiredLocalCid(raw_dcid)) return skipLongHeaderPacket(data, raw_dcid_len, raw_pkt_type);

            // RFC 9000 §9: Discard Initial packets in established state.
            // In established state, all Initial packets (even with matching DCID) must be
            // silently dropped. This handles late/retransmitted Initial packets and new
            // connection attempts that happen to use the same server local_cid.
            // Skip just this one packet so coalesced Handshake/1-RTT packets can proceed.
            if (raw_pkt_type == .initial and self.hot.state == .established) {
                return skipLongHeaderPacket(data, raw_dcid_len, raw_pkt_type);
            }

            // For handshake state Initial packets, validate DCID against the client's original
            // DCID stored from the first Initial.  RFC 9000 §7.2: a client MUST NOT change its
            // Destination CID before receiving the server's first Initial packet, so all Initial
            // retransmissions (including those carrying fragmented ClientHello bytes) must carry
            // the same variable-length DCID.  However, once the client receives the server's
            // first Initial, it switches to the server's SCID for all subsequent packets
            // (RFC 9000 §7.2), so the coalesced Initial ACK uses our local_cid.
            // Accept both the original DCID and our own local_cid/alt_local_cid.
            if (raw_pkt_type == .initial and self.hot.state == .handshake and
                self.first_initial_dcid_len > 0)
            {
                const matches_first = std.mem.eql(u8, raw_dcid, self.first_initial_dcid[0..self.first_initial_dcid_len]);
                const matches_local = raw_dcid_len == cid_mod.len and std.mem.eql(u8, raw_dcid[0..cid_mod.len], &self.local_cid.bytes);
                const matches_alt = raw_dcid_len == cid_mod.len and std.mem.eql(u8, raw_dcid[0..cid_mod.len], &self.alt_local_cid.bytes);
                if (!matches_first and !matches_local and !matches_alt) {
                    // Different DCID: skip just this Initial packet (not the entire
                    // datagram) so coalesced Handshake/1-RTT packets can still be processed.
                    return skipLongHeaderPacket(data, raw_dcid_len, raw_pkt_type);
                }
            }

            // On the first Initial, derive initial keys from the client's DCID before HP removal.
            // Keys are required to select the HP key and remove header protection.
            // Always use the client's version for key derivation to decrypt incoming packets.
            //
            // IMPORTANT: We derive keys here (needed for HP removal and decryption) but
            // defer the state transition to .handshake until AFTER decryption succeeds.
            // This prevents corrupted Initial packets from creating zombie connections
            // that block all subsequent valid Initials from the same client address.
            var transitioning_from_idle = false;
            var pending_version_keys: ?crypto.InitialKeys = null;
            defer if (pending_version_keys) |*k| std.crypto.secureZero(u8, std.mem.asBytes(k));
            var pending_token: ?ValidatedToken = null;
            if (raw_pkt_type == .initial and self.hot.state == .idle) {
                transitioning_from_idle = true;
                self.initial_version = ver;
                self.initial_keys = crypto.deriveInitialKeys(raw_dcid, ver);

                // RFC 9369: Native V2 mode support.
                // If configured for V2 and client sent V1, respond with V2.
                // Otherwise echo client's version (RFC 9368 compatible mode).
                self.quic_version = if (self.config.initial_quic_version == packet.QUIC_VERSION_2 and ver == packet.QUIC_VERSION_1)
                    packet.QUIC_VERSION_2
                else
                    ver;
                // NOTE: Do NOT set tls_state.quic_version here. deliverCryptoChunk pushes
                // conn.quic_version into TLS before processCrypto, allowing TLS to upgrade it
                // via version_information. conn.quic_version then adopts TLS's result.
            } else if (raw_pkt_type == .initial and self.hot.state != .idle and ver != self.initial_version) {
                // RFC 9369: Compatible version negotiation — server selected a different version.
                // Re-derive initial keys using the ORIGINAL client DCID (not the server's DCID
                // in this packet). Both endpoints derive initial keys from the client's first
                // Initial DCID; only the version-specific salt changes.
                //
                // These are candidate keys only: the version switch (initial_version,
                // quic_version, initial_keys, TLS quic_version) is committed after the packet
                // decrypts, so a forged Initial with a different version and a junk payload
                // cannot change connection state (#122).
                const odcid = self.first_initial_dcid[0..self.first_initial_dcid_len];
                pending_version_keys = crypto.deriveInitialKeys(odcid, ver);
            }

            // Select the header-protection key for this packet type.
            const hp_keys: crypto.PacketKeys = switch (raw_pkt_type) {
                .initial => if (pending_version_keys) |k|
                    (if (self.config.is_server) k.client else k.server)
                else
                    self.rxInitialKeys(),
                .handshake => self.rxHsKeys() orelse return data.len,
                .zero_rtt => if (self.zero_rtt_keys) |zk| zk else return data.len,
                else => {
                    // Retry packet: client-mode only.
                    if (raw_pkt_type == .retry and !self.config.is_server) {
                        self.handleRetry(data, ver) catch {};
                    }
                    return data.len;
                },
            };

            // Compute offset of the packet-number field; validate buffer has space for HP sample.
            const pn_off = packet.longHeaderPnOffset(data, ver) catch return data.len;
            if (pn_off + 4 + 16 > data.len) return error.PacketTooShort;

            // Remove header protection in-place on the caller's mutable buffer (zero copy).
            _ = crypto.removeHeaderProtection(hp_keys, &data[0], data[pn_off..][0..4], data[pn_off + 4 ..][0..16]);

            // Parse with header protection removed.
            const result = try packet.parseLongHeader(data);

            const hdr = result.header;

            switch (hdr.packet_type) {
                .initial => {
                    // peer_cid, quic_version and initial_keys were set in the pre-HP block above.

                    // Address validation via Retry (RFC 9000 §8.1).
                    // Only on the first Initial (original_dcid == null); retransmitted
                    // Initials after a valid token skip re-validation.
                    if (self.config.validate_addr and self.original_dcid == null) {
                        if (hdr.token.len == 0) {
                            // No token: send Retry and stop processing this datagram.
                            try self.sendRetry(raw_dcid, src, self.current_time_ns, io);
                            return result.consumed;
                        }
                        if (self.validateToken(hdr.token, src, self.current_time_ns)) |tok| {
                            pending_token = tok; // committed once the packet decrypts
                        } else {
                            // RFC 9000 §8.1.3: "A server MUST drop any Initial packet that
                            // does not contain a valid token." Silent drop — do not error.
                            return result.consumed;
                        }
                    }

                    // Decrypt the Initial packet.
                    const keys = hp_keys;
                    const pn = packet.decodePacketNumber(
                        self.hot.rx_pn[0],
                        hdr.packet_number,
                        @as(u8, hdr.pn_len) * 8,
                    );

                    // Replay / duplicate protection (RFC 9000 §13.2).
                    if (self.isPnDuplicate(0, pn)) {
                        return result.consumed;
                    }

                    // AAD = HP-removed header bytes (before payload, per RFC 9001 §5.3).
                    const payload_start = result.consumed - hdr.payload.len;
                    const aad: []const u8 = data[0..payload_start];

                    if (hdr.payload.len < 16) return error.PacketTooShort;
                    if (hdr.payload.len - 16 > MAX_PACKET_SIZE) return error.PacketTooLarge;

                    // In-place decrypt: plaintext overwrites ciphertext in caller's buffer.
                    const pt_len = crypto.decryptPayloadInPlace(keys, pn, aad, data[payload_start..][0..hdr.payload.len]) catch |err| {
                        return err;
                    };
                    // Defense-in-depth: zero plaintext after frame processing (key material in Initial).
                    defer std.crypto.secureZero(u8, data[payload_start..][0..pt_len]);

                    if (pending_token) |tok| {
                        self.original_dcid = tok.raw;
                        self.original_dcid_len = tok.len;
                        // RFC 9000 §7.3: server MUST include retry_source_connection_id in
                        // transport params when a Retry was used.  The post-Retry Initial's
                        // DCID is exactly the SCID we put in the Retry packet.
                        var rs: ConnectionId = .{};
                        const copy_len = @min(raw_dcid_len, cid_mod.len);
                        if (copy_len > 0) @memcpy(rs.bytes[0..copy_len], raw_dcid[0..copy_len]);
                        self.retry_scid = rs;
                    }

                    // Decryption succeeded — commit a pending compatible version switch.
                    if (pending_version_keys) |k| {
                        self.initial_version = ver;
                        self.quic_version = ver;
                        self.initial_keys = k;
                        // Update TLS quic_version BEFORE ServerHello processing so handshake keys
                        // are derived with the correct version-specific labels (e.g., "quicv2 key").
                        switch (self.tls_state) {
                            .client => |*c| c.quic_version = ver,
                            else => {},
                        }
                    }

                    // Decryption succeeded — now commit the idle→handshake transition.
                    // This is deferred from the pre-HP block to prevent corrupted Initials
                    // from creating zombie connections with wrong first_initial_dcid.
                    if (transitioning_from_idle) {
                        self.hot.state = .handshake;
                        // Record the client's address now so the first post-handshake 1-RTT
                        // packet does not trigger a false path migration (RFC 9000 §9).
                        self.peer_addr = src;
                        // Its amplification budget starts with this datagram.
                        if (self.rx.src != null) {
                            self.bytes_unvalidated_recv = self.rx.len;
                            self.bytes_unvalidated_sent = 0;
                        }
                        // Store the DCID for original_destination_connection_id (RFC 9000 §7.3).
                        @memcpy(self.first_initial_dcid[0..raw_dcid_len], raw_dcid);
                        self.first_initial_dcid_len = @intCast(raw_dcid_len);
                        // Set peer_cid and peer_scid from the SCID field (not HP-protected).
                        if (data.len >= 6 + raw_dcid_len + 1) {
                            const raw_scid_len = data[6 + raw_dcid_len];
                            if (raw_scid_len <= 20 and data.len >= 6 + raw_dcid_len + 1 + raw_scid_len) {
                                if (raw_scid_len > 0) @memcpy(self.peer_scid[0..raw_scid_len], data[6 + raw_dcid_len + 1 ..][0..raw_scid_len]);
                                self.peer_scid_len = @intCast(raw_scid_len);
                                const copy_len = @min(raw_scid_len, cid_mod.len);
                                var pc: ConnectionId = .{};
                                if (copy_len > 0) @memcpy(pc.bytes[0..copy_len], data[6 + raw_dcid_len + 1 ..][0..copy_len]);
                                self.peer_cid = pc;
                                self.notePeerInitialScid(data[6 + raw_dcid_len + 1 ..][0..raw_scid_len]);
                            }
                        }
                    }

                    // Client mode: extract server's SCID from first server Initial.
                    // RFC 9000 §7.2: client switches DCID to server's SCID after first Initial.
                    if (!self.config.is_server and !self.peer_initial_scid_set) {
                        if (data.len >= 6 + raw_dcid_len + 1) {
                            const raw_scid_len = data[6 + raw_dcid_len];
                            if (raw_scid_len <= 20 and data.len >= 6 + raw_dcid_len + 1 + raw_scid_len) {
                                if (raw_scid_len > 0) @memcpy(self.peer_scid[0..raw_scid_len], data[6 + raw_dcid_len + 1 ..][0..raw_scid_len]);
                                self.peer_scid_len = @intCast(raw_scid_len);
                                const copy_len = @min(raw_scid_len, cid_mod.len);
                                var pc: ConnectionId = .{};
                                if (copy_len > 0) @memcpy(pc.bytes[0..copy_len], data[6 + raw_dcid_len + 1 ..][0..copy_len]);
                                self.peer_cid = pc;
                                self.notePeerInitialScid(data[6 + raw_dcid_len + 1 ..][0..raw_scid_len]);
                            }
                        }
                        self.peer_addr = src;
                    }

                    self.markPnReceived(0, pn);
                    self.onPacketAccepted(0);
                    self.bytes_recv += result.consumed;
                    self.pkts_recv += 1;

                    // Process frames from in-place decrypted plaintext (zero copy).
                    // Initial packets are not authenticated, so a bad frame in one
                    // does not close the connection (RFC 9000 §10.2.3). A failure of
                    // the TLS handshake does (deliverCryptoChunk).
                    try self.processFrames(data[payload_start..][0..pt_len], 0, io);

                    return result.consumed;
                },
                .handshake => {
                    // Handshake packet: use handshake keys.
                    const keys = self.rxHsKeys() orelse return result.consumed;
                    const pn = packet.decodePacketNumber(
                        self.hot.rx_pn[1],
                        hdr.packet_number,
                        @as(u8, hdr.pn_len) * 8,
                    );
                    // Replay / duplicate protection (RFC 9000 §13.2).
                    if (self.isPnDuplicate(1, pn)) return result.consumed;
                    // AAD = HP-removed header bytes.
                    const payload_start = result.consumed - hdr.payload.len;
                    const aad: []const u8 = data[0..payload_start];
                    if (hdr.payload.len < 16) return error.PacketTooShort;
                    if (hdr.payload.len - 16 > MAX_PACKET_SIZE) return error.PacketTooLarge;

                    const pt_len = crypto.decryptPayloadInPlace(keys, pn, aad, data[payload_start..][0..hdr.payload.len]) catch |err| {
                        self.recordAuthFailure(); // RFC 9001 §6.6 integrity accounting (Handshake)
                        return err;
                    };
                    defer std.crypto.secureZero(u8, data[payload_start..][0..pt_len]);
                    self.markPnReceived(1, pn);
                    self.onPacketAccepted(1);
                    self.validateOnHandshakePacket();
                    self.processFrames(data[payload_start..][0..pt_len], 1, io) catch |err| {
                        // Does nothing if the TLS handshake already closed with its alert.
                        self.close(transportErrorCode(err), false, "") catch {};
                        return err;
                    };
                    return result.consumed;
                },
                .zero_rtt => {
                    // 0-RTT packet: use 0-RTT keys, epoch 2 PN space (RFC 9001 §4.1.4).
                    const zk = self.zero_rtt_keys orelse return result.consumed;
                    const pn = packet.decodePacketNumber(
                        self.hot.rx_pn[2],
                        hdr.packet_number,
                        @as(u8, hdr.pn_len) * 8,
                    );
                    if (self.isPnDuplicate(2, pn)) return result.consumed;
                    const payload_start = result.consumed - hdr.payload.len;
                    const aad: []const u8 = data[0..payload_start];
                    if (hdr.payload.len < 16) return error.PacketTooShort;
                    if (hdr.payload.len - 16 > MAX_PACKET_SIZE) return error.PacketTooLarge;

                    const pt_len = crypto.decryptPayloadInPlace(zk, pn, aad, data[payload_start..][0..hdr.payload.len]) catch {
                        self.recordAuthFailure(); // RFC 9001 §6.6 integrity accounting (0-RTT)
                        return result.consumed; // silent drop on decrypt failure
                    };
                    self.markPnReceived(2, pn);
                    self.onPacketAccepted(2);
                    self.bytes_recv += result.consumed;
                    self.pkts_recv += 1;
                    self.processFramesZeroRtt(data[payload_start..][0..pt_len], io, raw_dcid) catch |err| {
                        self.close(transportErrorCode(err), false, "") catch {};
                    };
                    return result.consumed;
                },
                else => return result.consumed, // ignore retry
            }
        }

        /// RFC 9000 §8.1: a Handshake packet that decrypts shows that the client
        /// received our Initial, so its address is validated. What the limit held
        /// back is queued now.
        fn validateOnHandshakePacket(self: *Self) void {
            if (!self.config.is_server or self.path_validated or self.hot.state != .handshake) return;
            self.path_validated = true;
            self.drainPendingCryptoRetx();
            self.flushPendingHsCrypto();
        }

        /// Returns the bytes we send as our SCID in long-header packets.
        /// RFC 9000 §7.2: server MUST use its own chosen connection ID, not echo the client's DCID.
        pub fn ourScidBytes(self: *const Self) []const u8 {
            return &self.local_cid.bytes;
        }

        // -----------------------------------------------------------------------
        // Packet-number tracking helpers (RFC 9000 §13.2)
        // -----------------------------------------------------------------------

        /// Returns true when `pn` in `epoch` has already been processed.
        /// Uses the 64-slot sliding-window bitmap; any PN more than 63 below the
        /// largest-received is conservatively treated as a duplicate (RFC 9000 §13.2.3).
        pub fn isPnDuplicate(self: *const Self, epoch: u8, pn: u64) bool {
            if (!self.hot.rx_pn_valid[epoch]) return false;
            const largest = self.hot.rx_pn[epoch];
            if (pn > largest) return false; // new packet, larger than anything seen
            const delta = largest - pn;
            if (delta >= 64) return true; // outside window → treat as duplicate
            return (self.rx_pn_bitmap[epoch] >> @as(u6, @intCast(delta))) & 1 == 1;
        }

        /// Record that `pn` in `epoch` was successfully decrypted and processed.
        /// Updates rx_pn[epoch] / rx_pn_valid[epoch] and the bitmap.
        pub fn markPnReceived(self: *Self, epoch: u8, pn: u64) void {
            self.rx_pn_current = pn;
            self.rx_decrypted = true;
            if (!self.hot.rx_pn_valid[epoch]) {
                // First packet in this epoch.
                self.hot.rx_pn[epoch] = pn;
                self.hot.rx_pn_valid[epoch] = true;
                self.rx_pn_bitmap[epoch] = 1; // bit 0 = the largest (only) received PN
                self.rx_pn_unrecorded[epoch] = 0;
                return;
            }
            const largest = self.hot.rx_pn[epoch];
            if (pn > largest) {
                // New largest: left-shift the bitmap to make room, set bit 0.
                const shift = pn - largest;
                self.rx_pn_bitmap[epoch] = if (shift >= 64)
                    1
                else
                    (self.rx_pn_bitmap[epoch] << @as(u6, @intCast(shift))) | 1;
                self.rx_pn_unrecorded[epoch] = if (shift >= 64) 0 else self.rx_pn_unrecorded[epoch] << @as(u6, @intCast(shift));
                self.hot.rx_pn[epoch] = pn;
            } else {
                // Out-of-order fill: mark the specific bit without changing largest.
                const delta = largest - pn;
                if (delta < 64) {
                    self.rx_pn_bitmap[epoch] |= @as(u64, 1) << @as(u6, @intCast(delta));
                }
                // delta >= 64: too old to track; isPnDuplicate already gates this path.
            }
        }

        /// A frame of the current packet was not recorded: do not acknowledge the
        /// packet, so the peer sends the content again (RFC 9000 §13.2.1). The packet
        /// number still counts as received, so a duplicate is not processed.
        fn noteUnrecorded(self: *Self, epoch: u8) void {
            if (!self.hot.rx_pn_valid[epoch]) return;
            const delta = self.hot.rx_pn[epoch] -| self.rx_pn_current;
            if (delta < 64) self.rx_pn_unrecorded[epoch] |= @as(u64, 1) << @intCast(delta);
        }

        /// Build ACK ranges from a received-packet sliding-window bitmap.
        ///
        /// `bitmap` — rx_pn_bitmap[epoch], bit 0 = largest received, bit i = largest−i.
        /// `out`    — output slice of at most 32 AckRange entries.
        ///
        /// Returns the number of entries filled.  The first entry carries the
        /// "First ACK Range" (RFC 9000 §19.3); subsequent entries carry the
        /// (gap, ack_range) pairs for additional blocks.
        ///
        /// Optimized with @ctz() (count trailing zeros) to skip runs of bits in O(#gaps)
        /// instead of O(64) bit-by-bit iterations. Typical ACK frame has 2-4 ranges,
        /// so this optimization reduces instruction count by ~30-50 cycles per ACK.
        pub fn buildAckRangesFromBitmap(bitmap: u64, out: *[32]frame.AckRange) usize {
            if (bitmap == 0) {
                // No packets received; output zero-length first ACK range.
                out[0] = .{ .gap = 0, .ack_range = 0 };
                return 1;
            }

            // FIRST RUN: Count leading 1s using @ctz(~bitmap).
            // @ctz(~bitmap) returns the position of the first 0 bit = length of the run.
            // Note: @ctz(u64) returns u7 (values 0-64), so cast to smaller type once validated.
            const first_run_raw: u7 = @ctz(~bitmap);
            const first_run: u62 = @as(u62, @intCast(first_run_raw));
            out[0] = .{ .gap = 0, .ack_range = if (first_run > 0) first_run - 1 else 0 };

            // If all bits are 1s (first_run == 64), we're done.
            if (first_run >= 64) return 1;

            var count: usize = 1;
            var remaining = bitmap >> @as(u6, @intCast(first_run)); // Skip the first run; bit position is now implicit.
            var bit: u62 = first_run;

            // SUBSEQUENT RUNS: alternately count 0s (gaps) and 1s (ack blocks).
            while (bit < 64 and count < 32 and remaining > 0) {
                // Count leading 0s: @ctz(remaining) = position of first 1.
                const gap_raw: u7 = @ctz(remaining);
                const gap: u62 = @as(u62, @intCast(gap_raw));

                // If the gap spans to the end of the 64-bit window, we're done.
                if (gap + bit >= 64) break;

                remaining >>= @as(u6, @intCast(gap));
                bit += gap;

                // Now remaining starts with a 1. Count the run of 1s.
                const run_raw: u7 = @ctz(~remaining);
                const run: u62 = @as(u62, @intCast(run_raw));
                if (run == 0) break; // Shouldn't happen, but safeguard.

                // RFC 9000 §19.3.1: Gap field encodes as (unacked_packets - 1).
                // @ctz counts leading 0s = number of unacked packets, so subtract 1.
                const gap_value: u62 = if (gap > 0) gap - 1 else 0;
                out[count] = .{ .gap = gap_value, .ack_range = run - 1 };
                count += 1;

                remaining >>= @as(u6, @intCast(run));
                bit += run;
            }

            return count;
        }

        pub fn processShortHeaderPacket(self: *Self, data: []u8, io: ?std.Io) !usize {
            // RFC 9001 §4.1.2: the server's handshake is confirmed only once it has
            // received and verified the client Finished. A 1-RTT packet arriving
            // first does not confirm it (and is not even authenticated at this
            // point), so it must not complete the handshake: doing so queued
            // HANDSHAKE_DONE before the client Finished (#127). Such packets are
            // dropped; the client retransmits them.
            if (self.app_keys == null) return 0;

            // Reject packets larger than MAX_PACKET_SIZE (RFC 9000 compliance).
            if (data.len > MAX_PACKET_SIZE) return 0;

            // All locally issued CIDs have the same length.
            const our_scid_len: usize = cid_mod.len;
            if (data.len > our_scid_len and self.isRetiredLocalCid(data[1..][0..our_scid_len])) return data.len;

            // Remove header protection in-place on the caller's buffer (zero copy).
            const pn_off = packet.shortHeaderPnOffset(our_scid_len);
            if (pn_off + 4 + 16 > data.len) {
                return 0;
            }
            _ = crypto.removeHeaderProtection(self.rxAppKeys().?, &data[0], data[pn_off..][0..4], data[pn_off + 4 ..][0..16]);

            const result = try packet.parseShortHeader(data, our_scid_len);
            const hdr = result.header;
            const pn = packet.decodePacketNumber(
                self.hot.rx_pn[2],
                hdr.packet_number,
                @as(u8, hdr.pn_len) * 8,
            );
            // Replay / duplicate protection (RFC 9000 §13.2). A stateless reset is
            // random bytes, so its "packet number" decodes to an arbitrary value that
            // is often one we already received. RFC 9000 §10.3.1 requires checking
            // the reset token for a packet marked as a duplicate too, or about half
            // of all resets are silently dropped (#131).
            if (self.isPnDuplicate(2, pn)) {
                if (data.len >= 21 and self.checkStatelessResetToken(data[data.len - 16 ..][0..16])) {
                    self.endConnection(.closed);
                    self.events.push(.{ .connection_closed = .{ .error_code = 0, .is_app = false } });
                    std.log.scoped(.quic).info("[SRST] stateless reset received", .{});
                    return data.len;
                }
                return result.consumed;
            }
            const payload_start = result.consumed - hdr.payload.len;
            const payload_len = hdr.payload.len;
            // AAD = HP-removed header bytes (per RFC 9001 §5.3).
            const aad: []const u8 = data[0..payload_start];
            if (payload_len < 16) return result.consumed;
            const pt_len = payload_len - 16;
            if (pt_len > MAX_PACKET_SIZE) return result.consumed;

            // Save potential stateless reset token BEFORE in-place decrypt
            // (decrypt overwrites the buffer even on auth failure).
            var saved_tail: [16]u8 = undefined;
            if (data.len >= 21) @memcpy(&saved_tail, data[data.len - 16 ..][0..16]);

            // Mutable payload region for in-place decrypt.
            const payload = data[payload_start..][0..payload_len];

            // Key phase handling (RFC 9001 §6): different phase bit indicates key update.
            if (hdr.key_phase != self.current_key_phase) {
                // decryptCached overwrites payload even on auth failure, so save the
                // ciphertext now; restore before each subsequent attempt.
                var ct_save: [MAX_PACKET_SIZE]u8 = undefined;
                @memcpy(ct_save[0..payload.len], payload);

                // Attempt 1: next-gen keys — peer initiated a key update.
                var decrypted_with_next = false;
                if (self.rxNextAppKeys()) |rx_next| {
                    const ctx = self.cached_next_keys orelse crypto_simd.CachedKeyCtx.init(rx_next);
                    const nonce = crypto.buildNonce(rx_next.iv, pn);
                    if (crypto_simd.decryptCached(ctx, nonce, aad, payload)) |_| {
                        decrypted_with_next = true;
                    } else |_| {
                        @memcpy(payload, ct_save[0..payload.len]); // restore for next try
                    }
                }
                if (decrypted_with_next) {
                    self.rotateKeys();
                    self.key_update_pending = false;
                } else {
                    // Attempt 2: current keys — reordering during peer-initiated transition.
                    const rx_keys = self.rxAppKeys().?;
                    const ctx = self.cached_app_keys orelse crypto_simd.CachedKeyCtx.init(rx_keys);
                    const nonce = crypto.buildNonce(rx_keys.iv, pn);
                    const cur_ok = if (crypto_simd.decryptCached(ctx, nonce, aad, payload)) |_| blk: {
                        break :blk true;
                    } else |_| blk: {
                        @memcpy(payload, ct_save[0..payload.len]); // restore for next try
                        break :blk false;
                    };
                    if (!cur_ok) {
                        // Attempt 3: old keys — in-flight from before our own key update
                        // (RFC 9001 §6.1: retain old read keys during the transition window).
                        var old_ok = false;
                        if (self.rxOldAppKeys()) |rx_old| {
                            const old_ctx = crypto_simd.CachedKeyCtx.init(rx_old);
                            const old_nonce = crypto.buildNonce(rx_old.iv, pn);
                            if (crypto_simd.decryptCached(old_ctx, old_nonce, aad, payload)) |_| {
                                old_ok = true;
                            } else |_| {}
                        }
                        if (!old_ok) {
                            if (data.len >= 21 and self.checkStatelessResetToken(&saved_tail)) {
                                self.endConnection(.closed);
                                self.events.push(.{ .connection_closed = .{ .error_code = 0, .is_app = false } });
                                std.log.scoped(.quic).info("[SRST] stateless reset received", .{});
                            } else {
                                self.recordAuthFailure(); // RFC 9001 §6.6 integrity accounting (1-RTT)
                            }
                            return data.len;
                        }
                    }
                }
            } else {
                // Same phase — HOT PATH. Cached key schedule, no branch on cipher suite.
                const rx_keys = self.rxAppKeys().?;
                const ctx = self.cached_app_keys orelse crypto_simd.CachedKeyCtx.init(rx_keys);
                const nonce = crypto.buildNonce(rx_keys.iv, pn);
                _ = crypto_simd.decryptCached(ctx, nonce, aad, payload) catch {
                    if (data.len >= 21 and self.checkStatelessResetToken(&saved_tail)) {
                        self.endConnection(.closed);
                        self.events.push(.{ .connection_closed = .{ .error_code = 0, .is_app = false } });
                        std.log.scoped(.quic).info("[SRST] stateless reset received", .{});
                    } else {
                        self.recordAuthFailure(); // RFC 9001 §6.6 integrity accounting (1-RTT)
                    }
                    return data.len;
                };
                self.key_update_pending = false;
                // Peer is now in the same phase — discard old keys retained for the
                // transition window (RFC 9001 §6.1: no longer needed).
                if (self.old_app_keys) |*old| {
                    std.crypto.secureZero(u8, @as(*volatile [@sizeOf(tls.AppKeys)]u8, @ptrCast(old)));
                    self.old_app_keys = null;
                }
            }

            // Record packet reception AFTER successful decryption AND key rotation
            self.markPnReceived(2, pn);
            self.onPacketAccepted(2);
            self.bytes_recv += data.len;
            self.pkts_recv += 1;
            // Before the frames are processed, so that replies to them count towards
            // the new address.
            if ((self.largest_nonprobing_pn == null or pn > self.largest_nonprobing_pn.?) and
                !isProbing(data[payload_start..][0..pt_len]))
            {
                self.largest_nonprobing_pn = pn;
                self.updatePeerAddr(io);
            }
            // Process frames from in-place decrypted plaintext (zero copy).
            self.processFramesInner(data[payload_start..][0..pt_len], 2, io, false, data[1..][0..our_scid_len]) catch |err| {
                self.close(transportErrorCode(err), false, "") catch {};
            };
            return data.len;
        }

        /// A packet was decrypted and is not a duplicate: restart the idle timer
        /// (RFC 9000 §10.1) and count its ECN codepoint in its own packet number
        /// space (RFC 9000 §13.4.1).
        fn onPacketAccepted(self: *Self, epoch: u8) void {
            if (self.rx.src == null) return;
            if (self.idle_timeout_i64 > 0) {
                self.idle_deadline_ns = self.idleDeadlineFrom(self.current_time_ns);
                // The next ack-eliciting send may extend the deadline once more.
                self.idle_sent_ae = false;
            }
            // 0=not-ECT, 1=ECT(1), 2=ECT(0), 3=CE
            switch (self.rx.ecn_bits) {
                2 => self.ecn_ect0_recv[epoch] +|= 1,
                3 => self.ecn_ce_recv[epoch] +|= 1,
                else => {},
            }
        }

        /// RFC 9000 §10.3: check if the last 16 bytes of a received packet match any
        /// known peer stateless reset token.  Called after decryption failure to detect
        /// an incoming stateless reset.  Returns true if the connection should close.
        pub fn checkStatelessReset(self: *Self, raw_packet: []const u8) bool {
            // RFC 9000 §10.3: a stateless reset is at least 21 bytes
            // (1 fixed-bit header + 4 bytes min body + 16-byte token).
            if (raw_packet.len < 21) return false;
            return self.checkStatelessResetToken(raw_packet[raw_packet.len - 16 ..][0..16]);
        }

        /// Derive a stateless reset token for `cid_bytes` using config.reset_key.
        /// Returns null when reset_key is not configured.
        /// Used by the server to generate a stateless reset for an unknown CID.
        pub fn deriveResetToken(self: *const Self, cid_bytes: []const u8) ?[16]u8 {
            const key = self.config.reset_key orelse return null;
            var hmac_out: [std.crypto.auth.hmac.sha2.HmacSha256.mac_length]u8 = undefined;
            std.crypto.auth.hmac.sha2.HmacSha256.create(&hmac_out, cid_bytes, &key);
            return hmac_out[0..16].*;
        }

        /// Check a pre-saved 16-byte token against known peer stateless reset tokens.
        /// Used by in-place decrypt path where the original packet tail may be
        /// overwritten by AEAD — caller saves the token before decryption.
        fn checkStatelessResetToken(self: *Self, token: *const [16]u8) bool {
            for (&self.peer_cid_table) |*entry| {
                if (!entry.valid or !entry.used) continue;
                if (entry.reset_token) |expected| {
                    if (std.crypto.timing_safe.eql([16]u8, expected, token.*)) return true;
                }
            }
            return false;
        }

        /// Returns true when `f` is permitted inside a packet in the given epoch.
        /// RFC 9000 §12.4 Table 3:
        ///   epoch 0 (Initial) and epoch 1 (Handshake) allow only:
        ///     PADDING, PING, ACK, CRYPTO, CONNECTION_CLOSE (transport, 0x1c).
        ///   epoch 2 (1-RTT) allows all frame types.
        ///   0-RTT (is_zero_rtt=true): PADDING, PING, STREAM, CONNECTION_CLOSE (0x1c),
        ///     RESET_STREAM, STOP_SENDING, MAX_DATA, MAX_STREAM_DATA, MAX_STREAMS,
        ///     DATA_BLOCKED, STREAM_DATA_BLOCKED, STREAMS_BLOCKED, NEW_CONNECTION_ID.
        ///     Prohibited: ACK, CRYPTO, HANDSHAKE_DONE, NEW_TOKEN (RFC 9000 Table 3).
        ///
        /// RFC 9000 Table 3 column notation: I=Initial H=Handshake 0=0-RTT 1=1-RTT
        ///   CONNECTION_CLOSE (0x1c): IH01 — all epochs
        ///   CONNECTION_CLOSE (0x1d) / APPLICATION_CLOSE: __01 — 1-RTT only
        pub fn isFrameAllowedInEpoch(f: frame.Frame, epoch: u8, is_zero_rtt: bool) bool {
            if (is_zero_rtt) {
                // RFC 9000 Table 3: 0-RTT prohibits ACK, CRYPTO, HANDSHAKE_DONE, NEW_TOKEN.
                return switch (f) {
                    .ack, .crypto, .handshake_done, .new_token => false,
                    .connection_close => |cc| !cc.is_app, // only transport close (0x1c)
                    .padding,
                    .ping,
                    .stream,
                    .reset_stream,
                    .stop_sending,
                    .max_data,
                    .max_stream_data,
                    .max_streams_bidi,
                    .max_streams_uni,
                    .data_blocked,
                    .stream_data_blocked,
                    .streams_blocked_bidi,
                    .streams_blocked_uni,
                    .new_connection_id,
                    .retire_connection_id,
                    .path_challenge,
                    .path_response,
                    => true,
                };
            }
            return switch (f) {
                .padding, .ping, .ack, .crypto => true,
                // RFC 9000 Table 3: transport close (0x1c) is IH01; app close (0x1d) is __01.
                .connection_close => |cc| !cc.is_app or epoch == 2,
                else => epoch == 2,
            };
        }

        pub fn processFrames(self: *Self, plaintext: []const u8, epoch: u8, io: ?std.Io) !void {
            return self.processFramesInner(plaintext, epoch, io, false, &self.local_cid.bytes);
        }

        fn processFramesZeroRtt(self: *Self, plaintext: []const u8, io: ?std.Io, dcid: []const u8) !void {
            return self.processFramesInner(plaintext, 2, io, true, dcid);
        }

        fn processFramesInner(self: *Self, plaintext: []const u8, epoch: u8, io: ?std.Io, is_zero_rtt: bool, dcid: []const u8) !void {
            var pos: usize = 0;
            // A frame can end the connection. The ones behind it in the packet are
            // ignored: a HANDSHAKE_DONE or the last CRYPTO would establish it again.
            while (pos < plaintext.len and !self.isClosed()) {
                // RFC 9000 §12.4: a malformed frame MUST trigger FRAME_ENCODING_ERROR.
                const fr = frame.parseFrame(plaintext[pos..]) catch {
                    return error.FrameEncodingError;
                };
                pos += fr.consumed;

                // RFC 9000 §12.4: reject frames not permitted in this epoch.
                if (!isFrameAllowedInEpoch(fr.frame, epoch, is_zero_rtt)) return error.ProtocolViolation;

                // RFC 9000 §19.19: all frames except PADDING and ACK are ack-eliciting.
                const is_ack_eliciting = switch (fr.frame) {
                    .padding, .ack => false,
                    else => true,
                };
                if (is_ack_eliciting) {
                    self.pending_ack[epoch] = true;
                }

                switch (fr.frame) {
                    .padding => {},
                    .ack => |a| try self.processAck(a, epoch),
                    .crypto => |c| {
                        if (io) |real_io| {
                            try self.processCryptoFrame(c, epoch, real_io);
                        } else self.noteUnrecorded(epoch);
                    },
                    .stream => |s| self.processStreamFrame(s) catch |err| switch (err) {
                        error.BufferFull => self.noteUnrecorded(epoch),
                        else => return err,
                    },
                    .max_data => |v| self.conn_flow.updateSendMax(v),
                    .max_stream_data => |f| {
                        if (!try self.recordNamedStream(f.stream_id, .our_data, epoch)) continue;
                        if (self.streams.get(f.stream_id)) |st| {
                            // RFC 9000 §4.2: flow control limits are monotonically increasing.
                            const new_max: u64 = f.max_data;
                            if (new_max > st.send_max) st.send_max = new_max;
                        }
                    },
                    .handshake_done => {
                        // RFC 9000 §19.20: HANDSHAKE_DONE is only sent by the server.
                        // A server-role endpoint must never receive it.
                        if (self.config.is_server) return error.ProtocolViolation;
                        // Client may already be in .established from TLS completion;
                        // only push .connected if not already established.
                        if (self.hot.state != .established) {
                            self.hot.state = .established;
                            self.events.push(.connected);
                        }
                        self.confirmHandshake();
                    },
                    .connection_close => |cc| {
                        if (self.hot.state != .closing and
                            self.hot.state != .draining and
                            self.hot.state != .closed)
                        {
                            self.endConnection(.draining);
                            self.events.push(.{ .connection_closed = .{
                                .error_code = cc.error_code,
                                .is_app = cc.is_app,
                            } });
                        }
                    },
                    .reset_stream => |rs| {
                        if (!try self.recordNamedStream(rs.stream_id, .peer_data, epoch)) continue;
                        if (self.streams.get(rs.stream_id)) |st| {
                            // RFC 9000 §4.5: bytes promised by the sender (up to final_size)
                            // must be charged against the connection-level flow control window
                            // even if they were never received.  STREAM frames already charged
                            // processStreamFrame via highest_recv_offset; only charge the delta
                            // from the highest offset we've seen to the stream's final_size.
                            const prev_hwm = st.highest_recv_offset;
                            try st.onResetReceived(rs.error_code, rs.final_size);
                            const final: u64 = rs.final_size;
                            if (final > prev_hwm) {
                                if (!self.conn_flow.canReceive(final - prev_hwm)) return error.FlowControlViolation;
                                self.chargeReceived(final - prev_hwm);
                                st.highest_recv_offset = final; // charge a repeated frame once
                            }
                            self.closeIfDone(st);
                        }
                        self.events.push(.{ .stream_reset = .{
                            .stream_id = rs.stream_id,
                            .error_code = rs.error_code,
                        } });
                    },
                    .stop_sending => |ss| {
                        if (!try self.recordNamedStream(ss.stream_id, .our_data, epoch)) continue;
                        if (self.streams.get(ss.stream_id)) |st| {
                            if (!st.send_reset) self.pending_reset_count +|= 1;
                            st.onStopSendingReceived(ss.error_code);
                        }
                        self.events.push(.{ .stop_sending = .{
                            .stream_id = ss.stream_id,
                            .error_code = ss.error_code,
                        } });
                    },
                    .path_challenge => |pc| try self.answerPathChallenge(pc.data),
                    .path_response => |pr| {
                        // A response that matches no challenge is ignored (RFC 9000 §8.2.3).
                        self.onPathResponse(pr.data);
                    },
                    .max_streams_bidi => |v| {
                        if (v > self.peer_max_streams_bidi) self.peer_max_streams_bidi = v;
                    },
                    .max_streams_uni => |v| {
                        if (v > self.peer_max_streams_uni) self.peer_max_streams_uni = v;
                    },
                    .new_connection_id => |ncid| try self.applyNewConnectionId(ncid),
                    .retire_connection_id => |seq| try self.processRetireConnectionId(seq, dcid),
                    // RFC 9000 §4.1: when the peer signals it is blocked on flow
                    // control, respond with updated credits on the next tick().
                    .data_blocked => self.pending_max_data = true,
                    .stream_data_blocked => |sdb| {
                        if (!try self.recordNamedStream(sdb.stream_id, .peer_data, epoch)) continue;
                        if (self.streams.get(sdb.stream_id)) |st| {
                            // Reset watermark so flushPendingMaxStreamData() sends
                            // a fresh MAX_STREAM_DATA frame on the next tick().
                            st.last_sent_max_stream_data = 0;
                        }
                    },
                    else => {},
                }
            }
            // The answers to all STOP_SENDING frames of the packet.
            if (self.pending_reset_count > 0) self.flushPendingResets() catch {};
        }

        pub fn processCryptoFrame(self: *Self, f: frame.CryptoFrame, epoch: u8, io: std.Io) !void {
            // RFC 9000 §19.6: validate CRYPTO frame offset to prevent TLS corruption.
            const expected = self.crypto_recv_offset[epoch];
            const end = @as(u64, f.offset) + @as(u64, f.data.len);

            // Pure duplicate: already processed all bytes in this frame → skip.
            if (end <= expected) return;

            // Out-of-order: stage for later delivery when its predecessor arrives.
            if (@as(u64, f.offset) > expected) {
                try self.stageCryptoFrag(epoch, @as(u64, f.offset), f.data);
                return;
            }

            // Partial overlap: trim leading bytes already delivered.
            const trim = expected - @as(u64, f.offset);
            const effective_data = f.data[trim..];

            // In-order delivery: feed to TLS, then drain any buffered staging.
            try self.deliverCryptoChunk(epoch, effective_data, io);
            try self.drainStagedCrypto(epoch, io);
        }

        /// Buffer a CRYPTO fragment that arrived out of order. At most
        /// CRYPTO_STAGE_DEPTH fragments and 16 KiB are kept per epoch; the packet of
        /// a fragment that does not fit is not acknowledged.
        pub fn stageCryptoFrag(self: *Self, epoch: u8, offset: u64, data: []const u8) !void {
            const count = self.crypto_staged_count[epoch];
            for (self.crypto_staged[epoch][0..count]) |*frag| {
                if (frag.offset <= offset and offset + data.len <= frag.offset + frag.len) return; // already kept
            }
            const CRYPTO_STAGED_BYTES_LIMIT = 16_384;
            if (count >= CRYPTO_STAGE_DEPTH or data.len > CRYPTO_STAGE_FRAG or
                self.crypto_staged_bytes[epoch] + data.len > CRYPTO_STAGED_BYTES_LIMIT)
                return self.noteUnrecorded(epoch);

            const copy_len: u16 = @intCast(data.len);
            self.crypto_staged[epoch][count] = .{
                .offset = offset,
                .len = copy_len,
            };
            @memcpy(self.crypto_staged[epoch][count].data[0..copy_len], data[0..copy_len]);
            self.crypto_staged_count[epoch] = count + 1;

            self.crypto_staged_bytes[epoch] +|= copy_len;
        }

        /// Drain staged fragments that are now deliverable (in-order).
        fn drainStagedCrypto(self: *Self, epoch: u8, io: std.Io) !void {
            while (true) {
                const expected = self.crypto_recv_offset[epoch];
                // Fragments that were delivered by other frames free their place.
                var kept: u8 = 0;
                for (0..self.crypto_staged_count[epoch]) |i| {
                    const frag = &self.crypto_staged[epoch][i];
                    if (frag.offset + frag.len <= expected) {
                        self.crypto_staged_bytes[epoch] -|= frag.len;
                        continue;
                    }
                    if (kept != i) self.crypto_staged[epoch][kept] = frag.*;
                    kept += 1;
                }
                self.crypto_staged_count[epoch] = kept;
                const count = kept;
                // Find a staged fragment that overlaps or starts at expected.
                var found: usize = count;
                for (0..count) |i| {
                    const frag = &self.crypto_staged[epoch][i];
                    const frag_end = frag.offset + frag.len;
                    if (frag_end > expected and frag.offset <= expected) {
                        found = i;
                        break;
                    }
                }
                if (found == count) break;

                const frag = self.crypto_staged[epoch][found];
                // Remove from staging array.
                if (found < count - 1) {
                    std.mem.copyForwards(
                        CryptoStagedFrag,
                        self.crypto_staged[epoch][found .. count - 1],
                        self.crypto_staged[epoch][found + 1 .. count],
                    );
                }
                self.crypto_staged_count[epoch] = count - 1;

                // Decrement byte counter for drained fragment
                self.crypto_staged_bytes[epoch] -|= frag.len;

                // Trim leading overlap and deliver.
                const t: u64 = if (frag.offset < expected) expected - frag.offset else 0;
                const d = frag.data[@intCast(t)..frag.len];
                if (d.len > 0) try self.deliverCryptoChunk(epoch, d, io);
            }
        }

        /// Feed one contiguous in-order chunk to the TLS state machine and handle its output.
        fn deliverCryptoChunk(self: *Self, epoch: u8, data: []const u8, io: std.Io) !void {
            self.crypto_recv_offset[epoch] += data.len;

            // Server-specific: configure transport parameters before processing ClientHello.
            switch (self.tls_state) {
                .server => |*s| {
                    if (s.state == .wait_client_hello) {
                        var our_params = transport_params.TransportParams{
                            .max_idle_timeout_ms = advertisedIdleTimeoutMs(self.config.idle_timeout_ns),
                            .active_connection_id_limit = PEER_CID_LIMIT,
                            .initial_max_streams_bidi = self.local_max_streams_bidi,
                            .initial_max_streams_uni = self.local_max_streams_uni,
                            .initial_max_stream_data_bidi_local = streamRecvWindow(&self.config),
                            .initial_max_stream_data_bidi_remote = streamRecvWindow(&self.config),
                            .initial_max_stream_data_uni = streamRecvWindow(&self.config),
                            .initial_max_data = @min(self.conn_flow.recv_max, @as(u64, std.math.maxInt(u62))),
                        };
                        // initial_source_connection_id MUST equal the SCID we sent in our Initial packet
                        // (RFC 9000 §7.3). Our wire SCID is ourScidBytes() = local_cid.bytes.
                        const scid_bytes = self.ourScidBytes();
                        var isci: [20]u8 = @as([20]u8, @splat(0));
                        @memcpy(isci[0..scid_bytes.len], scid_bytes);
                        our_params.initial_source_connection_id = isci;
                        our_params.initial_source_connection_id_len = @intCast(scid_bytes.len);
                        if (self.original_dcid) |dcid| {
                            our_params.original_destination_connection_id = dcid;
                            our_params.original_destination_connection_id_len = self.original_dcid_len;
                            if (self.retry_scid) |scid| {
                                var rs: [20]u8 = @as([20]u8, @splat(0));
                                @memcpy(rs[0..scid.bytes.len], &scid.bytes);
                                our_params.retry_source_connection_id = rs;
                                our_params.retry_source_connection_id_len = scid.bytes.len;
                            }
                        } else if (self.first_initial_dcid_len > 0) {
                            our_params.original_destination_connection_id = self.first_initial_dcid;
                            our_params.original_destination_connection_id_len = self.first_initial_dcid_len;
                        }

                        // RFC 9369: version_information - advertise supported versions
                        if (self.config.initial_quic_version == packet.QUIC_VERSION_2) {
                            var vi: [20]u8 = undefined;
                            std.mem.writeInt(u32, vi[0..4], packet.QUIC_VERSION_2, .big);
                            std.mem.writeInt(u32, vi[4..8], packet.QUIC_VERSION_1, .big);
                            our_params.version_information = vi;
                            our_params.version_information_len = 8;
                        } else {
                            our_params.version_information = null;
                        }

                        // RFC 9000 §18.2 (0x02): advertise stateless_reset_token for the
                        // initial connection ID when using deterministic token derivation.
                        // The client stores this so it can detect a stateless reset later.
                        if (self.config.reset_key) |key| {
                            var tok: [16]u8 = undefined;
                            var hmac_out: [std.crypto.auth.hmac.sha2.HmacSha256.mac_length]u8 = undefined;
                            std.crypto.auth.hmac.sha2.HmacSha256.create(&hmac_out, &self.local_cid.bytes, &key);
                            @memcpy(&tok, hmac_out[0..16]);
                            our_params.stateless_reset_token = tok;
                        }

                        // RFC 9000 §18.2.3: advertise preferred_address if configured.
                        if (self.config.preferred_addr_ipv4) |ipv4| {
                            var pa_cid: [20]u8 = @as([20]u8, @splat(0));
                            const pa_cid_len = self.alt_local_cid.bytes.len;
                            @memcpy(pa_cid[0..pa_cid_len], &self.alt_local_cid.bytes);
                            self.alt_local_cid_issued = true;
                            our_params.preferred_address = transport_params.PreferredAddress{
                                .ipv4_addr = ipv4,
                                .ipv4_port = self.config.preferred_addr_ipv4_port,
                                .ipv6_addr = self.config.preferred_addr_ipv6,
                                .ipv6_port = self.config.preferred_addr_ipv6_port,
                                .cid = pa_cid,
                                .cid_len = @intCast(pa_cid_len),
                                .reset_token = self.alt_local_reset_token,
                            };
                        }

                        s.our_transport_params = our_params;
                        // Push client's Initial version into TLS as baseline BEFORE processing ClientHello.
                        // TLS may upgrade it to server_configured_version via version_information (RFC 9369).
                        s.quic_version = self.quic_version;
                        s.current_time_ns = self.current_time_ns;
                    }
                },
                .client => |*c| {
                    // Push connection's QUIC version into TLS so key derivation uses it.
                    // The TLS client defaults to V1; for V2 handshakes we must set it
                    // before processCrypto derives handshake keys from ServerHello.
                    c.quic_version = self.quic_version;
                    c.current_time_ns = self.current_time_ns;
                },
            }

            var out_buf: [32768]u8 = undefined;
            const out_len = self.tls_state.processCrypto(data, &out_buf, io) catch |err| {
                self.abortHandshake(err);
                return err;
            };

            // RFC 9000 §7.3 / §18.2: authenticate the handshake connection IDs carried
            // in the peer's transport parameters before acting on its flight —
            // the server before sending ServerHello, the client before sending its
            // Finished and entering 1-RTT.
            if (!self.peer_tp_validated and self.peerTransportParamsReady()) {
                self.validatePeerTransportParams() catch |err| {
                    self.abortHandshake(err);
                    return err;
                };
                self.peer_tp_validated = true;
                const params = self.tls_state.peerTransportParams();
                self.applyPeerSendLimits(params);
                self.applyPeerIdleTimeout(params.max_idle_timeout_ms);
            }

            // Derive Handshake keys once. After confirmation they were discarded
            // on purpose; post-handshake CRYPTO (e.g. a NewSessionTicket) must not
            // bring them (or 0-RTT acceptance) back.
            if (self.hs_keys == null and !self.handshake_confirmed and !self.tls_state.isInitial()) {
                // Adopt whatever version TLS negotiated (V1 unchanged, or V2 if version_info matched).
                self.quic_version = self.tls_state.getQuicVersion();
                self.hs_keys = self.tls_state.handshakeKeys();

                // Server-only: if TLS accepted 0-RTT, derive 0-RTT decryption keys.
                switch (self.tls_state) {
                    .server => |*s| {
                        if (s.accept_early_data) {
                            self.zero_rtt_keys = crypto.derivePacketKeysWithSuite(
                                s.client_early_traffic_secret,
                                self.quic_version,
                                s.negotiated_cipher,
                            );
                            self.accepting_early_data = true;
                        }
                    },
                    .client => {},
                }
            }

            if (out_len > 0) {
                try self.queueTlsOutput(out_buf[0..out_len]);
            }

            if (self.tls_state.isComplete()) {
                try self.completeHandshake();
            }
        }

        /// Record the SCID of the first Initial received from the peer; the peer's
        /// initial_source_connection_id must equal it (RFC 9000 §7.3).
        fn notePeerInitialScid(self: *Self, scid: []const u8) void {
            if (self.peer_initial_scid_set) return;
            @memcpy(self.peer_initial_scid[0..scid.len], scid);
            self.peer_initial_scid_len = @intCast(scid.len);
            self.peer_initial_scid_set = true;
            // An empty ID is kept too: it can carry a stateless reset token.
            self.peer_cid_table[0] = .{
                .cid = PeerCid.init(scid),
                .seq = 0,
                .valid = true,
            };
        }

        /// True once the TLS state machine has decoded the peer's transport
        /// parameters (server: ClientHello processed; client: handshake complete,
        /// i.e. EncryptedExtensions through Finished have been processed).
        fn peerTransportParamsReady(self: *const Self) bool {
            return switch (self.tls_state) {
                .server => |*s| s.state != .wait_client_hello,
                .client => |*c| c.state == .established,
            };
        }

        /// RFC 9000 §7.3: check the connection IDs the peer put in its transport
        /// parameters against the ones actually seen on the wire. Any mismatch or
        /// absence is TRANSPORT_PARAMETER_ERROR. (Server-only parameters sent by a
        /// client are rejected in TlsServer, §18.2.)
        pub fn validatePeerTransportParams(self: *const Self) error{TransportParameterError}!void {
            const p = self.tls_state.peerTransportParams();
            // Both endpoints: initial_source_connection_id must be present and equal
            // the SCID of the peer's first Initial packet.
            if (!self.peer_initial_scid_set or
                !transport_params.cidEquals(p.initial_source_connection_id, p.initial_source_connection_id_len, self.peer_initial_scid[0..self.peer_initial_scid_len]))
            {
                return error.TransportParameterError;
            }
            if (self.config.is_server) return;

            // Client: original_destination_connection_id must equal the DCID of our
            // first Initial (even after a Retry).
            if (!transport_params.cidEquals(p.original_destination_connection_id, p.original_destination_connection_id_len, self.client_odcid[0..self.client_odcid_len])) {
                return error.TransportParameterError;
            }
            // Client: retry_source_connection_id must equal the Retry's SCID, and must
            // be absent when no Retry was received.
            if (self.client_got_retry) {
                if (!transport_params.cidEquals(p.retry_source_connection_id, p.retry_source_connection_id_len, self.client_retry_scid[0..self.client_retry_scid_len])) {
                    return error.TransportParameterError;
                }
            } else if (p.retry_source_connection_id != null) {
                return error.TransportParameterError;
            }
            // RFC 9000 §18.2: neither the server's own ID nor the preferred_address ID
            // may be empty, and the latter is a new ID (sequence 1).
            if (p.preferred_address) |preferred| {
                const scid = self.peer_initial_scid[0..self.peer_initial_scid_len];
                const cid = preferred.cid[0..preferred.cid_len];
                if (scid.len == 0 or cid.len == 0 or std.mem.eql(u8, scid, cid)) return error.TransportParameterError;
            }
        }

        /// The QUIC error code of an error with a code of its own: a transport code
        /// (RFC 9000 §20.1), or CRYPTO_ERROR 0x0100 + TLS alert (RFC 9001 §4.8).
        fn knownErrorCode(err: anyerror) ?u62 {
            const alert: u8 = switch (err) {
                // Local limits and resources.
                error.OutOfMemory,
                error.MmapFailed,
                error.TooManyStreams,
                error.SendQueueFull,
                error.SentTableFull,
                error.PacketTooLarge,
                => return 0x01, // INTERNAL_ERROR
                error.FlowControlViolation => return 0x03, // FLOW_CONTROL_ERROR
                error.StreamLimitError => return 0x04, // STREAM_LIMIT_ERROR
                error.StreamStateError => return 0x05, // STREAM_STATE_ERROR
                error.FinalSizeError => return 0x06, // FINAL_SIZE_ERROR
                // FRAME_ENCODING_ERROR
                error.FrameEncodingError, error.InvalidFrame, error.BufferTooShort, error.OffsetOverflow => return 0x07,
                // TRANSPORT_PARAMETER_ERROR
                error.TransportParameterError, error.InvalidParams, error.DuplicateParam => return 0x08,
                error.ConnectionIdLimitError => return 0x09, // CONNECTION_ID_LIMIT_ERROR
                error.ProtocolViolation => return 0x0a, // PROTOCOL_VIOLATION
                error.CryptoDataTooLarge, error.BufferOverflow => return 0x0d, // CRYPTO_BUFFER_EXCEEDED
                error.UnexpectedMessage, error.UnexpectedState => 10, // unexpected_message
                error.BadCertificate, error.CertificateHostMismatch => 42, // bad_certificate
                error.CertificateExpired, error.CertificateNotYetValid => 45, // certificate_expired
                error.CertificateUnknown => 46, // certificate_unknown
                error.IllegalParameter => 47, // illegal_parameter
                error.UnknownCa => 48, // unknown_ca
                error.DecodeError, error.TooShort => 50, // decode_error
                error.CertVerifyFailed, error.BadFinished => 51, // decrypt_error
                error.MissingExtension => 109, // missing_extension
                error.AlpnMismatch => 120, // no_application_protocol
                else => return null,
            };
            return 0x100 + @as(u62, alert);
        }

        /// The CONNECTION_CLOSE error code for a fatal error in a received frame.
        /// An error without a code of its own is PROTOCOL_VIOLATION.
        pub fn transportErrorCode(err: anyerror) u62 {
            return knownErrorCode(err) orelse 0x0a;
        }

        /// The same for an error of the TLS handshake, where an error without a
        /// code of its own is the handshake_failure alert.
        pub fn handshakeErrorCode(err: anyerror) u62 {
            return knownErrorCode(err) orelse (0x100 + 40);
        }

        /// A fatal TLS / transport-parameter error during the handshake: close the
        /// connection with the matching error code instead of leaving it half-open.
        fn abortHandshake(self: *Self, err: anyerror) void {
            self.close(handshakeErrorCode(err), false, "") catch {};
        }

        /// Drop queued CRYPTO retransmits for epochs below `min_epoch`.
        fn dropCryptoRetxBelow(self: *Self, min_epoch: u8) void {
            var kept: u8 = 0;
            for (self.crypto_pending_retx[0..self.crypto_pending_retx_count]) |p| {
                if (p.epoch < min_epoch) continue;
                self.crypto_pending_retx[kept] = p;
                kept += 1;
            }
            self.crypto_pending_retx_count = kept;
        }

        fn discardHandshakeKeys(self: *Self) void {
            if (self.hs_keys) |*ks| {
                std.crypto.secureZero(u8, @as(*volatile [@sizeOf(tls.HandshakeKeys)]u8, @ptrCast(ks)));
                self.hs_keys = null;
            }
        }

        /// Send a pending Handshake ACK; once the handshake is confirmed, the
        /// Handshake keys are discarded right after it (RFC 9001 §4.9.2).
        pub fn flushHandshakeAck(self: *Self) void {
            if (self.pending_ack[1]) {
                self.pending_ack[1] = false;
                self.sendEncryptedAck(1) catch {};
            }
            if (self.handshake_confirmed) self.discardHandshakeKeys();
        }

        /// RFC 9001 §4.9.2: the handshake is confirmed, so discard Handshake
        /// keys and their recovery state: in-flight epoch-1 packets and queued
        /// Handshake CRYPTO retransmits. A pending Handshake ACK is sent first
        /// so the peer learns its Finished arrived. Handshake packets that
        /// arrive afterwards are dropped (no keys). Idempotent.
        pub fn confirmHandshake(self: *Self) void {
            if (self.handshake_confirmed) return;
            self.handshake_confirmed = true;
            // With a Handshake ACK pending, the keys go once it is flushed at
            // the end of receive() (flushHandshakeAck).
            if (!self.pending_ack[1]) self.discardHandshakeKeys();
            self.loss.sent.discardEpochInflight(1, &self.loss.bytes_in_flight);
            self.dropCryptoRetxBelow(2);
            // Re-arm from what is still in flight: a PTO left armed for the
            // discarded Handshake packets would fire a spurious probe.
            self.pto_deadline_ns = self.loss.ptoDeadline(self.cached_max_ack_delay_ns);
        }

        /// Finalize the handshake: set app_keys, transition to established, derive
        /// key-update material, read peer transport params, and queue HANDSHAKE_DONE.
        /// Idempotent: if already established, returns immediately (prevents double-call
        /// when RFC 9001 §4.1.2 early-confirm via 1-RTT races the normal Finished path).
        fn completeHandshake(self: *Self) !void {
            if (self.hot.state == .established) return;
            const app_keys = self.tls_state.appKeys();
            self.app_keys = app_keys;
            // Cache key schedule for the hot path (both AES and ChaCha20).
            const rx_app = if (self.config.is_server) app_keys.client else app_keys.server;
            self.cached_app_keys = crypto_simd.CachedKeyCtx.init(rx_app);
            self.hot.state = .established;
            // Defense-in-depth: zero initial keys after transition to 1-RTT (no longer needed)
            std.crypto.secureZero(u8, @as(*volatile [@sizeOf(crypto.InitialKeys)]u8, @ptrCast(&self.initial_keys)));
            // RFC 9002 §A.3: remove epoch-0 in-flight entries from bytes_in_flight.
            // Unacked packets can never be acknowledged after their keys are
            // discarded, so keeping them in bif would inflate the cwnd check and
            // block post-handshake stream data from being sent.
            self.loss.sent.discardEpochInflight(0, &self.loss.bytes_in_flight);
            self.dropCryptoRetxBelow(1);
            // Epoch-2 packets numbered from here on are 1-RTT (earlier ones were 0-RTT).
            self.first_1rtt_pn = self.hot.tx_pn[2];
            // RFC 9001 §4.9.2: Handshake keys go when the handshake is confirmed.
            // The server confirms now (it has the client Finished); the client
            // waits for HANDSHAKE_DONE so it can resend a lost Finished.
            if (self.config.is_server) self.confirmHandshake();
            self.path_validated = true;
            self.validated_peer_addr = self.peer_addr;
            self.events.push(.connected);

            const cipher = self.tls_state.negotiatedCipher();
            self.next_client_secret = crypto.deriveNextAppSecret(self.tls_state.clientAppSecret(), self.quic_version);
            self.next_server_secret = crypto.deriveNextAppSecret(self.tls_state.serverAppSecret(), self.quic_version);
            self.next_app_keys = tls.AppKeys{
                .client = crypto.derivePacketKeysWithSuite(self.next_client_secret, self.quic_version, cipher),
                .server = crypto.derivePacketKeysWithSuite(self.next_server_secret, self.quic_version, cipher),
            };
            // RFC 9001 §6.1: header protection key does not change with key updates.
            if (self.app_keys) |cur| {
                self.next_app_keys.?.client.hp = cur.client.hp;
                self.next_app_keys.?.server.hp = cur.server.hp;
            }
            // Cache next-gen key schedule for fast key-update decrypt.
            self.cached_next_keys = crypto_simd.CachedKeyCtx.init(self.rxNextAppKeys().?);

            const params = self.tls_state.peerTransportParams();
            self.cached_max_ack_delay_ns = params.max_ack_delay_ms * 1_000_000;
            self.cached_ack_delay_exp = @intCast(@min(params.ack_delay_exponent, 20));
            self.peer_disable_migration = params.disable_active_migration;

            if (!self.config.is_server) {
                // The initial SCID is sequence 0 and preferred_address is sequence 1.
                if (self.peer_cid_table[0].valid) self.peer_cid_table[0].reset_token = params.stateless_reset_token;
                if (params.preferred_address) |preferred| {
                    self.peer_cid_table[1] = .{
                        .cid = PeerCid.init(preferred.cid[0..preferred.cid_len]),
                        .seq = 1,
                        .reset_token = preferred.reset_token,
                        .valid = true,
                    };
                }
            }

            // 0-RTT acceptance phase is over once handshake completes.
            self.accepting_early_data = false;

            // Server-only: schedule NewSessionTicket if ticket_key is configured.
            if (self.config.is_server and self.config.ticket_key != null) {
                self.pending_new_session_ticket = true;
            }

            // Scale send buffers for future streams to BDP now that RTT is known.
            self.streams.buf_cap = self.sendBufCap();

            // Schedule first PMTUD probe 10s after handshake completes (RFC 9000 §14).
            // Initializing to 0 would cause probing on the very first tick(), driving
            // simulation loops (runPairIdle) through hundreds of PTO cycles and into
            // the idle timeout.
            self.pmtud_next_probe_ns = self.current_time_ns + 10_000_000_000;

            // Server sends HANDSHAKE_DONE; client does not.
            if (self.config.is_server) {
                // With a full send queue it goes out later.
                self.queueHandshakeDone(false) catch {
                    self.pending_handshake_done = true;
                };
            }

            // Streams reset before there were 1-RTT keys. There may be no timer due soon.
            if (self.pending_reset_count > 0) self.flushPendingResets() catch {};
        }

        fn advertisedIdleTimeoutMs(timeout_ns: u64) u64 {
            // Round up to milliseconds so a positive timeout never advertises zero.
            const ns: u64 = @min(timeout_ns, std.math.maxInt(i64));
            return (ns + std.time.ns_per_ms - 1) / std.time.ns_per_ms;
        }

        fn applyPeerIdleTimeout(self: *Self, peer_ms: u64) void {
            const local_ms = advertisedIdleTimeoutMs(self.config.idle_timeout_ns);
            const timeout_ms = if (local_ms == 0 or peer_ms == 0)
                @max(local_ms, peer_ms)
            else
                @min(local_ms, peer_ms);
            const timeout_ns = timeout_ms *| std.time.ns_per_ms;
            self.idle_timeout_i64 = @intCast(@min(timeout_ns, std.math.maxInt(i64)));

            // Apply the new duration to the packet that delivered the parameters.
            if (self.rx.src != null) {
                self.idle_deadline_ns = if (self.idle_timeout_i64 > 0)
                    self.idleDeadlineFrom(self.current_time_ns)
                else
                    null;
            }
        }

        fn idleDeadlineFrom(self: *const Self, now_ns: i64) i64 {
            // RFC 9000 §10.1: use the current RTT-based PTO when arming the timer.
            const floor_ns = self.loss.rtt.ptoBase(self.cached_max_ack_delay_ns) *| 3;
            const floor: i64 = @intCast(@min(floor_ns, std.math.maxInt(i64)));
            return now_ns +| @max(self.idle_timeout_i64, floor);
        }

        /// Take over the limits of the peer on what we send (RFC 9000 §4, §7.4).
        /// They replace the ones in use, which before the handshake are those of an
        /// earlier session.
        fn applyPeerSendLimits(self: *Self, params: transport_params.TransportParams) void {
            const max_varint: u64 = std.math.maxInt(u62);
            self.conn_flow.send_max = params.initial_max_data;
            self.peer_max_stream_data_bidi_local = params.initial_max_stream_data_bidi_local;
            self.peer_max_stream_data_bidi_remote = params.initial_max_stream_data_bidi_remote;
            self.peer_max_stream_data_uni = params.initial_max_stream_data_uni;
            self.peer_max_streams_bidi = @intCast(@min(params.initial_max_streams_bidi, max_varint));
            self.peer_max_streams_uni = @intCast(@min(params.initial_max_streams_uni, max_varint));
            self.peer_max_udp_payload = @intCast(@min(@max(params.max_udp_payload_size, 1200), std.math.maxInt(u16)));
            // Streams already open, which 0-RTT can have created.
            var it = self.streams.iter();
            while (it.next()) |st| st.send_max = self.initialSendMax(st.id);
        }

        /// The limit of the peer on a new stream, before any MAX_STREAM_DATA.
        fn initialSendMax(self: *const Self, stream_id: u62) u64 {
            if (stream_id & 2 != 0) return self.peer_max_stream_data_uni;
            // The peer's "local" streams are the ones it initiates.
            if (self.openedByPeer(stream_id)) return self.peer_max_stream_data_bidi_local;
            return self.peer_max_stream_data_bidi_remote;
        }

        /// The stream `stream_id`, created with the peer's limit if it is new. Null
        /// when the stream table is full.
        fn openStream(self: *Self, stream_id: u62) !?*stream_mod.Stream {
            if (self.streams.get(stream_id)) |st| return st;
            const st = (try self.streams.getOrCreate(stream_id)) orelse return null;
            st.send_max = self.initialSendMax(stream_id);
            st.setRecvWindow(streamRecvWindow(&self.config));
            if (!self.openedByPeer(stream_id)) {
                const opened = if (stream_id & 2 == 0) &self.local_bidi_opened else &self.local_uni_opened;
                opened.* = @max(opened.*, (stream_id >> 2) + 1);
            }
            return st;
        }

        /// Whether `stream_id` is a stream of ours that we have opened, by using it
        /// or one of its type with a higher number (RFC 9000 §3.2).
        fn openedByUs(self: *const Self, stream_id: u62) bool {
            const opened = if (stream_id & 2 == 0) self.local_bidi_opened else self.local_uni_opened;
            return !self.openedByPeer(stream_id) and stream_id >> 2 < opened;
        }

        /// Whether the peer does not yet allow us to open `stream_id`.
        fn exceedsPeerStreamLimit(self: *const Self, stream_id: u62) bool {
            if (self.openedByPeer(stream_id)) return false;
            const limit = if (stream_id & 2 == 0) self.peer_max_streams_bidi else self.peer_max_streams_uni;
            return stream_id >> 2 >= limit;
        }

        const StreamFrameDirection = enum { peer_data, our_data };

        /// Whether the peer may name `stream_id` in a frame about the data it sends
        /// (RESET_STREAM, STREAM_DATA_BLOCKED) or the data we send (MAX_STREAM_DATA,
        /// STOP_SENDING) (RFC 9000 §19.4, §19.5, §19.10, §19.13).
        fn checkStreamFrame(self: *Self, stream_id: u62, about: StreamFrameDirection) !void {
            const peer = self.openedByPeer(stream_id);
            // A unidirectional stream carries data one way only.
            if (stream_id & 2 != 0 and peer != (about == .peer_data)) return error.StreamStateError;
            if (peer) {
                if (!self.withinStreamLimit(stream_id)) return error.StreamLimitError;
            } else if (self.streams.get(stream_id) == null and !self.streams.wasClosed(stream_id) and
                !self.streams.beforeClosedWindow(stream_id) and !self.openedByUs(stream_id))
            {
                return error.StreamStateError;
            }
        }

        pub fn processStreamFrame(self: *Self, f: frame.StreamFrame) !void {
            // RFC 9000 §12.4: STREAM frames are only valid in 1-RTT (established) state.
            // Exception: allow STREAM in handshake state when accepting 0-RTT data.
            if (self.hot.state != .established and !self.accepting_early_data) return error.ProtocolViolation;
            // The peer cannot send on a unidirectional stream of ours.
            if (f.stream_id & 2 != 0 and !self.openedByPeer(f.stream_id)) return error.StreamStateError;
            if (!self.openedByPeer(f.stream_id)) {
                // RFC 9000 §19.8: the peer cannot send on a stream of ours that we
                // have not opened. A frame for one that is older than the closed
                // window is late, and ignored.
                if (self.streams.get(f.stream_id) == null and !self.streams.wasClosed(f.stream_id)) {
                    if (self.streams.beforeClosedWindow(f.stream_id)) return;
                    if (!self.openedByUs(f.stream_id)) return error.StreamStateError;
                }
            } else if (!self.withinStreamLimit(f.stream_id)) {
                // RFC 9000 §4.6: reject streams that exceed the advertised stream limit.
                return error.StreamLimitError;
            }
            // RFC 9000 §4.1: connection-level flow control tracks the sum of per-stream
            // high-water marks, not raw bytes per frame. Only charge for bytes that advance
            // the stream's highest received offset (retransmissions cost nothing).
            const new_end = std.math.add(u64, f.offset, f.data.len) catch return error.OffsetOverflow;
            const existing_st = self.streams.get(f.stream_id);
            // A closed stream was received completely or was reset by the peer; its
            // late frames are ignored.
            if (existing_st == null and self.streams.wasClosed(f.stream_id)) return;
            const old_hwm: u64 = if (existing_st) |est| est.highest_recv_offset else 0;
            const fc_delta: u64 = if (new_end > old_hwm) new_end - old_hwm else 0;
            if (!self.conn_flow.canReceive(fc_delta)) return error.FlowControlViolation;
            // With the table full, a stream that has no slot yet waits for one: the
            // peer is within its rights, and sends the data again.
            const st = (try self.openStream(f.stream_id)) orelse return error.BufferFull;
            // Receiving new stream data is real connection progress — reset the idle
            // PING budget so a long download that pauses (e.g. peer dies mid-transfer)
            // still has a full quota of PTO probes to detect the dead path. Without
            // this, a receive-only client never resets the counter and may exhaust its
            // probe budget before a stateless reset can be elicited (#42).
            if (fc_delta > 0) self.idle_ping_count = 0;
            // Inline borrow: if data is in-order (offset == recv_offset) and there's
            // no existing inline borrow, hold a slice of the packet for now and copy it
            // to the ring buffer later: receive() does so before it returns.
            // Falls back to ring buffer for out-of-order or when inline is already active.
            // Only one slice can be outstanding: flushAllInlineBorrows saves just that.
            if (!f.fin and !st.drop_unread and self.inline_borrow_stream == null and st.canBorrow(f.offset, new_end)) {
                // Fast path: borrow the slice, skip receiveData entirely.
                // The data lives in the caller's buffer until flushInline().
                self.chargeReceived(fc_delta);
                if (new_end > old_hwm) st.highest_recv_offset = new_end;
                st.recv_offset += f.data.len;
                st.inline_recv = f.data;
                self.inline_borrow_stream = f.stream_id;
                // Update gap list to reflect the received range.
                st.gap_list.fill(f.offset, f.data.len);
            } else {
                // Slow path: out-of-order, FIN, or inline already active → ring buffer.
                // If this stream has a pending inline borrow, flush it to the ring buffer
                // first.  Otherwise recv_buf.wp is behind recv_offset and writeAt/wp-advance
                // in receiveData will leave a gap of uninitialised bytes in the ring buffer
                // (the inline data that was never copied).
                if (st.inline_recv != null) {
                    st.flushInline();
                    if (self.inline_borrow_stream) |ibs| {
                        if (ibs == f.stream_id) self.inline_borrow_stream = null;
                    }
                }
                try st.receiveData(f.offset, f.data, f.fin);
                self.chargeReceived(fc_delta);
                if (new_end > old_hwm) st.highest_recv_offset = new_end;
                const dropped = st.drop_unread;
                if (dropped) st.consumeRecv(st.recv_buf.readable());
                self.closeIfDone(st);
                if (dropped) return; // nothing to read, so no event
            }
            self.events.push(.{ .stream_data = .{ .stream_id = f.stream_id } });
        }

        fn openedByPeer(self: *const Self, stream_id: u62) bool {
            return (stream_id & 1 == 0) == self.config.is_server;
        }

        /// A unidirectional stream of the peer, which has no sending side here.
        fn receiveOnly(self: *const Self, stream_id: u62) bool {
            return stream_id & 2 != 0 and self.openedByPeer(stream_id);
        }

        /// Whether a stream of the peer is within the limit we advertise for its type.
        fn withinStreamLimit(self: *const Self, stream_id: u62) bool {
            const limit = if (stream_id & 2 == 0) self.local_max_streams_bidi else self.local_max_streams_uni;
            return stream_id >> 2 < limit;
        }

        /// RESET_STREAM, STREAM_DATA_BLOCKED, MAX_STREAM_DATA or STOP_SENDING can
        /// arrive before any data of its stream, and then it opens the stream
        /// (RFC 9000 §3.2). So can one for a stream of
        /// ours that is open because we opened a higher-numbered one.
        fn recordNamedStream(self: *Self, stream_id: u62, about: StreamFrameDirection, epoch: u8) !bool {
            try self.checkStreamFrame(stream_id, about);
            if (self.streams.wasClosed(stream_id) or self.streams.beforeClosedWindow(stream_id)) return true;
            if (try self.openStream(stream_id) != null) return true;
            self.noteUnrecorded(epoch);
            return false;
        }

        /// Charge `bytes` to the connection receive window.
        fn chargeReceived(self: *Self, bytes: u64) void {
            self.conn_flow.onReceived(bytes);
        }

        /// Give back the connection window taken by the data of `st` that the
        /// application is done with: what it has read, or, after a reset by the
        /// peer, everything. MAX_DATA follows once a quarter of the window has
        /// been given back (RFC 9000 §4.2).
        fn releaseReceived(self: *Self, st: *stream_mod.Stream) void {
            const done: u64 = if (st.peer_reset) st.final_size.? else st.recv_buf.rp;
            if (done <= st.recv_released) return;
            self.recv_released += done - st.recv_released;
            st.recv_released = done;
            const max_varint: u64 = std.math.maxInt(u62);
            const window = @min(self.config.initial_max_data, max_varint);
            const new_max = @min(self.recv_released +| window, max_varint);
            if (new_max > self.conn_flow.recv_max and new_max - self.conn_flow.recv_max >= window / 4) {
                self.conn_flow.recv_max = new_max;
                self.pending_max_data = true;
            }
        }

        pub fn processAck(self: *Self, ack: frame.AckFrame, epoch: u8) !void {
            // RFC 9000 §19.3.1: acknowledging a packet that has not yet been sent is
            // a connection error of type PROTOCOL_VIOLATION.
            if (@as(u64, ack.largest_acked) >= self.hot.tx_pn[epoch]) return error.ProtocolViolation;
            // Recovery state for epochs whose keys are discarded is gone; an ACK
            // there must not loss-detect or queue retransmits (RFC 9001 §4.9).
            if (epoch < self.firstLossEpoch()) return;
            // RFC 9001 §4.1.2: a client MAY consider the handshake confirmed when
            // it receives an ACK for one of its own 1-RTT packets, so a lost
            // HANDSHAKE_DONE does not hold Handshake keys forever.
            if (epoch == 2 and !self.config.is_server and !self.handshake_confirmed) {
                if (self.first_1rtt_pn) |first| {
                    if (@as(u64, ack.largest_acked) >= first) self.confirmHandshake();
                }
            }
            const max_ack_delay_ns = self.cached_max_ack_delay_ns; // cached: used twice
            // Convert AckFrame ranges into loss_recovery.AckedRange slices.
            // ranges[0] has gap=0 (first ACK range); subsequent entries carry the gap
            // to the *next* range (stored in the following slot by the frame parser).
            var ranges_buf: [32]loss_recovery_mod.AckedRange = undefined;
            var range_count: usize = 0;
            var high: u64 = @as(u64, ack.largest_acked);
            for (0..ack.range_count) |i| {
                const ack_range_val = @as(u64, ack.ranges[i].ack_range);
                if (ack_range_val > high) return error.InvalidFrame; // malformed: would underflow
                const low = high - ack_range_val;
                ranges_buf[range_count] = .{ .low = low, .high = high };
                range_count += 1;
                if (i + 1 < ack.range_count) {
                    const gap_val = @as(u64, ack.ranges[i + 1].gap);
                    // RFC 9000 §19.3.1: Gap field = (unacked_count - 1), so:
                    // next_high = prev_low - 1 - (gap_val + 1) = prev_low - 2 - gap_val
                    if (low < gap_val + 2) return error.InvalidFrame; // malformed: would underflow
                    high = low - 2 - gap_val;
                }
            }

            // ack_delay field is in units of 2^ack_delay_exponent µs; convert to ns.
            // Cap before multiplying: ack_delay is a peer-supplied u62 and
            // ack_delay_exp reaches 20, so the raw product can overflow u64.
            // Any delay that saturates u64 is effectively infinite — safe to clamp.
            const ack_delay_shift: u64 = @as(u64, 1) << self.cached_ack_delay_exp;
            const ack_delay_max_units: u64 = std.math.maxInt(u64) / (ack_delay_shift * 1000);
            const ack_delay_ns: u64 = @min(@as(u64, ack.ack_delay), ack_delay_max_units) *
                ack_delay_shift * 1000;
            const result = self.loss.onAckReceived(
                @as(u64, ack.largest_acked),
                ack_delay_ns,
                ranges_buf[0..range_count],
                epoch,
                self.current_time_ns,
                max_ack_delay_ns,
            );

            // PMTUD: detect if a probe was successfully ACKed.
            // Loss detection relies on 3×PTO timeout in tick(), which is safer than inferring from largest_acked.
            if (self.pmtud_probing) |probe| {
                for (ranges_buf[0..range_count]) |range| {
                    if (probe.packet_number >= range.low and probe.packet_number <= range.high) {
                        // Probe was ACKed! Increase path_mtu for next probe.
                        self.path_mtu = probe.target_size;
                        self.pmtud_probing = null;
                        self.pmtud_next_probe_ns = self.current_time_ns + 10_000_000_000; // probe next size in 10s
                        break;
                    }
                }
            }

            if (epoch < 2) self.noteCryptoAcked(&result, epoch);

            // Feed acknowledgement data to congestion controller
            if (result.newly_acked > 0) {
                self.idle_ping_count = 0;
                self.congestion.onAckReceived(
                    result.delivery_rate_sample,
                    result.largest_acked_sent_ns,
                    self.current_time_ns,
                );
                // RFC 9002 §6.2.1: an Initial ACK does not tell a client that the
                // server has validated its address, so its backoff stays.
                if (self.config.is_server or epoch != 0) self.loss.resetPtoCount();
            }

            // One congestion event per loss detection (RFC 9438 §5.6)
            if (result.newly_lost > 0) {
                self.congestion.onPacketLost(result.bytes_lost, result.latest_lost_sent_ns, self.current_time_ns);
            }

            // Persistent congestion: collapse cwnd when loss span > 3×PTO (RFC 9002 §6.1.2)
            if (result.persistent_congestion) {
                self.congestion.onPersistentCongestion();
            }

            // ECN: react to CE mark increases (RFC 9002 §B.1).
            // A rising CE count means the network is signalling congestion without drops.
            if (ack.has_ecn) {
                const ce: u62 = @intCast(@min(ack.ecn_ce, std.math.maxInt(u62)));
                if (ce > self.ecn_ce_seen[epoch]) {
                    const ce_delta = ce - self.ecn_ce_seen[epoch];
                    self.ecn_ce_seen[epoch] = ce;
                    if (result.largest_acked_sent_ns) |sent_ns| {
                        self.congestion.onEcnCe(ce_delta, sent_ns, self.current_time_ns);
                    }
                }
            }

            // Process lost frames before acked frames: retransmit while streams are
            // still alive, then close streams whose FIN was acknowledged. Without this
            // ordering, processAckedFrames would free a stream slot (on FIN ACK) before
            // processLostFrames could retransmit an earlier lost data packet for that stream.
            self.ackControl(&result);
            if (epoch == 2) self.ackResets(ranges_buf[0..range_count], ack.largest_acked);
            self.processLostFrames(result);
            self.processAckedFrames(&result);
            // Retransmissions that processLostFrames deferred (lost bytes exceeded
            // cwnd, typical right after a multiplicative decrease) must go out as
            // the ACK clock opens room, ahead of new stream data.  Draining them
            // only from tick() starved them (issue #88): new data kept re-arming the
            // PTO so it never fired, then bytes_in_flight hit 0, the PTO was
            // disarmed, and the deferred bytes were never sent — the stream's send
            // buffer filled behind the hole and the transfer stalled.
            self.drainPendingStreamRetx();

            // Refresh PTO timer and time-loss alarm after any ACK.
            self.armPto();
            // RFC 9002 §6.2.2.1: server MUST keep PTO armed during handshake even
            // when bytes_in_flight == 0.  The peer may have ACKed our Handshake CRYPTO
            // at the QUIC level but not yet processed it at the TLS level (e.g. gaps in
            // the CRYPTO stream).  Without PTO the server stops retransmitting and the
            // handshake deadlocks.
            if (self.pto_deadline_ns == null and self.app_keys == null and
                self.hot.state != .idle and self.hot.state != .closed)
            {
                const pto = self.loss.rtt.ptoBase(max_ack_delay_ns);
                const shift: u6 = self.ptoShift();
                const backoff: u64 = pto *| (@as(u64, 1) << shift);
                const max_i64: u64 = @as(u64, std.math.maxInt(i64));
                self.pto_deadline_ns = self.current_time_ns +| @as(i64, @intCast(@min(backoff, max_i64)));
            }
            self.time_loss_alarm_ns = self.loss.timeLossAlarmFromEpoch(max_ack_delay_ns, self.firstLossEpoch());
        }

        fn noteCryptoAcked(self: *Self, result: *const loss_recovery_mod.AckResult, epoch: u8) void {
            for (result.acked_slots[0..result.acked_count]) |idx| {
                const fi = &self.loss.sent.frame_info[idx];
                for (fi.frames[0..fi.count]) |f| {
                    if (f != .crypto_frame) continue;
                    const saved_len: u64 = self.crypto_send_saved_len[epoch];
                    const offset: u64 = f.crypto_frame.offset;
                    const start: u32 = @intCast(@min(offset, saved_len));
                    const end: u32 = @intCast(@min(offset + f.crypto_frame.len, saved_len));
                    const newly = self.crypto_acked[epoch].add(start, end);
                    self.crypto_released_bytes +|= newly * CRYPTO_RELEASE_FACTOR;
                }
            }
        }

        fn noteCryptoResent(self: *Self, epoch: u8, size: usize) void {
            if (self.hasCryptoBudget())
                self.crypto_resent_bytes +|= @intCast(if (epoch == 0) @max(size, 1200) else size);
            self.crypto_resent_ns[epoch] = self.current_time_ns;
        }

        fn hasCryptoBudget(self: *const Self) bool {
            const saved: u32 = @as(u32, self.crypto_send_saved_len[0]) + self.crypto_send_saved_len[1];
            const budget = @max(saved * CRYPTO_RESEND_FACTOR, CRYPTO_RESEND_MIN) +| self.crypto_released_bytes;
            return self.crypto_resent_bytes < budget;
        }

        /// True while saved CRYPTO data may still be sent again.
        fn mayResendCrypto(self: *const Self, epoch: u8) bool {
            if (self.hasCryptoBudget()) return true;
            const last = self.crypto_resent_ns[epoch] orelse return true;
            return self.current_time_ns -| last >= CRYPTO_SLOW_INTERVAL_NS;
        }

        /// Set the PTO from the packets in flight. With none in flight it still runs
        /// while something is owed: queued packets, lost ranges, a RESET_STREAM, or
        /// stream data that is not acknowledged. Otherwise it is disarmed.
        fn armPto(self: *Self) void {
            self.pto_deadline_ns = self.loss.ptoDeadline(self.cached_max_ack_delay_ns);
            if (self.pto_deadline_ns == null and (self.isOwed() or self.probesForConfirmation())) {
                self.pto_deadline_ns = self.nextPtoFromNow();
            }
        }

        /// RFC 9002 §6.2.2.1: the client keeps a PTO until the handshake is
        /// confirmed, also with nothing in flight: the server may be at its limit.
        fn probesForConfirmation(self: *const Self) bool {
            return !self.config.is_server and self.awaitsConfirmation();
        }

        fn isOwed(self: *Self) bool {
            if (self.bytes_queued > 0 or self.crypto_pending_retx_count > 0 or self.streamRetxPending() or
                self.pending_reset_count > 0 or self.pending_new_session_ticket) return true;
            var it = self.streams.iter();
            while (it.next()) |st| if (st.hasUnacked()) return true;
            return false;
        }

        fn nextPtoFromNow(self: *const Self) i64 {
            const backoff = self.loss.rtt.ptoBase(self.cached_max_ack_delay_ns) *|
                (@as(u64, 1) << self.ptoShift());
            return self.current_time_ns +| @as(i64, @intCast(@min(backoff, std.math.maxInt(i64))));
        }

        // -----------------------------------------------------------------------
        // Retransmission helpers (Step 4)
        // -----------------------------------------------------------------------

        /// Record ACKs of credit and resets before processing losses from the same ACK
        /// frame. An acknowledged probe supersedes the original frame.
        fn ackControl(self: *Self, result: *const loss_recovery_mod.AckResult) void {
            for (result.acked_slots[0..result.acked_count]) |idx| {
                const fi = &self.loss.sent.frame_info[idx];
                for (fi.frames[0..fi.count]) |info| switch (info) {
                    .max_data => |v| self.acked_max_data = @max(self.acked_max_data, v),
                    .max_streams_bidi => |v| self.acked_max_streams_bidi = @max(self.acked_max_streams_bidi, v),
                    .max_streams_uni => |v| self.acked_max_streams_uni = @max(self.acked_max_streams_uni, v),
                    .max_stream_data => |m| if (self.streams.get(m.stream_id)) |st| {
                        st.acked_max_stream_data = @max(st.acked_max_stream_data, m.max_data);
                    },
                    .reset_stream => |id| if (self.findReset(id)) |slot| {
                        slot.* = null;
                    },
                    else => {},
                };
            }
        }

        /// Compare the newest copy of each RESET_STREAM with an ACK frame. The sent table
        /// does not tell: on a long path it can reuse the slot before the ACK arrives.
        fn ackResets(self: *Self, ranges: []const loss_recovery_mod.AckedRange, largest_acked: u64) void {
            for (&self.resets) |*slot| {
                const rs = if (slot.*) |*rs| rs else continue;
                const pn = rs.packet_number orelse continue;
                if (pn > largest_acked or self.loss.sent.get(pn, 2) != null) continue;
                for (ranges) |range| {
                    if (pn < range.low or pn > range.high) continue;
                    slot.* = null;
                    break;
                } else self.resendReset(rs);
            }
        }

        fn resendReset(self: *Self, rs: *Reset) void {
            rs.packet_number = null;
            self.pending_reset_count +|= 1;
        }

        pub fn processAckedFrames(self: *Self, result: *const loss_recovery_mod.AckResult) void {
            for (result.acked_slots[0..result.acked_count]) |idx| {
                const fi = &self.loss.sent.frame_info[idx];
                for (fi.frames[0..fi.count]) |frame_info| {
                    switch (frame_info) {
                        .retire_connection_id => |seq| {
                            if (self.findCidRetirement(seq)) |slot| slot.* = null;
                        },
                        .handshake_done => {
                            self.pending_handshake_done = false;
                            self.handshake_done_pn = null;
                            self.hsdone_retransmit_deadline_ns = null;
                        },
                        .stream => |s| {
                            if (self.streams.get(s.stream_id)) |st| {
                                st.onAcked(s.offset, s.len);
                                if (st.lost != null) self.stream_lost_pending = true;
                                if (s.fin) st.fin_acked = true;
                                self.closeIfDone(st);
                            }
                        },
                        else => {},
                    }
                }
            }
        }

        /// Free the slot of a stream once both directions have ended and the data of
        /// the peer is read. Our direction ends when our FIN and all data bytes are
        /// acknowledged: the FIN alone is not enough, lost data before it still has to
        /// be sent again. A reset ends it once `resets` has the RESET_STREAM. The
        /// direction of the peer ends with its FIN and all data before it, or with its
        /// RESET_STREAM.
        fn closeIfDone(self: *Self, st: *stream_mod.Stream) void {
            self.releaseReceived(st);
            const id = st.id;
            const ours = (id & 1 == 0) != self.config.is_server;
            const uni = id & 2 != 0;
            if ((!uni or ours) and !st.sendEnded()) return; // we can send on it
            if (!uni or !ours) { // the peer can send on it
                if (!st.peer_reset and !st.isFinished()) return;
                if (st.isReadable()) {
                    self.unread_ended_streams = true;
                    return;
                }
            }
            if (self.inline_borrow_stream == id) self.inline_borrow_stream = null;
            self.streams.close(id);
            // A freed slot of a stream the peer opened lets it open another one
            // (RFC 9000 §4.6).
            if (ours) return;
            if (!uni) {
                self.local_max_streams_bidi = @min(self.local_max_streams_bidi + 1, frame.MAX_STREAM_COUNT);
                self.pending_max_streams_bidi = self.local_max_streams_bidi;
            } else {
                self.local_max_streams_uni = @min(self.local_max_streams_uni + 1, frame.MAX_STREAM_COUNT);
                self.pending_max_streams_uni = self.local_max_streams_uni;
            }
        }

        /// Free the streams whose data was read through the pointer from
        /// `streams.get()`, which does not go through streamRecv().
        fn closeReadStreams(self: *Self) void {
            if (!self.unread_ended_streams) return;
            self.unread_ended_streams = false;
            var it = self.streams.iter();
            while (it.next()) |st| self.closeIfDone(st);
        }

        pub fn processLostFrames(self: *Self, result: loss_recovery_mod.AckResult) void {
            // Sized to MAX_SEND_PACKET_SIZE so getSendData never returns more bytes than
            // encryptAndEnqueueStreamFrame can encode into pkt_scratch without overflow.
            var stream_retx_buf: [MAX_SEND_PACKET_SIZE]u8 = undefined;
            for (result.lost_frames[0..result.lost_frame_count], result.lost_epochs[0..result.lost_frame_count]) |fi, epoch| {
                for (fi.frames[0..fi.count]) |frame_info| {
                    _ = self.recoverLostFrame(frame_info, epoch, &stream_retx_buf, false);
                }
            }
            self.drainPendingStreamRetx();
            if (self.pending_reset_count > 0) self.flushPendingResets() catch {};
        }

        /// Queue the frames of a packet that was never sent again. Returns false,
        /// with nothing queued, when they do not fit within the limits right now.
        fn recoverUnsentPacket(self: *Self, meta: SendMeta, acks: *[3]bool) bool {
            switch (meta.path_frame) {
                .none => if (!meta.ack_eliciting) {
                    acks[meta.epoch] = true;
                },
                .challenge => |data| if (self.pending_path_challenge) |pending| {
                    if (std.mem.eql(u8, &pending, &data)) self.queueChallenge() catch return false;
                } else {
                    acks[meta.epoch] = true; // the packet may have carried one
                },
                .response => |data| {
                    const expand: Expand = if (meta.size >= PATH_DATAGRAM_SIZE) .always else .never;
                    self.queuePathResponse(data, meta.dest orelse self.peer_addr, expand) catch return false;
                },
            }
            var stream_retx_buf: [MAX_SEND_PACKET_SIZE]u8 = undefined;
            for (meta.frame_info.frames[0..meta.frame_info.count]) |fi| {
                var whole = fi;
                if (meta.rest) |rest| {
                    whole.stream.len += rest.stream.len;
                    whole.stream.fin = rest.stream.fin;
                }
                if (!self.recoverLostFrame(whole, meta.epoch, &stream_retx_buf, true)) return false;
            }
            return true;
        }

        /// Queue a lost frame again. `admitted` is set for frames of a packet that
        /// was queued but never sent: the congestion check was already done for them,
        /// and false is returned, so the caller can keep the packet, when they
        /// cannot be queued.
        fn recoverLostFrame(self: *Self, frame_info: loss_recovery_mod.FrameInfo, epoch: u8, stream_retx_buf: []u8, admitted: bool) bool {
            switch (frame_info) {
                .stream => |lost| {
                    if (!admitted) {
                        self.deferStreamRetx(lost.stream_id, lost.offset, lost.len, lost.fin);
                        return true;
                    }
                    const st = self.streams.get(lost.stream_id) orelse return true;
                    const end = @as(u64, lost.offset) + lost.len;
                    const offset = st.firstUnacked(.{ .offset = lost.offset, .end = end }).offset;
                    if (offset == end and !(lost.fin and st.owesFin())) return true;
                    // Never more than the frame held: the buffer goes on after it.
                    const n = st.getSendData(offset, stream_retx_buf[0..@min(end - offset, stream_retx_buf.len)]);
                    self.retransmitStreamFrame(lost.stream_id, @intCast(offset), stream_retx_buf[0..n], lost.fin) catch return false;
                },
                .handshake_done => {
                    self.pending_handshake_done = true;
                },
                .max_data, .max_streams_bidi, .max_streams_uni, .max_stream_data, .reset_stream => self.retryControl(frame_info),
                // Only a PING that was never sent: a lost one needs no repair
                // (RFC 9000 §13.3), and the PTO sends the next. With the sent
                // table full it is dropped.
                .ping => if (admitted) self.queuePing() catch |err| return err == error.SentTableFull,
                .connection_close => {
                    self.queueConnectionClose() catch {};
                },
                .crypto_frame => |cf| {
                    // Queue lost CRYPTO frame for immediate retransmission, once:
                    // every probe that carried the data can be lost.
                    for (self.crypto_pending_retx[0..self.crypto_pending_retx_count]) |p| {
                        if (p.epoch == epoch and p.offset <= cf.offset and
                            @as(u64, p.offset) + p.len >= @as(u64, cf.offset) + cf.len) return true;
                    }
                    if (self.crypto_pending_retx_count < MAX_PENDING_RETX) {
                        self.crypto_pending_retx[self.crypto_pending_retx_count] = .{
                            .epoch = epoch,
                            .offset = cf.offset,
                            .len = cf.len,
                        };
                        self.crypto_pending_retx_count += 1;
                    } else return !admitted;
                },
                .retire_connection_id => |seq| {
                    if (self.findCidRetirement(seq)) |slot| slot.*.?.state = .pending;
                },
                .none => {},
            }
            return true;
        }

        fn needsControlRetry(self: *Self, info: loss_recovery_mod.FrameInfo) bool {
            return switch (info) {
                .max_data => |v| v > self.acked_max_data,
                .max_streams_bidi => |v| v > self.acked_max_streams_bidi,
                .max_streams_uni => |v| v > self.acked_max_streams_uni,
                .max_stream_data => |m| if (self.streams.get(m.stream_id)) |st|
                    st.final_size == null and m.max_data > st.acked_max_stream_data and
                        st.last_sent_max_stream_data == m.max_data
                else
                    false,
                .reset_stream => |id| if (self.findReset(id)) |slot|
                    self.loss.sent.get(slot.*.?.packet_number orelse return false, 2) == null
                else
                    false,
                else => false,
            };
        }

        fn retryControl(self: *Self, info: loss_recovery_mod.FrameInfo) void {
            if (!self.needsControlRetry(info)) return;
            switch (info) {
                .max_data => self.pending_max_data = true,
                .max_streams_bidi => self.pending_max_streams_bidi = self.local_max_streams_bidi,
                .max_streams_uni => self.pending_max_streams_uni = self.local_max_streams_uni,
                .max_stream_data => |m| self.streams.get(m.stream_id).?.last_sent_max_stream_data = 0,
                .reset_stream => |id| self.resendReset(&self.findReset(id).?.*.?),
                else => unreachable,
            }
        }

        /// When no stream data needs probing, retransmit the credit or the reset in
        /// one outstanding packet. A PTO does not declare the original packet lost.
        pub fn probeControl(self: *Self) bool {
            const table = &self.loss.sent;
            if (table.valid_per_epoch[2] == 0) return false;
            const start = loss_recovery_mod.SentPacketTable.EPOCH_OFFSETS[2];
            var oldest: ?usize = null;
            for (table.slots[start..], start..) |slot, idx| {
                if (!slot.valid or !slot.in_flight) continue;
                if (oldest) |other| if (slot.pn >= table.slots[other].pn) continue;
                const fi = &table.frame_info[idx];
                for (fi.frames[0..fi.count]) |info| {
                    if (!self.needsControlRetry(info)) continue;
                    oldest = idx;
                    break;
                }
            }
            const before = self.sq_tail;
            if (oldest) |idx| {
                const fi = &table.frame_info[idx];
                for (fi.frames[0..fi.count]) |info| self.retryControl(info);
                _ = self.flushControlPacket(MIN_APP_PROBE_PAYLOAD) catch return false;
                return self.sq_tail != before;
            }
            // The RESET_STREAM that was sent the longest ago.
            var reset: ?*Reset = null;
            for (&self.resets) |*slot| {
                const rs = if (slot.*) |*rs| rs else continue;
                const pn = rs.packet_number orelse continue;
                if (reset) |other| if (pn > other.packet_number.?) continue;
                reset = rs;
            }
            self.resendReset(reset orelse return false);
            self.flushPendingResets() catch {};
            return self.sq_tail != before;
        }

        /// Note that a STREAM frame has to be sent again. Never forgets one: ranges
        /// that touch are merged, and what the list cannot hold goes to Stream.lost.
        fn deferStreamRetx(self: *Self, stream_id: u62, offset: u64, len: u32, fin: bool) void {
            const st = self.streams.get(stream_id) orelse return;
            var range: stream_mod.ByteRange = .{ .offset = offset, .end = offset + len };
            var has_fin = fin;
            var kept: u8 = 0;
            for (self.stream_pending_retx[0..self.stream_pending_retx_count]) |p| {
                const end = @as(u64, p.offset) + p.len;
                if (p.stream_id == stream_id and p.offset <= range.end and end >= range.offset) {
                    range = .{ .offset = @min(range.offset, p.offset), .end = @max(range.end, end) };
                    has_fin = has_fin or p.fin;
                } else {
                    self.stream_pending_retx[kept] = p;
                    kept += 1;
                }
            }
            self.stream_pending_retx_count = kept;
            if (kept == MAX_PENDING_RETX) {
                st.addLost(range);
                self.stream_lost_pending = true;
                return;
            }
            self.stream_pending_retx[kept] = .{
                .stream_id = stream_id,
                .offset = @intCast(range.offset),
                .len = @intCast(range.end - range.offset),
                .fin = has_fin,
            };
            self.stream_pending_retx_count += 1;
        }

        fn streamRetxPending(self: *const Self) bool {
            return self.stream_pending_retx_count > 0 or self.stream_lost_pending;
        }

        /// Queue the lost stream ranges again, as far as the congestion window and
        /// the send queue allow. The rest waits for the next ACK or timer.
        fn drainPendingStreamRetx(self: *Self) void {
            if (!self.streamRetxPending() or self.isClosed()) return;
            var remaining: u8 = 0;
            for (self.stream_pending_retx[0..self.stream_pending_retx_count]) |p| {
                const st = self.streams.get(p.stream_id) orelse continue; // stream closed
                const range: stream_mod.ByteRange = .{ .offset = p.offset, .end = @as(u64, p.offset) + p.len };
                const rest = self.resendRange(st, range, p.fin, true) orelse continue;
                self.stream_pending_retx[remaining] = .{
                    .stream_id = p.stream_id,
                    .offset = @intCast(rest.offset),
                    .len = @intCast(rest.end - rest.offset),
                    .fin = p.fin,
                };
                remaining += 1;
            }
            self.stream_pending_retx_count = remaining;
            if (!self.stream_lost_pending) return;
            self.stream_lost_pending = false;
            var it = self.streams.iter();
            while (it.next()) |st| {
                const lost = st.lost orelse continue;
                st.lost = self.resendRange(st, lost, st.send_fin and lost.end == st.send_offset, true);
                if (st.lost != null) self.stream_lost_pending = true;
            }
        }

        /// Queue the parts of `range` that are not acknowledged, and the FIN at its
        /// end if `fin`. Returns what could not be queued. `cwnd_limited` keeps the
        /// queue within the congestion window; PTO probes are exempt (RFC 9002 §7.5).
        fn resendRange(self: *Self, st: *stream_mod.Stream, range: stream_mod.ByteRange, fin: bool, cwnd_limited: bool) ?stream_mod.ByteRange {
            // Before the 1-RTT keys only a client can send stream data, as 0-RTT.
            if (self.app_keys == null and (self.config.is_server or self.zero_rtt_keys == null)) return range;
            var buf: [MAX_SEND_PACKET_SIZE]u8 = undefined;
            const budget = self.maxDatagramSize() - (self.streamHeaderLen() + 16);
            // Whole multiples of the longest frame, so that a range is cut where the
            // frames were and no short remainder is left over.
            const whole: usize = @max(st.max_frame_len, 1);
            const max_data = @min(buf.len, @max(whole, MIN_RETX_DATA / whole * whole));
            const wants_fin = fin and st.owesFin();
            var rest = range;
            while (true) {
                const part = st.firstUnacked(rest);
                rest.offset = part.offset;
                if (part.offset == rest.end and !wants_fin) return null;
                const id = st.id;
                const offset: u62 = @intCast(part.offset);
                var n = st.getSendData(offset, buf[0..@min(max_data, part.end - part.offset)]);
                n -= streamFrameLen(id, offset, n) -| budget;
                const with_fin = wants_fin and offset + n == rest.end;
                if (n == 0 and !with_fin) return null; // never sent: the buffer ends here
                if (cwnd_limited and (self.bytes_queued + n + 64 > self.congestion.cwnd or self.streamDataWaits())) return rest;
                self.enqueueStreamFrame(id, offset, buf[0..n], with_fin) catch return rest;
                rest.offset += n;
                if (rest.offset == rest.end) return null;
            }
        }

        /// PTO probe: scan sent table for the oldest unacked 1-RTT packet with stream data
        /// and retransmit it. Returns true if a probe was sent. RFC 9002 §6.2 recommends
        /// including ack-eliciting data in PTO probes rather than just PING.
        pub fn probeUnackedStreamData(self: *Self) bool {
            const table = &self.loss.sent;
            const to_find = table.valid_per_epoch[2]; // 1-RTT epoch
            if (to_find == 0) return false;
            var found: u32 = 0;
            // Find the oldest valid 1-RTT packet with stream frame info.
            var best_pn: u64 = std.math.maxInt(u64);
            var best_idx: ?usize = null;
            for (table.slots, 0..) |slot, idx| {
                if (found >= to_find) break;
                if (!slot.valid or slot.epoch != 2) continue;
                found += 1;
                if (slot.in_flight and slot.pn < best_pn) {
                    // Pick this packet only if it still carries unacknowledged stream
                    // data or a FIN: an older one can be in flight although another
                    // copy of its data was acknowledged, and probing with it would
                    // send nothing. PTO probes the oldest packet that needs it.
                    const fi = table.frame_info[idx];
                    for (fi.frames[0..fi.count]) |frame_info| {
                        switch (frame_info) {
                            .stream => |s| {
                                const st = self.streams.get(s.stream_id) orelse continue;
                                const end = @as(u64, s.offset) + s.len;
                                if (st.firstUnacked(.{ .offset = s.offset, .end = end }).offset < end or (s.fin and st.owesFin())) {
                                    best_pn = slot.pn;
                                    best_idx = idx;
                                    break;
                                }
                            },
                            else => {},
                        }
                    }
                }
            }
            const idx = best_idx orelse return false;
            const fi = table.frame_info[idx];
            for (fi.frames[0..fi.count]) |frame_info| {
                switch (frame_info) {
                    .stream => |s| {
                        const st = self.streams.get(s.stream_id) orelse continue;
                        const queued = self.sq_tail;
                        _ = self.resendRange(st, .{ .offset = s.offset, .end = @as(u64, s.offset) + s.len }, s.fin, false);
                        if (self.sq_tail != queued) return true;
                    },
                    else => {},
                }
            }
            return false;
        }

        /// PTO fallback: send the start of the first hole of any stream that still has
        /// data, or only a FIN, that the peer has not acknowledged. It is used when no
        /// packet in flight carries such data, for example after the packets of an old
        /// path stopped counting as in flight. Data whose sent-table entry was reused
        /// is recovered in recoverEvicted. Returns true if a probe was queued; once
        /// everything is acknowledged it returns false.
        pub fn probeStalledStreamTail(self: *Self) bool {
            var it = self.streams.iter();
            while (it.next()) |st| {
                if (!st.hasUnacked()) continue;
                // One packet: the start of the first hole, or the FIN alone.
                var hole = st.firstUnacked(.{ .offset = st.send_acked, .end = st.send_offset });
                hole.end = @min(hole.end, hole.offset + MIN_RETX_DATA);
                const queued = self.sq_tail;
                _ = self.resendRange(st, hole, st.send_fin and hole.end == st.send_offset, false);
                if (self.sq_tail != queued) return true;
            }
            return false;
        }

        pub fn drainPendingCryptoRetx(self: *Self) void {
            if (self.crypto_pending_retx_count == 0) return;
            var remaining: u8 = 0;
            for (self.crypto_pending_retx[0..self.crypto_pending_retx_count]) |p| {
                const epoch = p.epoch;
                if (epoch == 2) {
                    self.queueNewSessionTicket() catch {
                        self.crypto_pending_retx[remaining] = p;
                        remaining += 1;
                    };
                    continue;
                }
                // Skip epochs whose keys are discarded, as recordSent does.
                if (epoch < self.firstLossEpoch()) continue;
                const max_chunk = self.maxDatagramSize() - self.cryptoOverhead(epoch);
                const data_len = self.crypto_send_saved_len[epoch];
                // Acknowledged parts are not sent again.
                const p_end = @min(@as(usize, p.offset) + p.len, data_len);
                const owed = self.crypto_acked[epoch].unacked(p.offset, p_end) orelse continue;
                const offset: u62 = @intCast(owed.start);
                const len: u16 = @intCast(p_end - owed.start);
                const chunk_len = @min(owed.end - owed.start, max_chunk);
                // Within the congestion window and the resend budget; what does not
                // fit waits.
                if (!self.mayResendCrypto(epoch) or
                    self.loss.bytes_in_flight + self.bytes_queued + chunk_len + 64 > self.congestion.cwnd)
                {
                    self.crypto_pending_retx[remaining] = p;
                    remaining += 1;
                    continue;
                }
                const chunk = self.crypto_send_saved[epoch][offset..][0..chunk_len];

                // Build and send CRYPTO frame for this lost chunk
                const crypto_frame_val: frame.Frame = .{ .crypto = .{ .offset = @intCast(offset), .data = chunk } };
                var fpos: usize = 0;
                fpos += frame.encodeFrame(self.pkt_scratch[fpos..], crypto_frame_val);

                // Send using the appropriate epoch's keys
                const result = if (epoch == 0)
                    self.sendCryptoChunkEpoch0(chunk, offset, fpos)
                else
                    self.sendCryptoChunkEpoch1(chunk, offset, fpos);

                const size = result catch {
                    // Send queue full — keep in queue and retry later
                    self.crypto_pending_retx[remaining] = p;
                    remaining += 1;
                    continue;
                };

                self.noteCryptoResent(epoch, size);

                // Successfully sent chunk_len bytes. If more remains, queue the next chunk.
                if (chunk_len < len) {
                    if (remaining < MAX_PENDING_RETX) {
                        self.crypto_pending_retx[remaining] = .{
                            .epoch = epoch,
                            .offset = @intCast(offset + chunk_len),
                            .len = @intCast(len - chunk_len),
                        };
                        remaining += 1;
                    }
                }
            }
            self.crypto_pending_retx_count = remaining;
        }

        fn sendCryptoChunkEpoch0(self: *Self, chunk: []const u8, offset: u62, fpos: usize) !usize {
            const packet_version = self.quic_version;
            const ik = if (packet_version == packet.QUIC_VERSION_2) blk: {
                const derived = crypto.deriveInitialKeys(self.first_initial_dcid[0..self.first_initial_dcid_len], packet.QUIC_VERSION_2);
                break :blk if (self.config.is_server) derived.server else derived.client;
            } else self.txInitialKeys();
            const pn = self.hot.tx_pn[0];
            self.hot.tx_pn[0] += 1;
            const ct_len = fpos + 16;
            const slot_buf = self.reserveInitialSlot(ct_len + 30) catch |err| {
                self.hot.tx_pn[0] -= 1;
                return err;
            };
            const retry_token_slice = self.retry_token[0..self.retry_token_len];
            const hdr_len = packet.encodeLongHeader(
                slot_buf,
                .initial,
                packet_version,
                self.peer_scid[0..self.peer_scid_len],
                self.ourScidBytes(),
                retry_token_slice,
                @intCast(pn),
                ct_len,
            );
            if (hdr_len + ct_len > self.maxDatagramSize()) {
                self.hot.tx_pn[0] -= 1;
                return error.PacketTooLarge;
            }
            crypto.encryptPayload(ik, pn, slot_buf[0..hdr_len], self.pkt_scratch[0..fpos], slot_buf[hdr_len..][0..ct_len]);
            crypto.applyHeaderProtection(ik, &slot_buf[0], slot_buf[hdr_len - 4 ..][0..4], slot_buf[hdr_len..][0..16]);
            self.commitSendSlot(hdr_len + ct_len);
            var fi = loss_recovery_mod.SentFrameInfo{};
            fi.frames[0] = .{ .crypto_frame = .{ .offset = @intCast(offset), .len = @intCast(chunk.len) } };
            fi.count = 1;
            self.storeSendMeta(pn, 0, hdr_len + ct_len, true, fi);
            return hdr_len + ct_len;
        }

        fn sendCryptoChunkEpoch1(self: *Self, chunk: []const u8, offset: u62, fpos: usize) !usize {
            const hk = self.txHsKeys() orelse return error.NoHandshakeKeys;
            const pn = self.hot.tx_pn[1];
            self.hot.tx_pn[1] += 1;
            const ct_len = fpos + 16;
            const slot_buf = try self.reserveHandshakeSlot(ct_len + 30);
            const hdr_len = packet.encodeLongHeader(
                slot_buf,
                .handshake,
                self.quic_version,
                self.peer_scid[0..self.peer_scid_len],
                self.ourScidBytes(),
                &.{},
                @intCast(pn),
                ct_len,
            );
            if (hdr_len + ct_len > self.maxDatagramSize()) {
                self.hot.tx_pn[1] -= 1;
                return error.PacketTooLarge;
            }
            crypto.encryptPayload(hk, pn, slot_buf[0..hdr_len], self.pkt_scratch[0..fpos], slot_buf[hdr_len..][0..ct_len]);
            crypto.applyHeaderProtection(hk, &slot_buf[0], slot_buf[hdr_len - 4 ..][0..4], slot_buf[hdr_len..][0..16]);
            self.commitSendSlot(hdr_len + ct_len);
            var fi = loss_recovery_mod.SentFrameInfo{};
            fi.frames[0] = .{ .crypto_frame = .{ .offset = @intCast(offset), .len = @intCast(chunk.len) } };
            fi.count = 1;
            self.storeSendMeta(pn, 1, hdr_len + ct_len, true, fi);
            return hdr_len + ct_len;
        }

        // -----------------------------------------------------------------------
        // Send queue helpers
        // -----------------------------------------------------------------------

        /// The packet queued last is a reply sent before there is a peer address
        /// (Retry, Version Negotiation): it goes to the source of the datagram.
        fn noteReplyAddr(self: *Self) void {
            self.sq_meta[(self.sq_tail -% 1) & (SEND_QUEUE_DEPTH - 1)].dest = self.rx.src;
        }

        pub fn enqueueSend(self: *Self, data: []const u8) !void {
            const slot_buf = try self.reserveSendSlot(data.len);
            const n = @min(data.len, MAX_SEND_PACKET_SIZE);
            @memcpy(slot_buf[0..n], data[0..n]);
            self.commitSendSlot(n);
        }

        /// Number of packets in the send queue. sq_head and sq_tail are positions
        /// modulo 2^@bitSizeOf(usize) and either can wrap: moveLastToFront() lowers
        /// sq_head. Only their wrapping difference, at most SEND_QUEUE_DEPTH, and
        /// equality are meaningful, so never order them with `<`. Slot indexes stay
        /// continuous across the wrap because the depth is a power of two.
        pub fn sendQueueLen(self: *const Self) usize {
            return self.sq_tail -% self.sq_head;
        }

        /// True when the anti-amplification limit applies to the peer address. It
        /// does not before anything was received from a peer or validated.
        fn addressLimited(self: *const Self) bool {
            return !self.path_validated and
                (self.bytes_unvalidated_recv > 0 or self.validated_peer_addr != null);
        }

        /// Largest datagram we send: what a queue slot holds, within the limit of
        /// the peer (RFC 9000 §18.2). Stream data needs about 50 bytes of it for
        /// headers and the AEAD tag.
        pub fn maxDatagramSize(self: *const Self) usize {
            return @min(MAX_SEND_PACKET_SIZE, self.peer_max_udp_payload);
        }

        /// Reserve the next send queue slot for zero-copy writes.
        /// Returns a pointer to the slot's buffer.  The caller writes
        /// directly into it (e.g. header encoding + AEAD encryption),
        /// then calls commitSendSlot() with the actual length.
        /// Checks queue capacity and amplification limit.
        fn reserveSendSlot(self: *Self, size: usize) ![]u8 {
            if (self.isClosed() and !self.queueing_close) return error.ConnectionClosed;
            if (self.sendQueueLen() >= SEND_QUEUE_DEPTH) return error.SendQueueFull;

            var charged: usize = 0;
            if (self.addressLimited()) {
                const new_sent = self.bytes_unvalidated_sent +| size;
                if (new_sent > self.bytes_unvalidated_recv *| 3) {
                    return error.AmplificationLimitExceeded;
                }
                self.bytes_unvalidated_sent = new_sent;
                charged = size;
            }
            const idx = self.sq_tail & (SEND_QUEUE_DEPTH - 1);
            self.sq_meta[idx].charged = @intCast(@min(charged, 0xffff));
            return &self.sq[idx].buf;
        }

        /// Reserve a slot for an ack-eliciting Initial packet. send() pads its
        /// datagram to 1200 bytes, so at least that much is counted.
        fn reserveInitialSlot(self: *Self, size: usize) ![]u8 {
            return self.reserveSendSlot(@max(size, 1200));
        }

        /// Reserve a slot for a Handshake CRYPTO packet. One that fits in the PADDING
        /// of the Initial queued before it is already counted.
        fn reserveHandshakeSlot(self: *Self, size: usize) ![]u8 {
            const padding = self.countedPadding();
            return self.reserveSendSlot(if (size <= padding) 0 else size);
        }

        /// Bytes of PADDING already counted for the datagram of the last queued
        /// packet, which send() can fill with a Handshake packet instead.
        fn countedPadding(self: *const Self) usize {
            if (self.path_validated or self.sq_head == self.sq_tail) return 0;
            const idx = (self.sq_tail -% 1) & (SEND_QUEUE_DEPTH - 1);
            const meta = self.sq_meta[idx];
            if (meta.epoch != 0 or !meta.ack_eliciting or meta.uncounted) return 0;
            return @min(meta.charged, 1200) -| self.sq[idx].len;
        }

        /// Room for a CRYPTO packet of `epoch`: its data gets this less
        /// cryptoOverhead(). 0 when the anti-amplification limit allows none.
        fn cryptoPacketRoom(self: *const Self, epoch: u8) usize {
            if (!self.addressLimited()) return self.maxDatagramSize();
            // The reservation also has the frame header and the AEAD tag on top of
            // the data and the overhead.
            const framing = 32;
            const room = (self.bytes_unvalidated_recv *| 3) -| self.bytes_unvalidated_sent;
            if (epoch == 0) {
                if (room < 1200) return 0;
            } else {
                // Fill the Initial datagram first: its PADDING is counted already.
                const padding = self.countedPadding() -| framing;
                if (padding > self.cryptoOverhead(epoch)) return padding;
            }
            return @intCast(@min(room -| framing, self.maxDatagramSize()));
        }

        /// Commit a previously reserved send slot with the actual packet length.
        fn commitSendSlot(self: *Self, len: usize) void {
            self.sq[self.sq_tail & (SEND_QUEUE_DEPTH - 1)].len = len;
            self.sq_meta[self.sq_tail & (SEND_QUEUE_DEPTH - 1)].uncounted = false;
            self.sq_tail +%= 1;
        }

        /// Encode an ACK of `epoch` into `out`. 0 when there is nothing to acknowledge.
        fn encodeAck(self: *const Self, epoch: u8, out: []u8) usize {
            // RFC 9000 §13.2: only send ACKs if we've actually received packets in this epoch.
            if (!self.hot.rx_pn_valid[epoch]) return 0;

            const recorded = self.rx_pn_bitmap[epoch] & ~self.rx_pn_unrecorded[epoch];
            if (recorded == 0) return 0;
            const skip: u6 = @intCast(@ctz(recorded));

            // Build ACK ranges from the received-packet bitmap so that the peer can
            // precisely identify which packets we have (and have not) received
            // (RFC 9000 §13.2). Packets whose STREAM or CRYPTO data was not recorded
            // are left out, so the peer sends that data again.
            var ack_ranges: [32]frame.AckRange = undefined;
            const ack_range_count = buildAckRangesFromBitmap(recorded >> skip, &ack_ranges);

            // Include ACK-ECN frame with actual ECN counts received from peer (RFC 9000 §13.2.1).
            // ecn_ect0_recv and ecn_ce_recv are populated by receive() based on ecn_bits parameter.
            const ack_frame_data: frame.Frame = .{
                .ack = .{
                    .largest_acked = @intCast(self.hot.rx_pn[epoch] - skip),
                    .ack_delay = 0,
                    .ranges = ack_ranges,
                    .range_count = ack_range_count,
                    .ect0 = @intCast(@min(self.ecn_ect0_recv[epoch], std.math.maxInt(u62))),
                    .ect1 = 0, // We don't track ECT(1), only ECT(0)
                    .ecn_ce = @intCast(@min(self.ecn_ce_recv[epoch], std.math.maxInt(u62))),
                    .has_ecn = true,
                },
            };
            return frame.encodeFrame(out, ack_frame_data);
        }

        /// Send an encrypted ACK frame for the given epoch.
        /// epoch 0 = Initial (long header, TX initial keys)
        /// epoch 1 = Handshake (long header, TX handshake keys)
        /// epoch 2 = 1-RTT (short header, TX app keys)
        /// ACK frames are not ack-eliciting (RFC 9002 §2), so ack_eliciting=false.
        ///
        /// Until a new peer address is validated, the 1-RTT ACK goes only in the
        /// datagram of a PATH_CHALLENGE. The address limit may leave no room to send
        /// the challenge again: a peer that got an ACK alone would have nothing left
        /// to retransmit, and would send nothing that raises the limit. A datagram
        /// of the peer does not repeat a challenge that has been sent with an ACK:
        /// that is left to the timers, which back off (RFC 9000 §8.2.1). Then the
        /// ACK waits for the next challenge or for the validation.
        pub fn sendEncryptedAck(self: *Self, epoch: u8) !void {
            if (epoch == 2 and !self.path_validated) {
                if (self.pending_path_challenge != null) {
                    // Without a validation timer the challenge is still spaced out.
                    const untimed = self.path_validation_deadline_ns == null and
                        self.current_time_ns >= self.path_challenge_resend_ns;
                    if (!self.path_challenge_due and !untimed and !self.challengeQueued()) return;
                    if (untimed) {
                        const pto: i64 = @intCast(@min(self.loss.rtt.ptoBase(self.cached_max_ack_delay_ns), PATH_CHALLENGE_MAX_INTERVAL_NS));
                        const interval = @max(self.path_challenge_interval_ns, pto);
                        self.path_challenge_resend_ns = self.current_time_ns +| interval;
                        self.path_challenge_interval_ns = @min(interval *| 2, PATH_CHALLENGE_MAX_INTERVAL_NS);
                    }
                    return self.queueChallenge();
                }
            }
            const fpos = self.encodeAck(epoch, &self.pkt_scratch);
            if (fpos == 0) return;

            switch (epoch) {
                0 => {
                    // Initial packet: Long Header, epoch 0 keys
                    // RFC 9369: If configured for V2, respond with V2 Initial and V2 keys.
                    // Re-derive V2 keys if needed; otherwise use V1 keys derived earlier.
                    const packet_version = self.quic_version; // V2 if configured, V1 otherwise
                    const ik = if (packet_version == packet.QUIC_VERSION_2) blk: {
                        const derived = crypto.deriveInitialKeys(self.first_initial_dcid[0..self.first_initial_dcid_len], packet.QUIC_VERSION_2);
                        break :blk if (self.config.is_server) derived.server else derived.client;
                    } else self.txInitialKeys();
                    const pn = self.hot.tx_pn[0];
                    self.hot.tx_pn[0] += 1;
                    const ct_len = fpos + 16;
                    const slot_buf = try self.reserveSendSlot(ct_len + 100);
                    const hdr_len = packet.encodeLongHeader(
                        slot_buf,
                        .initial,
                        packet_version,
                        self.peer_scid[0..self.peer_scid_len],
                        self.ourScidBytes(),
                        self.retry_token[0..self.retry_token_len],
                        @intCast(pn),
                        ct_len, // payload_len = ciphertext + AEAD tag (RFC 9000 §17.2)
                    );
                    if (hdr_len + ct_len > self.maxDatagramSize()) return error.PacketTooLarge;
                    crypto.encryptPayload(ik, pn, slot_buf[0..hdr_len], self.pkt_scratch[0..fpos], slot_buf[hdr_len..][0..ct_len]);
                    crypto.applyHeaderProtection(ik, &slot_buf[0], slot_buf[hdr_len - 4 ..][0..4], slot_buf[hdr_len..][0..16]);
                    self.commitSendSlot(hdr_len + ct_len);
                    var fi = loss_recovery_mod.SentFrameInfo{};
                    fi.count = 0; // ACK is not ack-eliciting; no frame info tracked
                    self.storeSendMeta(pn, 0, hdr_len + ct_len, false, fi);
                },
                1 => {
                    // Handshake packet: Long Header, handshake keys
                    const hk = self.txHsKeys() orelse return;
                    const pn = self.hot.tx_pn[1];
                    self.hot.tx_pn[1] += 1;
                    const ct_len = fpos + 16;
                    const slot_buf = try self.reserveSendSlot(ct_len + 100);
                    const hdr_len = packet.encodeLongHeader(
                        slot_buf,
                        .handshake,
                        self.quic_version,
                        self.peer_scid[0..self.peer_scid_len],
                        self.ourScidBytes(),
                        &.{},
                        @intCast(pn),
                        ct_len, // payload_len = ciphertext + AEAD tag (RFC 9000 §17.2)
                    );
                    if (hdr_len + ct_len > self.maxDatagramSize()) return error.PacketTooLarge;
                    crypto.encryptPayload(hk, pn, slot_buf[0..hdr_len], self.pkt_scratch[0..fpos], slot_buf[hdr_len..][0..ct_len]);
                    crypto.applyHeaderProtection(hk, &slot_buf[0], slot_buf[hdr_len - 4 ..][0..4], slot_buf[hdr_len..][0..16]);
                    self.commitSendSlot(hdr_len + ct_len);
                    var fi = loss_recovery_mod.SentFrameInfo{};
                    fi.count = 0;
                    self.storeSendMeta(pn, 1, hdr_len + ct_len, false, fi);
                },
                2 => {
                    // 1-RTT packet: Short Header, app keys
                    var fi = loss_recovery_mod.SentFrameInfo{};
                    fi.count = 0;
                    _ = try self.sendShortHeaderPacket(fpos, fi, false);
                },
                else => return,
            }
        }

        // -----------------------------------------------------------------------
        // 1-RTT packet send helper
        // -----------------------------------------------------------------------

        /// Encrypt the frame payload in pkt_scratch[0..plaintext_len], wrap in a
        /// 1-RTT Short Header packet, and enqueue for sending.
        /// Optionally tracks the packet for loss recovery and updates PTO.
        ///
        /// `plaintext_len`:  bytes of frame data already serialized in pkt_scratch.
        /// `fi`:             frame info for loss tracking; null = don't track (e.g. PATH_RESPONSE).
        /// `ack_eliciting`:  whether this packet is ack-eliciting (for loss recovery).
        ///
        /// Returns the packet number used, or error on failure.
        /// On PacketTooLarge, reverts tx_pn so no PN is wasted.
        pub fn sendShortHeaderPacket(self: *Self, plaintext_len: usize, fi: ?loss_recovery_mod.SentFrameInfo, ack_eliciting: bool) !u64 {
            const ak = self.app_keys orelse return error.NoAppKeys;

            const pn = self.hot.tx_pn[2];
            // The sent table keeps a packet until it is acknowledged or lost. Only a
            // probe may push one out.
            if (ack_eliciting and !self.probing and self.sentTableFull()) return error.SentTableFull;
            self.hot.tx_pn[2] += 1;
            errdefer self.hot.tx_pn[2] -= 1;

            const ct_len = plaintext_len + 16;
            // Reserve a send queue slot and encrypt directly into it,
            // eliminating a ~1452-byte memcpy per packet.
            const slot_buf = try self.reserveSendSlot(ct_len + 5 + self.peer_scid_len);
            const hdr_len = packet.encodeShortHeader(slot_buf, self.peer_scid[0..self.peer_scid_len], @intCast(pn), self.current_key_phase);
            if (hdr_len + ct_len > self.maxDatagramSize()) return error.PacketTooLarge;
            const tx_keys = if (self.config.is_server) ak.server else ak.client;
            crypto.encryptPayload(tx_keys, pn, slot_buf[0..hdr_len], self.pkt_scratch[0..plaintext_len], slot_buf[hdr_len..][0..ct_len]);
            crypto.applyHeaderProtection(tx_keys, &slot_buf[0], slot_buf[hdr_len - 4 ..][0..4], slot_buf[hdr_len..][0..16]);
            const out_len = hdr_len + ct_len;
            self.commitSendSlot(out_len);

            self.storeSendMeta(pn, 2, out_len, ack_eliciting, fi orelse .{});

            // RFC 9001 §6.6: account this packet against the current app send key and
            // force a key update once the AEAD's confidentiality limit is reached. The
            // packet above used the old key correctly; any rotation takes effect on the
            // NEXT send.
            self.app_tx_pkts += 1;
            self.enforceConfidentialityLimit();
            return pn;
        }

        /// RFC 9001 §6.6: once the number of packets encrypted under the current 1-RTT
        /// key reaches the negotiated AEAD's confidentiality limit, the key MUST NOT be
        /// used again. Proactively initiate a key update so the connection can continue;
        /// rotateKeys() resets app_tx_pkts. If an update is already in flight (the peer
        /// has not yet confirmed a prior one) we cannot rotate again, so close with
        /// AEAD_LIMIT_REACHED (0x0f) rather than overrun the limit. In practice the
        /// close path is unreachable: a pending update is confirmed within ~1 RTT, long
        /// before another confidentiality-limit worth of packets can be sent.
        fn enforceConfidentialityLimit(self: *Self) void {
            if (self.app_keys == null) return;
            const limit = crypto.confidentialityLimit(self.tls_state.negotiatedCipher());
            if (self.app_tx_pkts < limit) return;
            if (!self.key_update_pending) {
                self.initiateKeyUpdate() catch {};
            } else {
                self.close(0x0f, false, "") catch {};
            }
        }

        /// RFC 9001 §6.6: record one received packet that failed AEAD authentication and,
        /// once the running total across all secret keys exceeds the negotiated AEAD's
        /// integrity limit, immediately close with AEAD_LIMIT_REACHED (0x0f) — the
        /// forgery-flood safeguard. Counted for the Handshake, 0-RTT, and 1-RTT epochs;
        /// Initial-epoch failures are excluded because Initial keys are publicly derivable
        /// from the connection ID, so a failure there is not a forgery attempt against a
        /// secret key. Stateless resets are handled before this is called, so they are not
        /// counted. The limit is astronomically high (2^52 for AES-128-GCM), so a legitimate
        /// lossy/reordered connection never approaches it — only a sustained forgery flood.
        fn recordAuthFailure(self: *Self) void {
            self.aead_auth_failures +|= 1;
            if (self.aead_auth_failures > crypto.integrityLimit(self.tls_state.negotiatedCipher())) {
                self.close(0x0f, false, "") catch {};
            }
        }

        pub fn queuePing(self: *Self) !void {
            var pos = frame.encodeFrame(&self.pkt_scratch, .ping);
            pos += frame.encodeFrame(self.pkt_scratch[pos..], .{ .padding = MIN_APP_PROBE_PAYLOAD - pos });
            var fi = loss_recovery_mod.SentFrameInfo{};
            fi.frames[0] = .ping;
            fi.count = 1;
            _ = try self.sendShortHeaderPacket(pos, fi, true);
        }

        /// Queue a PING in an Initial packet. send() pads it to 1200 bytes.
        fn queueInitialPing(self: *Self) !void {
            const packet_version = self.quic_version;
            const ik = if (packet_version == packet.QUIC_VERSION_2)
                crypto.deriveInitialKeys(self.first_initial_dcid[0..self.first_initial_dcid_len], packet_version).client
            else
                self.txInitialKeys();
            const fpos = frame.encodeFrame(self.pkt_scratch[0..], .ping);
            const pn = self.hot.tx_pn[0];
            const ct_len = fpos + 16;
            const slot_buf = try self.reserveInitialSlot(ct_len + 100);
            self.hot.tx_pn[0] += 1;
            const hdr_len = packet.encodeLongHeader(
                slot_buf,
                .initial,
                packet_version,
                self.peer_scid[0..self.peer_scid_len],
                self.ourScidBytes(),
                self.retry_token[0..self.retry_token_len],
                @intCast(pn),
                ct_len,
            );
            crypto.encryptPayload(ik, pn, slot_buf[0..hdr_len], self.pkt_scratch[0..fpos], slot_buf[hdr_len..][0..ct_len]);
            crypto.applyHeaderProtection(ik, &slot_buf[0], slot_buf[hdr_len - 4 ..][0..4], slot_buf[hdr_len..][0..16]);
            self.commitSendSlot(hdr_len + ct_len);
            var fi = loss_recovery_mod.SentFrameInfo{};
            fi.frames[0] = .ping;
            fi.count = 1;
            self.storeSendMeta(pn, 0, hdr_len + ct_len, true, fi);
        }

        /// Queue a PING in a Handshake packet. Nothing is queued without Handshake
        /// keys.
        fn queueHandshakePing(self: *Self) !void {
            const hk = self.txHsKeys() orelse return;
            const fpos = frame.encodeFrame(self.pkt_scratch[0..], .ping);
            const pn = self.hot.tx_pn[1];
            const ct_len = fpos + 16;
            const slot_buf = try self.reserveHandshakeSlot(ct_len + 100);
            self.hot.tx_pn[1] += 1;
            const hdr_len = packet.encodeLongHeader(
                slot_buf,
                .handshake,
                self.quic_version,
                self.peer_scid[0..self.peer_scid_len],
                self.ourScidBytes(),
                &.{},
                @intCast(pn),
                ct_len,
            );
            crypto.encryptPayload(hk, pn, slot_buf[0..hdr_len], self.pkt_scratch[0..fpos], slot_buf[hdr_len..][0..ct_len]);
            crypto.applyHeaderProtection(hk, &slot_buf[0], slot_buf[hdr_len - 4 ..][0..4], slot_buf[hdr_len..][0..16]);
            self.commitSendSlot(hdr_len + ct_len);
            var fi = loss_recovery_mod.SentFrameInfo{};
            fi.frames[0] = .ping;
            fi.count = 1;
            self.storeSendMeta(pn, 1, hdr_len + ct_len, true, fi);
        }

        /// Queue a PMTUD probe: a PING frame padded to target_size.
        /// Only works in 1-RTT (post-handshake); pre-handshake probes are not supported.
        /// Determine the next MTU size to probe. Probes: 1200 → 1500 → 2048 → 4096 → MAX_PACKET_SIZE,
        /// but never more than the peer accepts.
        pub fn getNextPmtudSize(self: *const Self) u16 {
            const next: u16 = switch (self.path_mtu) {
                0...1199 => 1200,
                1200...1499 => 1500,
                1500...2047 => 2048,
                2048...4095 => 4096,
                else => @min(@as(u16, 65535), self.path_mtu *| 2), // exponential growth beyond 4096
            };
            return @min(next, self.peer_max_udp_payload);
        }

        pub fn queuePmtudProbe(self: *Self, target_size: u16) !void {
            if (self.app_keys == null) return error.InvalidState;
            if (target_size < 1200 or target_size > 65535) return error.InvalidSize;
            if (target_size > self.maxDatagramSize()) return error.PacketTooLarge;

            var pos: usize = 0;
            pos += frame.encodeFrame(self.pkt_scratch[pos..], .ping);

            // Pad to exact target_size: header(1+scid_len+4) + plaintext + AEAD(16) = target_size
            const short_hdr_len: usize = 1 + self.peer_scid_len + 4;
            const max_plaintext = if (target_size > short_hdr_len + 16)
                target_size - short_hdr_len - 16
            else
                @as(usize, 1);
            if (max_plaintext > pos) {
                pos += frame.encodeFrame(self.pkt_scratch[pos..], .{ .padding = max_plaintext - pos });
            }

            var fi = loss_recovery_mod.SentFrameInfo{};
            fi.frames[0] = .ping;
            fi.count = 1;
            const pn = try self.sendShortHeaderPacket(pos, fi, true);

            self.pmtud_probing = .{
                .target_size = target_size,
                .packet_number = pn,
                .epoch = 2,
                .sent_ns = self.current_time_ns,
            };
        }

        /// Build and send a NewSessionTicket in a 1-RTT CRYPTO frame (post-handshake).
        fn sendNewSessionTicket(self: *Self) !void {
            if (self.nst_saved_len == 0) {
                self.nst_saved_len = switch (self.tls_state) {
                    .server => |*s| blk: {
                        s.current_time_ns = self.current_time_ns;
                        break :blk @intCast(s.buildNewSessionTicket(&self.nst_saved));
                    },
                    .client => return, // client never sends NST
                };
                self.crypto_send_offset[2] += self.nst_saved_len;
            }
            try self.queueNewSessionTicket();
        }

        /// Queue the saved NewSessionTicket. It is the only CRYPTO data we send in
        /// 1-RTT packets, so its offset is always 0.
        fn queueNewSessionTicket(self: *Self) !void {
            const data = self.nst_saved[0..self.nst_saved_len];
            if (data.len == 0) return;
            const fpos = frame.encodeFrame(&self.pkt_scratch, .{ .crypto = .{ .offset = 0, .data = data } });
            var fi = loss_recovery_mod.SentFrameInfo{ .count = 1 };
            fi.frames[0] = .{ .crypto_frame = .{ .offset = 0, .len = self.nst_saved_len } };
            _ = try self.sendShortHeaderPacket(fpos, fi, true);
        }

        /// Send HANDSHAKE_DONE and advertise the alternate CID if needed.
        /// A retransmit does not restart the idle timer once an ack-eliciting packet
        /// has left since the last receive: see idle_sent_ae.
        fn queueHandshakeDone(self: *Self, is_retransmit: bool) !void {
            _ = is_retransmit;
            var pos: usize = 0;
            pos += frame.encodeFrame(self.pkt_scratch[pos..], .handshake_done);
            const advertise_alt = self.config.preferred_addr_ipv4 == null and !self.alt_local_cid_retired;
            if (advertise_alt) {
                const cid = PeerCid.init(&self.alt_local_cid.bytes);
                pos += frame.encodeFrame(self.pkt_scratch[pos..], .{ .new_connection_id = .{
                    .sequence_number = 1,
                    .retire_prior_to = 0,
                    .cid = cid.bytes,
                    .cid_len = cid.len,
                    .stateless_reset_token = self.alt_local_reset_token,
                } });
            }

            var fi = loss_recovery_mod.SentFrameInfo{};
            fi.frames[0] = .handshake_done;
            fi.count = 1;
            const pn = try self.sendShortHeaderPacket(pos, fi, true);
            if (advertise_alt) self.alt_local_cid_issued = true;
            self.handshake_done_pn = pn;
            // Arm the HSDONE retransmit timer: if this HSDONE is not ACKed by the
            // next PTO interval (or 200ms fallback), re-queue it.  This ensures
            // retransmission even when bytes_in_flight drops to 0 after the transfer
            // completes, which disarms the PTO timer.
            const pto_ns = self.loss.ptoDeadline(self.cached_max_ack_delay_ns) orelse
                (self.current_time_ns + 200_000_000);
            self.hsdone_retransmit_deadline_ns = pto_ns;
        }

        pub fn queueTlsOutput(self: *Self, tls_data: []const u8) !void {
            if (tls_data.len == 0) return;

            // RFC 9001 §4.1.3: epoch routing for TLS output.
            // Server: ServerHello → Initial, EE+Cert+CV+Finished → Handshake.
            // Client: ClientHello → Initial, ClientFinished → Handshake.
            const sh_end: usize = blk: {
                if (!self.config.is_server) {
                    // Client mode: ClientHello (0x01) → Initial, Finished (0x14) → Handshake.
                    if (tls_data.len >= 1 and tls_data[0] == 0x14) {
                        break :blk 0; // All data goes to Handshake epoch
                    }
                    break :blk tls_data.len; // All data goes to Initial epoch (ClientHello)
                }
                // Server mode: split at ServerHello boundary.
                if (tls_data.len >= 4 and tls_data[0] == 0x02) { // SERVER_HELLO
                    const body_len: usize =
                        (@as(usize, tls_data[1]) << 16) |
                        (@as(usize, tls_data[2]) << 8) |
                        @as(usize, tls_data[3]);
                    break :blk @min(4 + body_len, tls_data.len);
                }
                // Unexpected format — treat all data as Initial (graceful fallback).
                break :blk tls_data.len;
            };

            // Initial epoch: ServerHello, or a ClientHello, which can take more than
            // one packet.
            var sent: usize = 0;
            while (sent < sh_end) {
                const n = self.sendCryptoChunk(tls_data[sent..sh_end], 0) catch 0;
                // No room for the rest: keep it, and the data after it, until there is.
                if (n == 0) {
                    self.deferInitialCrypto(tls_data[sent..sh_end]);
                    self.bufferHsCrypto(tls_data[sh_end..]);
                    return;
                }
                sent += n;
            }

            // Handshake epoch: EncryptedExtensions + Certificate + CertificateVerify + Finished.
            while (sent < tls_data.len) {
                const prev_sent = sent;
                const n = self.sendCryptoChunk(tls_data[sent..], 1) catch {
                    // If sending fails (e.g., amplification limit or packet too large),
                    // buffer remainder for retry when budget grows
                    self.bufferHsCrypto(tls_data[sent..]);
                    return;
                };
                sent += n;
                if (sent == prev_sent) {
                    // Amplification limit hit — buffer remainder for retry when budget grows
                    self.bufferHsCrypto(tls_data[sent..]);
                    break;
                }
            }
        }

        /// Keep Handshake CRYPTO for flushPendingHsCrypto().
        fn bufferHsCrypto(self: *Self, data: []const u8) void {
            const copy_len = @min(data.len, self.tls_pending_hs.len);
            @memcpy(self.tls_pending_hs[0..copy_len], data[0..copy_len]);
            self.tls_pending_hs_len = copy_len;
            self.tls_pending_hs_offset = 0;
        }

        /// Keep Initial CRYPTO data for drainPendingCryptoRetx().
        fn deferInitialCrypto(self: *Self, data: []const u8) void {
            const offset: usize = self.crypto_send_saved_len[0];
            if (self.crypto_pending_retx_count >= MAX_PENDING_RETX) return;
            if (offset + data.len > self.crypto_send_saved[0].len) return;
            @memcpy(self.crypto_send_saved[0][offset..][0..data.len], data);
            self.crypto_send_saved_len[0] = @intCast(offset + data.len);
            self.crypto_send_offset[0] += data.len;
            self.crypto_pending_retx[self.crypto_pending_retx_count] = .{
                .epoch = 0,
                .offset = @intCast(offset),
                .len = @intCast(data.len),
            };
            self.crypto_pending_retx_count += 1;
        }

        /// Encrypt and enqueue up to one packet worth of CRYPTO data in `epoch`
        /// (0 = Initial, 1 = Handshake).  Returns the number of data bytes consumed.
        /// Bytes reserved per CRYPTO packet for header, frame header and AEAD
        /// tag: 100, plus the Retry token a client's Initial echoes.
        fn cryptoOverhead(self: *const Self, epoch: u8) usize {
            return 100 + if (epoch == 0) @as(usize, self.retry_token_len) else 0;
        }

        fn sendCryptoChunk(self: *Self, data: []const u8, epoch: u8) !usize {
            // Per-packet data limit: maxDatagramSize() minus overhead.
            // Header worst case: 1 (first) + 4 (version) + 1 (DCID len) + 20 (DCID max) +
            //                    1 (SCID len) + 20 (SCID max) + 3 (token len varint) +
            //                    2 (length varint) + 4 (pn) = ~56-67B
            // CRYPTO frame: 1 (type) + varint(offset, 1-8B) + varint(length, 1-2B) = 3-11B
            // AEAD tag: 16B
            // Worst case total: 67 + 11 + 16 = 94B
            // Safe margin: 100B to account for all variabilities, plus any
            // Retry token an Initial carries.
            const OVERHEAD = self.cryptoOverhead(epoch);

            // When amplification-limited, cap packet size to remaining budget so we
            // can still send partial chunks instead of failing entirely.  This is
            // critical for flushPendingHsCrypto: the 9-cert chain in amplificationlimit
            // generates ~8KB of Handshake CRYPTO, and the remaining budget after the
            // initial flight may only be ~500 bytes — too small for a full 1352-byte chunk.
            const effective_max = self.cryptoPacketRoom(epoch);
            if (effective_max <= OVERHEAD) return 0;
            const max_chunk = effective_max - OVERHEAD;
            const chunk_len = @min(data.len, max_chunk);
            const chunk = data[0..chunk_len];

            const tls_offset = self.crypto_send_offset[epoch];
            const crypto_frame_val: frame.Frame = .{ .crypto = .{
                .offset = @intCast(tls_offset),
                .data = chunk,
            } };
            var fpos: usize = 0;
            fpos += frame.encodeFrame(self.pkt_scratch[fpos..], crypto_frame_val);

            switch (epoch) {
                0 => {
                    const packet_version = self.quic_version;
                    const ik = if (packet_version == packet.QUIC_VERSION_2) blk: {
                        const derived = crypto.deriveInitialKeys(self.first_initial_dcid[0..self.first_initial_dcid_len], packet.QUIC_VERSION_2);
                        break :blk if (self.config.is_server) derived.server else derived.client;
                    } else self.txInitialKeys();
                    const pn = self.hot.tx_pn[0];
                    self.hot.tx_pn[0] += 1;
                    const ct_len = fpos + 16;
                    const slot_buf = self.reserveInitialSlot(ct_len + 100) catch |err| {
                        if (err == error.AmplificationLimitExceeded) {
                            self.hot.tx_pn[0] -= 1;
                            return 0;
                        }
                        return err;
                    };
                    const hdr_len = packet.encodeLongHeader(
                        slot_buf,
                        .initial,
                        packet_version,
                        self.peer_scid[0..self.peer_scid_len],
                        self.ourScidBytes(),
                        self.retry_token[0..self.retry_token_len],
                        @intCast(pn),
                        ct_len,
                    );
                    if (hdr_len + ct_len > self.maxDatagramSize()) return error.PacketTooLarge;
                    crypto.encryptPayload(ik, pn, slot_buf[0..hdr_len], self.pkt_scratch[0..fpos], slot_buf[hdr_len..][0..ct_len]);
                    crypto.applyHeaderProtection(ik, &slot_buf[0], slot_buf[hdr_len - 4 ..][0..4], slot_buf[hdr_len..][0..16]);
                    self.commitSendSlot(hdr_len + ct_len);
                    var fi = loss_recovery_mod.SentFrameInfo{};
                    fi.frames[0] = .{ .crypto_frame = .{
                        .offset = @intCast(tls_offset),
                        .len = @intCast(@min(chunk_len, 0xffff)),
                    } };
                    fi.count = 1;
                    self.crypto_send_offset[0] += chunk_len;
                    self.storeSendMeta(pn, 0, hdr_len + ct_len, true, fi);
                },
                1 => {
                    const hk = self.txHsKeys() orelse return error.NoHandshakeKeys;
                    const pn = self.hot.tx_pn[1];
                    self.hot.tx_pn[1] += 1;
                    const ct_len = fpos + 16;
                    const slot_buf = self.reserveHandshakeSlot(ct_len + 100) catch |err| {
                        if (err == error.AmplificationLimitExceeded) {
                            self.hot.tx_pn[1] -= 1;
                            return 0;
                        }
                        return err;
                    };
                    // RFC 9369: Send Handshake packet with negotiated version.
                    // Keys are derived from client's version for compatibility.
                    const hdr_len = packet.encodeLongHeader(
                        slot_buf,
                        .handshake,
                        self.quic_version,
                        self.peer_scid[0..self.peer_scid_len],
                        self.ourScidBytes(),
                        &.{},
                        @intCast(pn),
                        ct_len,
                    );
                    if (hdr_len + ct_len > self.maxDatagramSize()) return error.PacketTooLarge;
                    crypto.encryptPayload(hk, pn, slot_buf[0..hdr_len], self.pkt_scratch[0..fpos], slot_buf[hdr_len..][0..ct_len]);
                    crypto.applyHeaderProtection(hk, &slot_buf[0], slot_buf[hdr_len - 4 ..][0..4], slot_buf[hdr_len..][0..16]);
                    self.commitSendSlot(hdr_len + ct_len);
                    var fi = loss_recovery_mod.SentFrameInfo{};
                    fi.frames[0] = .{ .crypto_frame = .{
                        .offset = @intCast(tls_offset),
                        .len = @intCast(@min(chunk_len, 0xffff)),
                    } };
                    fi.count = 1;
                    self.crypto_send_offset[1] += chunk_len;
                    self.storeSendMeta(pn, 1, hdr_len + ct_len, true, fi);
                },
                else => unreachable,
            }
            // Save chunk for potential PTO retransmission (epochs 0 and 1 only).
            // The buffer is sized to match the TLS out_buf (8192 bytes); overflow is impossible
            // as long as processCrypto writes into an [8192]u8 output buffer (see processCryptoFrame).
            if (epoch < 2) {
                const old: usize = self.crypto_send_saved_len[epoch];
                const end: usize = old + chunk_len;
                std.debug.assert(end <= self.crypto_send_saved[epoch].len);
                @memcpy(self.crypto_send_saved[epoch][old..end], chunk);
                self.crypto_send_saved_len[epoch] = @intCast(end);
            }
            return chunk_len;
        }

        /// Send saved CRYPTO data for the given epoch again, as far as one PTO does.
        pub fn retransmitCryptoSaved(self: *Self, comptime epoch: u8) void {
            _ = self.probeCrypto(epoch, PTO_PROBES);
        }

        /// Retransmit saved CRYPTO data for the given epoch as probe packets.
        /// Chunks large CRYPTO data (e.g., handshake with certificate chain) across multiple packets.
        /// Called by the PTO handler when the handshake stalls (app_keys == null).
        /// Queues at most `max_packets` and returns how many.
        fn probeCrypto(self: *Self, comptime epoch: u8, max_packets: usize) usize {
            comptime std.debug.assert(epoch < 2);
            const data_len = self.crypto_send_saved_len[epoch];
            if (data_len == 0) return 0;
            const data = self.crypto_send_saved[epoch][0..data_len];

            const OVERHEAD = self.cryptoOverhead(epoch);
            // Start from the rotating retransmit offset so each PTO cycle sends
            // the NEXT portion of CRYPTO data instead of re-sending from offset 0.
            // This is critical under amplification limits: budget is scarce, so
            // each cycle must advance through the data to eventually deliver it all.
            var sent: usize = self.crypto_retx_pos[epoch];
            if (sent >= data.len) sent = 0; // wrap around
            // One pass over the data: chunks need not end where the pass began.
            var cycled: usize = 0;
            var packets: usize = 0;
            while (cycled < data.len and packets < max_packets and self.mayResendCrypto(epoch)) {
                // Go on to the next part that is not acknowledged.
                const owed = self.crypto_acked[epoch].unacked(sent, data.len) orelse {
                    cycled += data.len - sent;
                    sent = 0;
                    continue;
                };
                cycled += owed.start - sent;
                sent = owed.start;
                if (cycled >= data.len) break;
                // Budget-aware chunk sizing: cap to remaining amplification budget
                // so partial CRYPTO can be sent even when budget is tight.
                // Without this, a 754-byte cert chain retransmit silently fails when
                // only ~100 bytes of budget remain, causing handshake deadlock.
                const effective_max = self.cryptoPacketRoom(epoch);
                if (effective_max <= OVERHEAD) break;
                const chunk_end = @min(sent + (effective_max - OVERHEAD), owed.end);
                const chunk = data[sent..chunk_end];

                // Build CRYPTO frame for this chunk at the correct stream offset
                const crypto_frame_val: frame.Frame = .{ .crypto = .{ .offset = @intCast(sent), .data = chunk } };
                var fpos: usize = 0;
                fpos += frame.encodeFrame(self.pkt_scratch[fpos..], crypto_frame_val);

                var size: usize = 0;
                if (epoch == 0) {
                    const packet_version = self.quic_version;
                    const ik = if (packet_version == packet.QUIC_VERSION_2) blk: {
                        const derived = crypto.deriveInitialKeys(self.first_initial_dcid[0..self.first_initial_dcid_len], packet.QUIC_VERSION_2);
                        break :blk if (self.config.is_server) derived.server else derived.client;
                    } else self.txInitialKeys();
                    const pn = self.hot.tx_pn[0];
                    self.hot.tx_pn[0] += 1;
                    const ct_len = fpos + 16;
                    const slot_buf = self.reserveInitialSlot(ct_len + 100) catch {
                        self.hot.tx_pn[0] -= 1;
                        break;
                    };
                    const hdr_len = packet.encodeLongHeader(
                        slot_buf,
                        .initial,
                        packet_version,
                        self.peer_scid[0..self.peer_scid_len],
                        self.ourScidBytes(),
                        self.retry_token[0..self.retry_token_len],
                        @intCast(pn),
                        ct_len,
                    );
                    if (hdr_len + ct_len > self.maxDatagramSize()) {
                        self.hot.tx_pn[0] -= 1; // Revert pn if packet too large
                        break;
                    }
                    crypto.encryptPayload(ik, pn, slot_buf[0..hdr_len], self.pkt_scratch[0..fpos], slot_buf[hdr_len..][0..ct_len]);
                    crypto.applyHeaderProtection(ik, &slot_buf[0], slot_buf[hdr_len - 4 ..][0..4], slot_buf[hdr_len..][0..16]);
                    self.commitSendSlot(hdr_len + ct_len);
                    var fi = loss_recovery_mod.SentFrameInfo{};
                    fi.frames[0] = .{ .crypto_frame = .{ .offset = @intCast(sent), .len = @intCast(chunk.len) } };
                    fi.count = 1;
                    self.storeSendMeta(pn, 0, hdr_len + ct_len, true, fi);
                    size = hdr_len + ct_len;
                } else {
                    // Our own send keys: the client retransmits its Finished here
                    // until the handshake is confirmed (RFC 9001 §4.9.2).
                    const hk = self.txHsKeys() orelse break;
                    const pn = self.hot.tx_pn[1];
                    self.hot.tx_pn[1] += 1;
                    const ct_len = fpos + 16;
                    const slot_buf = self.reserveHandshakeSlot(ct_len + 100) catch {
                        self.hot.tx_pn[1] -= 1;
                        break;
                    };
                    const hdr_len = packet.encodeLongHeader(
                        slot_buf,
                        .handshake,
                        self.quic_version,
                        self.peer_scid[0..self.peer_scid_len],
                        self.ourScidBytes(),
                        &.{},
                        @intCast(pn),
                        ct_len,
                    );
                    if (hdr_len + ct_len > self.maxDatagramSize()) {
                        self.hot.tx_pn[1] -= 1; // Revert pn if packet too large
                        break;
                    }
                    crypto.encryptPayload(hk, pn, slot_buf[0..hdr_len], self.pkt_scratch[0..fpos], slot_buf[hdr_len..][0..ct_len]);
                    crypto.applyHeaderProtection(hk, &slot_buf[0], slot_buf[hdr_len - 4 ..][0..4], slot_buf[hdr_len..][0..16]);
                    self.commitSendSlot(hdr_len + ct_len);
                    var fi = loss_recovery_mod.SentFrameInfo{};
                    fi.frames[0] = .{ .crypto_frame = .{ .offset = @intCast(sent), .len = @intCast(chunk.len) } };
                    fi.count = 1;
                    self.storeSendMeta(pn, 1, hdr_len + ct_len, true, fi);
                    size = hdr_len + ct_len;
                }

                packets += 1;
                self.noteCryptoResent(epoch, size);
                cycled += chunk.len;
                sent += chunk.len;
                if (sent >= data.len) sent = 0;
            }
            self.crypto_retx_pos[epoch] = sent; // save for next PTO
            return packets;
        }

        /// Flush pending Handshake CRYPTO data buffered during amplification limit.
        /// Called by receive() after each client packet to allow retry when the budget grows.
        /// Returns without action if tls_pending_hs_len == 0.
        /// Flush the single active inline borrow (if any). receive() calls it before
        /// it returns.  O(1) — no scan.
        fn flushAllInlineBorrows(self: *Self) void {
            if (self.inline_borrow_stream) |sid| {
                if (self.streams.get(sid)) |st| {
                    st.flushInline();
                }
                self.inline_borrow_stream = null;
            }
        }

        fn flushPendingHsCrypto(self: *Self) void {
            if (self.tls_pending_hs_len == 0) return;
            // The peer cannot read it before the ServerHello, so that goes first.
            if (!self.path_validated) {
                for (self.crypto_pending_retx[0..self.crypto_pending_retx_count]) |p| {
                    if (p.epoch == 0) return;
                }
            }
            const pending = self.tls_pending_hs[self.tls_pending_hs_offset..self.tls_pending_hs_len];
            var sent: usize = 0;
            while (sent < pending.len) {
                const n = self.sendCryptoChunk(pending[sent..], 1) catch break;
                if (n == 0) break; // still blocked by amplification limit
                sent += n;
            }
            self.tls_pending_hs_offset += sent;
            if (self.tls_pending_hs_offset >= self.tls_pending_hs_len) {
                self.tls_pending_hs_len = 0;
                self.tls_pending_hs_offset = 0;
            }
        }

        /// Check whether we should throttle sending a VN packet for this version.
        /// Returns true if we've recently sent VN for this version (60s cooldown).
        /// Updates the per-version tracking on first-time or expired entries.
        /// Public for testing purposes.
        pub fn shouldThrottleVersionNeg(self: *Self, version: u32) bool {
            const COOLDOWN_NS = 60 * 1_000_000_000; // 60 seconds

            // Check if this version is in our recent list within cooldown window.
            for (&self.unknown_versions, &self.unknown_version_times) |*stored_ver, *stored_time| {
                if (stored_ver.* == version) {
                    // Found this version in our list.
                    if (self.current_time_ns - stored_time.* < COOLDOWN_NS) {
                        return true; // throttle: recently sent VN for this version
                    }
                    // Cooldown expired; update the timestamp and proceed to send VN.
                    stored_time.* = self.current_time_ns;
                    return false;
                }
            }

            // Version not in our list; record it (round-robin: FIFO slot).
            const idx = self.unknown_version_idx & 3;
            self.unknown_versions[idx] = version;
            self.unknown_version_times[idx] = self.current_time_ns;
            self.unknown_version_idx += 1;
            return false; // permit: first time seeing this version
        }

        /// Encode and enqueue a Version Negotiation packet in response to an
        /// unknown-version long-header packet.  `raw` is the received datagram.
        fn sendVersionNeg(self: *Self, raw: []const u8) !void {
            // Manually read DCID and SCID lengths to extract the client's SCID,
            // which becomes the DCID of our VN response.
            if (raw.len < 7) return;
            var pos: usize = 5; // skip first_byte (1) + version (4)
            const dcid_len: usize = raw[pos];
            // RFC 9000 §17.2: long-header CID length fields MUST NOT exceed 20. A larger
            // value is a malformed header — drop it rather than echo an oversized CID
            // (which would overflow vn_buf when building the response).
            if (dcid_len > cid_mod.MAX_LEN) return;
            pos += 1 + dcid_len;
            if (pos >= raw.len) return;
            const scid_len: usize = raw[pos];
            pos += 1;
            if (scid_len > cid_mod.MAX_LEN) return;
            if (pos + scid_len > raw.len) return;

            const client_scid = raw[pos..][0..scid_len];

            // RFC 9000 §6: advertise all versions the server supports for compatibility.
            // RFC 9000 §6.1: DCID of VN response MUST be a verbatim copy of the client's SCID.
            var vn_buf: [64]u8 = undefined;
            const vn_n = packet.encodeVersionNegotiation(
                &vn_buf,
                client_scid,
                &self.local_cid.bytes,
            );
            if (vn_n == 0) return; // CIDs did not fit (defensive; unreachable after the checks above)
            try self.enqueueSend(vn_buf[0..vn_n]);
            self.noteReplyAddr();
        }

        /// Handle a Retry packet received by the client (RFC 9000 §17.2.5).
        /// Verifies the integrity tag, updates the DCID, stores the token, and queues
        /// the same ClientHello, now with the token, and all early data again.
        fn handleRetry(self: *Self, data: []const u8, ver: u32) !void {
            // Only clients handle Retry, and only during the handshake.
            if (self.config.is_server) return;
            if (self.hot.state != .handshake) return;
            // RFC 9000 §17.2.5.2: at most one Retry per connection attempt, and
            // none once a server Initial has been processed. Keyed on whether a
            // Retry was accepted, not on the stored token's length.
            if (self.client_got_retry or self.peer_initial_scid_set) return;

            // Parse Retry structure:
            //   first(1) + ver(4) + dcid_len(1) + dcid + scid_len(1) + scid + token + tag(16)
            if (data.len < 7 + 16) return;
            const raw_dcid_len = data[5];
            if (raw_dcid_len > 20) return; // RFC 9000 §17.2: v1/v2 CIDs are at most 20 bytes
            if (data.len < @as(usize, 6) + raw_dcid_len + 1 + 16) return;
            const raw_scid_len = data[6 + raw_dcid_len];
            if (raw_scid_len > 20) return;
            const scid_start = 7 + raw_dcid_len;
            if (data.len < scid_start + raw_scid_len + 16) return;
            const scid = data[scid_start..][0..raw_scid_len];
            const token_start = scid_start + raw_scid_len;
            if (data.len < token_start + 16) return;
            const token_end = data.len - 16;
            const token = data[token_start..token_end];
            // RFC 9000 §17.2.5.2: a Retry with an empty token MUST be discarded.
            if (token.len == 0) return;
            // A token too long to echo whole is discarded, not truncated: a cut
            // token fails the server's validation and stalls the handshake.
            if (token.len > self.retry_token.len) return;
            const tag: *const [16]u8 = data[token_end..][0..16];

            // Verify Retry Integrity Tag against original DCID.
            const odcid = self.first_initial_dcid[0..self.first_initial_dcid_len];
            if (!packet.verifyRetryIntegrity(data[0..token_end], odcid, tag, ver)) return;

            // RFC 9000 §17.2.5.1: a Retry whose SCID equals the DCID the client
            // chose must be discarded.
            if (std.mem.eql(u8, scid, odcid)) return;

            @memcpy(self.retry_token[0..token.len], token);
            self.retry_token_len = @intCast(token.len);

            // Update DCID to Retry's SCID.
            const new_len = raw_scid_len;
            @memcpy(self.peer_scid[0..new_len], scid[0..new_len]);
            self.peer_scid_len = new_len;
            @memcpy(self.first_initial_dcid[0..new_len], scid[0..new_len]);
            self.first_initial_dcid_len = new_len;
            // RFC 9000 §7.3: the server must echo this as retry_source_connection_id.
            @memcpy(self.client_retry_scid[0..new_len], scid[0..new_len]);
            self.client_retry_scid_len = new_len;
            self.client_got_retry = true;

            // Re-derive initial keys from the new DCID.
            self.initial_keys = crypto.deriveInitialKeys(scid[0..new_len], ver);

            // Continue Initial packet number counter from current value.
            // RFC 9000 §17.2.5.3: a client MUST NOT reset the packet number for any
            // packet number space after processing a Retry packet.

            // RFC 9002 §6.3: reset congestion control and loss recovery. Nothing sent
            // so far will be acknowledged.
            self.sq_head = self.sq_tail;
            self.bytes_queued = 0;
            self.sq_meta = @as([SEND_QUEUE_DEPTH]SendMeta, @splat(.{}));
            self.loss.restart();
            self.congestion = cc_mod.CongestionControl.init();
            self.pto_deadline_ns = null;
            self.time_loss_alarm_ns = null;

            // RFC 9000 §17.2.5.3: the client MUST use the same cryptographic handshake
            // message. A new ClientHello would also change the 0-RTT keys, which
            // depend on it. The token can make it need more packets than before.
            var hello: [32768]u8 = undefined;
            const hello_len = self.crypto_send_saved_len[0];
            @memcpy(hello[0..hello_len], self.crypto_send_saved[0][0..hello_len]);
            self.crypto_send_offset[0] = 0;
            self.crypto_send_saved_len[0] = 0;
            self.crypto_acked[0] = .{};
            self.crypto_retx_pos[0] = 0;
            self.crypto_pending_retx_count = 0;
            self.crypto_resent_bytes = 0;
            self.crypto_resent_ns[0] = null;
            try self.queueTlsOutput(hello[0..hello_len]);

            // All early data goes again after it, in new 0-RTT packets, except that of
            // a stream we have reset: its RESET_STREAM needs the 1-RTT keys.
            var it = self.streams.iter();
            while (it.next()) |st| {
                if (!st.hasUnacked()) continue;
                self.deferStreamRetx(st.id, st.send_acked, @intCast(st.send_offset - st.send_acked), st.send_fin);
            }
            self.drainPendingStreamRetx();
        }

        /// Process an incoming Version Negotiation packet (RFC 9000 §6.2).
        /// Only called on client-mode connections during the handshake, and only once
        /// (vn_handled prevents infinite version-switching loops).
        fn handleVersionNegotiation(self: *Self, data: []const u8, io: std.Io) !void {
            // VN format: first(1) + ver=0(4) + dcid_len(1) + dcid + scid_len(1) + scid + versions(n×4)
            if (data.len < 7) return;
            const dcid_len = data[5];
            if (data.len < @as(usize, 6) + dcid_len + 1) return;
            const dcid = data[6..][0..dcid_len];
            const scid_len_pos: usize = 6 + dcid_len;
            const scid_len = data[scid_len_pos];
            const versions_start: usize = scid_len_pos + 1 + scid_len;
            if (versions_start > data.len) return;
            const versions_data = data[versions_start..];
            if (versions_data.len < 4 or versions_data.len % 4 != 0) return;

            // RFC 9000 §6.2: DCID in VN must match our SCID (prevents off-path spoofing).
            const our_scid = self.ourScidBytes();
            if (!std.mem.eql(u8, dcid, our_scid)) return;

            // Scan the supported versions list.
            // RFC 9000 §6.2: MUST discard VN if it contains the version we already sent.
            // Also find the first version we support other than our current one.
            var chosen: ?u32 = null;
            var i: usize = 0;
            while (i + 4 <= versions_data.len) : (i += 4) {
                const v = std.mem.readInt(u32, versions_data[i..][0..4], .big);
                if (v == self.initial_version) return; // MUST discard
                if (chosen == null and (v == packet.QUIC_VERSION_1 or v == packet.QUIC_VERSION_2)) {
                    chosen = v;
                }
            }
            const new_ver = chosen orelse return; // no supported version found — give up

            // Switch to new_ver: re-derive initial keys with a new random DCID.
            self.vn_handled = true;
            var new_dcid: [cid_mod.len]u8 = undefined;
            io.random(&new_dcid);
            self.initial_keys = crypto.deriveInitialKeys(&new_dcid, new_ver);
            self.initial_version = new_ver;
            self.quic_version = new_ver;
            @memcpy(self.peer_scid[0..cid_mod.len], &new_dcid);
            self.peer_scid_len = cid_mod.len;
            @memcpy(self.first_initial_dcid[0..cid_mod.len], &new_dcid);
            self.first_initial_dcid_len = cid_mod.len;
            // The connection attempt restarts with a new DCID (RFC 9000 §6.2).
            @memcpy(self.client_odcid[0..cid_mod.len], &new_dcid);
            self.client_odcid_len = cid_mod.len;

            // Reset packet number and send queue.
            self.hot.tx_pn[0] = 0;
            self.loss.sent.discardEpochInflight(0, &self.loss.bytes_in_flight);
            self.sq_head = self.sq_tail;
            self.bytes_queued = 0;
            self.sq_meta = @as([SEND_QUEUE_DEPTH]SendMeta, @splat(.{}));
            self.crypto_send_offset[0] = 0;
            self.crypto_send_saved_len[0] = 0;
            self.crypto_acked[0] = .{};

            // Re-build fresh TLS client for the new version.
            var fresh_tls = tls.TlsClient.init(io);
            if (self.config.alpn.len > 0) {
                const n = @min(self.config.alpn.len, @as(usize, 32));
                @memcpy(fresh_tls.alpn[0..n], self.config.alpn[0..n]);
                fresh_tls.alpn_len = @intCast(n);
            }
            if (self.config.session_ticket) |ticket| {
                fresh_tls.setTicket(ticket);
            }
            switch (self.tls_state) {
                .client => |*c| fresh_tls.carryConfig(c),
                else => return,
            }
            // Update the ISCI transport param to our SCID.
            var isci: [20]u8 = @as([20]u8, @splat(0));
            @memcpy(isci[0..our_scid.len], our_scid);
            fresh_tls.our_transport_params.initial_source_connection_id = isci;
            fresh_tls.our_transport_params.initial_source_connection_id_len = @intCast(our_scid.len);
            fresh_tls.current_time_ns = self.current_time_ns;
            self.tls_state = .{ .client = fresh_tls };

            // Re-build and queue a new ClientHello.
            var ch_buf: [32768]u8 = undefined;
            const ch_len = try self.tls_state.client.processCrypto(&.{}, &ch_buf, io);
            try self.queueTlsOutput(ch_buf[0..ch_len]);
        }

        /// Build and enqueue a Retry packet (RFC 9000 §8.1).
        /// Generates a fresh address-validation token, picks a new SCID, and pushes
        /// `retry_sent` so the caller knows to drain and discard this connection.
        fn sendRetry(self: *Self, odcid: []const u8, src: SocketAddr, now_ns: i64, io: std.Io) !void {
            const token = self.generateToken(src, odcid, now_ns, io);
            self.retry_scid = ConnectionId.generate(0, io);
            var buf: [256]u8 = undefined;
            const n = packet.encodeRetry(&buf, self.peer_scid[0..self.peer_scid_len], self.retry_scid.?, &token, odcid, self.quic_version);
            try self.enqueueSend(buf[0..n]);
            self.noteReplyAddr();
            self.events.push(.retry_sent);
        }

        /// Queue stream data again. The peer ID can be longer than when the data was
        /// first sent; bytes that no longer fit follow in a second packet.
        fn retransmitStreamFrame(self: *Self, id: u62, offset: u62, data: []const u8, fin: bool) !void {
            const budget = self.maxDatagramSize() - (1 + @as(usize, self.peer_scid_len) + 4 + 16);
            const n = data.len - (streamFrameLen(id, offset, data.len) -| budget);
            try self.encryptAndEnqueueStreamFrame(id, offset, data[0..n], fin and n == data.len);
            if (n < data.len) self.sq_meta[(self.sq_tail -% 1) & (SEND_QUEUE_DEPTH - 1)].rest = .{ .stream = .{
                .stream_id = id,
                .offset = offset + @as(u62, @intCast(n)),
                .len = @intCast(data.len - n),
                .fin = fin,
            } };
        }

        /// Low-level: encrypt and enqueue a STREAM frame at an explicit offset.
        /// Does NOT advance stream.send_offset (caller is responsible for that).
        fn encryptAndEnqueueStreamFrame(self: *Self, id: u62, offset: u62, data: []const u8, fin: bool) !void {
            if (streamFrameLen(id, offset, data.len) > self.pkt_scratch.len) return error.PacketTooLarge;
            self.idle_ping_count = 0; // real data → reset idle PING counter
            var fpos: usize = 0;
            fpos += frame.encodeFrame(self.pkt_scratch[fpos..], .{ .stream = .{
                .stream_id = id,
                .offset = offset,
                .fin = fin,
                .data = data,
            } });
            var fi = loss_recovery_mod.SentFrameInfo{};
            fi.frames[0] = .{ .stream = .{
                .stream_id = id,
                .offset = offset,
                .len = @intCast(@min(data.len, 0xffff)),
                .fin = fin,
            } };
            fi.count = 1;
            _ = try self.sendShortHeaderPacket(fpos, fi, true);
        }

        /// Build a 0-RTT long header packet containing a STREAM frame.
        /// Encoded size of a STREAM frame (with LEN; OFF only when offset != 0),
        /// mirroring frame.encodeFrame. Used to refuse a frame that would not
        /// fit in pkt_scratch before anything is written to it.
        fn streamFrameLen(id: u62, offset: u62, data_len: usize) usize {
            const off_len: usize = if (offset != 0) varint.encodedLen(offset) else 0;
            const len_len: usize = if (data_len > std.math.maxInt(u62)) 8 else varint.encodedLen(@intCast(data_len));
            return 1 + @as(usize, varint.encodedLen(id)) + off_len + len_len + data_len;
        }

        fn encryptAndEnqueueZeroRttStreamFrame(self: *Self, id: u62, offset: u62, data: []const u8, fin: bool, zk: crypto.PacketKeys) !void {
            if (streamFrameLen(id, offset, data.len) > self.pkt_scratch.len) return error.PacketTooLarge;
            self.idle_ping_count = 0;
            var fpos: usize = 0;
            fpos += frame.encodeFrame(self.pkt_scratch[fpos..], .{ .stream = .{
                .stream_id = id,
                .offset = offset,
                .fin = fin,
                .data = data,
            } });
            const pn = self.hot.tx_pn[2]; // 0-RTT shares the 1-RTT PN space (epoch 2)
            self.hot.tx_pn[2] += 1;
            errdefer self.hot.tx_pn[2] -= 1;
            const ct_len = fpos + 16;
            const slot_buf = try self.reserveSendSlot(ct_len + 30);
            const hdr_len = packet.encodeLongHeader(
                slot_buf,
                .zero_rtt,
                self.quic_version,
                self.peer_scid[0..self.peer_scid_len],
                self.ourScidBytes(),
                &.{},
                @intCast(pn),
                ct_len,
            );
            if (hdr_len + ct_len > self.maxDatagramSize()) {
                return error.PacketTooLarge;
            }
            crypto.encryptPayload(zk, pn, slot_buf[0..hdr_len], self.pkt_scratch[0..fpos], slot_buf[hdr_len..][0..ct_len]);
            crypto.applyHeaderProtection(zk, &slot_buf[0], slot_buf[hdr_len - 4 ..][0..4], slot_buf[hdr_len..][0..16]);
            self.commitSendSlot(hdr_len + ct_len);
            var fi = loss_recovery_mod.SentFrameInfo{};
            fi.frames[0] = .{ .stream = .{
                .stream_id = id,
                .offset = offset,
                .len = @intCast(@min(data.len, 0xffff)),
                .fin = fin,
            } };
            fi.count = 1;
            self.storeSendMeta(pn, 2, hdr_len + ct_len, true, fi);
        }

        /// Header of a packet with stream data: 1-RTT, or 0-RTT before those keys exist.
        fn streamHeaderLen(self: *const Self) usize {
            if (self.app_keys != null) return 1 + @as(usize, self.peer_scid_len) + 4;
            return packet.longHeaderLen(.zero_rtt, self.peer_scid_len, self.ourScidBytes().len, 0, MAX_SEND_PACKET_SIZE);
        }

        /// How many of `len` bytes do not fit a packet within the limit of the peer. 0
        /// when they do not fit a packet of ours either: that is an error.
        fn streamDataExcess(self: *const Self, id: u62, offset: u62, len: usize) usize {
            const size = self.streamHeaderLen() + streamFrameLen(id, offset, len) + 16;
            return if (size > MAX_SEND_PACKET_SIZE) 0 else size -| self.maxDatagramSize();
        }

        /// Queue a STREAM frame in a 1-RTT packet, or a 0-RTT one before those keys exist.
        fn enqueueStreamFrame(self: *Self, id: u62, offset: u62, data: []const u8, fin: bool) !void {
            if (self.app_keys != null) return self.encryptAndEnqueueStreamFrame(id, offset, data, fin);
            return self.encryptAndEnqueueZeroRttStreamFrame(id, offset, data, fin, self.zero_rtt_keys.?);
        }

        fn queueStreamData(self: *Self, id: u62, data: []const u8, fin: bool) !void {
            if (self.app_keys == null and self.zero_rtt_keys == null) return;

            const st = (try self.streams.getOrCreate(id)) orelse return;
            const offset: u62 = @intCast(st.send_offset);
            // Data that fits a packet of ours, but not one the peer accepts, goes in
            // two packets.
            const n = data.len - self.streamDataExcess(id, offset, data.len);
            const second: u62 = @intCast(offset + n);
            // Enqueue the packet first; if the send queue is full this returns an error
            // and no state is changed (send_buf and send_offset remain unmodified).
            try self.enqueueStreamFrame(id, offset, data[0..n], fin and n == data.len);
            if (n < data.len) self.enqueueStreamFrame(id, second, data[n..], fin) catch {
                // No room for it now: it follows when the first one has left.
                self.sq_meta[(self.sq_tail -% 1) & (SEND_QUEUE_DEPTH - 1)].rest = .{ .stream = .{
                    .stream_id = id,
                    .offset = second,
                    .len = @intCast(data.len - n),
                    .fin = fin,
                } };
            };
            // Only after the packet is successfully queued: buffer for retransmission
            // and advance the send offset.
            _ = st.bufferSendData(data);
            st.onSent(data.len);
            // Counted here only: a retransmission is not new data (RFC 9000 §4.1).
            self.conn_flow.onSent(data.len);
            // Transition stream state after successful FIN enqueue — only on first call,
            // not during retransmission (processLostFrames calls encryptAndEnqueueStreamFrame
            // directly and must not re-trigger the state transition).
            if (fin and !st.send_fin) {
                st.send_fin = true;
                st.sendFin();
            }
        }

        /// Encrypt and enqueue the pre-serialized CONNECTION_CLOSE frame at every
        /// level the peer may be able to read (RFC 9000 §10.2.3): 1-RTT once those
        /// keys exist and, until the handshake is confirmed, also Handshake. A
        /// server that has no 1-RTT keys yet sends it in an Initial packet too, until
        /// it has accepted a Handshake packet (RFC 9001 §4.9.1).
        fn queueConnectionClose(self: *Self) !void {
            if (self.closing_frame_len == 0) return;
            self.queueing_close = true;
            defer self.queueing_close = false;
            if (self.app_keys == null) {
                const has_hs = self.hs_keys != null;
                const initial = if (self.config.is_server) !self.hot.rx_pn_valid[1] else !has_hs;
                if (initial) try self.queueLongConnectionClose(.initial);
                if (has_hs) try self.queueLongConnectionClose(.handshake);
                return;
            }
            if (!self.handshake_confirmed and self.hs_keys != null) {
                try self.queueLongConnectionClose(.handshake);
            }
            @memcpy(self.pkt_scratch[0..self.closing_frame_len], self.closing_frame_buf[0..self.closing_frame_len]);
            // Not tracked for retransmission — closing state re-sends on every receive().
            _ = self.sendShortHeaderPacket(self.closing_frame_len, null, false) catch return;
        }

        /// CONNECTION_CLOSE in an Initial or Handshake packet. An application close
        /// (0x1d) must not be sent in these packets; it is converted to
        /// APPLICATION_ERROR (0x0c) without its reason. An Initial packet carries no
        /// reason phrase.
        fn queueLongConnectionClose(self: *Self, level: enum { initial, handshake }) !void {
            const stored = try frame.parseFrame(self.closing_frame_buf[0..self.closing_frame_len]);
            const cc = stored.frame.connection_close;
            var fpos: usize = frame.encodeFrame(&self.pkt_scratch, .{ .connection_close = .{
                .error_code = if (cc.is_app) 0x0c else cc.error_code,
                .frame_type = 0,
                .reason = if (cc.is_app or level == .initial) "" else cc.reason,
                .is_app = false,
            } });

            const use_hs = level == .handshake;
            const keys = if (use_hs) self.txHsKeys() orelse return else blk: {
                if (self.quic_version == packet.QUIC_VERSION_2) {
                    const derived = crypto.deriveInitialKeys(self.first_initial_dcid[0..self.first_initial_dcid_len], packet.QUIC_VERSION_2);
                    break :blk if (self.config.is_server) derived.server else derived.client;
                }
                break :blk self.txInitialKeys();
            };
            // RFC 9000 §14.1: a client's Initial-carrying datagram is padded to 1200.
            if (!use_hs and !self.config.is_server) {
                // Pad the whole datagram, not just the payload: the header
                // (its Length field sized for a ~1200-byte packet) plus a 16-byte tag.
                const overhead: usize = packet.longHeaderLen(.initial, self.peer_scid_len, self.ourScidBytes().len, self.retry_token_len, 1200) + 16;
                const target: usize = 1200 -| overhead;
                if (fpos < target) {
                    @memset(self.pkt_scratch[fpos..target], 0); // PADDING frames
                    fpos = target;
                }
            }
            const epoch: u8 = if (use_hs) 1 else 0;
            const pn = self.hot.tx_pn[epoch];
            self.hot.tx_pn[epoch] += 1;
            const ct_len = fpos + 16;
            const slot_buf = self.reserveSendSlot(ct_len + 100) catch return;
            const hdr_len = packet.encodeLongHeader(
                slot_buf,
                if (use_hs) .handshake else .initial,
                self.quic_version,
                self.peer_scid[0..self.peer_scid_len],
                self.ourScidBytes(),
                if (use_hs) &.{} else self.retry_token[0..self.retry_token_len],
                @intCast(pn),
                ct_len,
            );
            if (hdr_len + ct_len > self.maxDatagramSize()) return;
            crypto.encryptPayload(keys, pn, slot_buf[0..hdr_len], self.pkt_scratch[0..fpos], slot_buf[hdr_len..][0..ct_len]);
            crypto.applyHeaderProtection(keys, &slot_buf[0], slot_buf[hdr_len - 4 ..][0..4], slot_buf[hdr_len..][0..16]);
            self.commitSendSlot(hdr_len + ct_len);
            // Not tracked for retransmission — closing state re-sends on every receive().
            self.storeSendMeta(pn, epoch, hdr_len + ct_len, false, .{});
        }

        /// Queue a packet with the RESET_STREAM of `rs`.
        fn queueResetStream(self: *Self, rs: *Reset) !void {
            var fpos: usize = 0;
            fpos += frame.encodeFrame(self.pkt_scratch[fpos..], .{ .reset_stream = .{
                .stream_id = rs.stream_id,
                .error_code = rs.error_code,
                .final_size = rs.final_size,
            } });
            if (fpos < MIN_APP_PROBE_PAYLOAD)
                fpos += frame.encodeFrame(self.pkt_scratch[fpos..], .{ .padding = MIN_APP_PROBE_PAYLOAD - fpos });
            var fi = loss_recovery_mod.SentFrameInfo{};
            fi.frames[0] = .{ .reset_stream = rs.stream_id };
            fi.count = 1;
            rs.packet_number = try self.sendShortHeaderPacket(fpos, fi, true);
        }

        /// Take over the resets of the streams and queue a RESET_STREAM for each one
        /// that is to be sent. With `resets` full a stream keeps its reset, and its
        /// slot, until one is acknowledged.
        fn flushPendingResets(self: *Self) !void {
            var left: u8 = 0;
            var free: usize = 0; // no entry before it is free
            var it = self.streams.iter();
            while (it.next()) |st| {
                const pr = st.pending_reset orelse continue;
                // A receive-only stream has no sending side to reset (RFC 9000 §19.4).
                if (!self.receiveOnly(st.id)) {
                    while (free < max_streams and self.resets[free] != null) free += 1;
                    if (free == max_streams) {
                        left +|= 1;
                        continue;
                    }
                    self.resets[free] = .{ .stream_id = st.id, .error_code = pr.error_code, .final_size = pr.final_size };
                }
                st.pending_reset = null;
                self.closeIfDone(st);
            }
            // Only CONNECTION_CLOSE is sent now (RFC 9000 §10.2), and no PTO may be armed.
            if (self.isClosed()) {
                self.pending_reset_count = 0;
                return;
            }
            var refused: ?anyerror = null;
            for (&self.resets) |*slot| {
                const rs = if (slot.*) |*rs| rs else continue;
                if (rs.packet_number != null) continue;
                // What refuses one refuses the others as well.
                if (refused == null) self.queueResetStream(rs) catch |err| {
                    refused = err;
                };
                if (refused != null) left +|= 1;
            }
            self.pending_reset_count = left;
            const err = refused orelse return;
            // Nothing else may be in flight to bring us back here.
            if (self.pto_deadline_ns == null) self.armPto();
            return err;
        }

        pub fn findReset(self: *Self, stream_id: u62) ?*?Reset {
            for (&self.resets) |*slot| {
                if (slot.*) |rs| if (rs.stream_id == stream_id) return slot;
            }
            return null;
        }

        /// Echo a PATH_RESPONSE with the same 8-byte data from a PATH_CHALLENGE.
        /// A lost PATH_RESPONSE is not sent again (RFC 9000 §8.2.2); one that is still
        /// queued when the peer ID is retired goes to the new ID (see queuePathFrame).
        /// It goes to `dest`, also when the peer address changes before it is sent.
        /// `expand` applies when `dest` is not the peer address; the limit of the
        /// peer address decides otherwise.
        fn queuePathResponse(self: *Self, data: [8]u8, dest: SocketAddr, expand: Expand) !void {
            // The budget fields are those of the peer address. The caller keeps the
            // limit of any other one.
            const recv = self.bytes_unvalidated_recv;
            const sent = self.bytes_unvalidated_sent;
            const other = !dest.eql(self.peer_addr);
            if (other) {
                self.bytes_unvalidated_recv = std.math.maxInt(u64);
                self.bytes_unvalidated_sent = 0;
            }
            defer if (other) {
                self.bytes_unvalidated_recv = recv;
                self.bytes_unvalidated_sent = sent;
            };
            try self.queuePathFrame(.{ .response = data }, false, if (other) expand else .within_limit);
            self.sq_meta[(self.sq_tail -% 1) & (SEND_QUEUE_DEPTH - 1)].dest = dest;
        }

        /// Queue a PATH_CHALLENGE with `data` and record it so the peer's
        /// PATH_RESPONSE can be validated (RFC 9000 §9.2). A resend carries new data.
        pub fn sendPathChallenge(self: *Self, data: [8]u8) !void {
            self.pending_path_challenge = data;
            self.path_challenge_due = true;
            self.queueChallenge() catch return;
        }

        fn resendPathChallenge(self: *Self) void {
            if (self.pending_path_challenge == null) return;
            self.path_challenge_due = true;
            self.queueChallenge() catch return;
        }

        /// Queue the pending PATH_CHALLENGE, with new data if its data has been sent
        /// (RFC 9000 §13.3). It carries the 1-RTT ACK while the address is
        /// unvalidated (see sendEncryptedAck), and goes alone when the limit has no
        /// room for both.
        fn queueChallenge(self: *Self) !void {
            var data = self.pending_path_challenge orelse return;
            if (self.findSentChallenge(data) != null) {
                data = self.nextChallengeData();
                self.pending_path_challenge = data;
            }
            self.queuePathFrame(.{ .challenge = data }, true, .within_limit) catch
                try self.queuePathFrame(.{ .challenge = data }, false, .within_limit);
        }

        fn randomKey(io: std.Io) [32]u8 {
            var key: [32]u8 = undefined;
            io.random(&key);
            return key;
        }

        fn nextChallengeData(self: *Self) [8]u8 {
            const Hmac = std.crypto.auth.hmac.sha2.HmacSha256;
            self.path_challenge_seq +%= 1;
            var mac: [Hmac.mac_length]u8 = undefined;
            Hmac.create(&mac, std.mem.asBytes(&self.path_challenge_seq), &self.path_challenge_key);
            return mac[0..8].*;
        }

        fn noteChallengeSent(self: *Self, data: [8]u8, expanded: bool) void {
            self.sent_challenges[self.sent_challenge_count % SENT_CHALLENGES] = .{ .data = data, .expanded = expanded };
            self.sent_challenge_count += 1;
        }

        fn findSentChallenge(self: *const Self, data: [8]u8) ?SentChallenge {
            for (self.sent_challenges[0..@min(self.sent_challenge_count, SENT_CHALLENGES)]) |sent| {
                if (std.mem.eql(u8, &sent.data, &data)) return sent;
            }
            return null;
        }

        /// Forget the challenges of a path that is no longer being validated.
        fn resetPathChallenges(self: *Self) void {
            self.sent_challenge_count = 0;
            self.path_mtu_check = false;
        }

        fn onPathResponse(self: *Self, data: [8]u8) void {
            const pending = self.pending_path_challenge orelse return;
            const sent = self.findSentChallenge(data);
            if (sent == null and !std.mem.eql(u8, &pending, &data)) return;
            const expanded = if (sent) |c| c.expanded else true;
            if (self.path_mtu_check and !expanded) return;
            self.path_validated = true;
            self.validated_peer_addr = self.peer_addr;
            if (expanded) {
                self.pending_path_challenge = null;
                self.path_validation_deadline_ns = null;
                self.path_mtu_check = false;
            } else {
                // The limit did not allow 1200 bytes. It does not apply now, so
                // check the path MTU with a second challenge (RFC 9000 §8.2.1).
                self.path_mtu_check = true;
                self.pending_path_challenge = self.nextChallengeData();
                self.startValidationTimers(self.loss.rtt.ptoBase(self.cached_max_ack_delay_ns));
                self.resendPathChallenge();
            }
            // PTOs only resent the challenge until now, so what they would have
            // probed for is due.
            if (self.loss.pto_count > 0) {
                if (self.pto_deadline_ns) |d| self.pto_deadline_ns = @min(d, self.current_time_ns);
            }
        }

        /// Queue a path validation frame and note it in the packet's metadata, so
        /// it is sent again if the packet is discarded with a retired peer ID.
        fn queuePathFrame(self: *Self, path_frame: PathFrame, with_ack: bool, expand: Expand) !void {
            if (path_frame == .challenge) {
                self.dropQueuedChallenges();
                if (self.sendQueueLen() == SEND_QUEUE_DEPTH) self.freeSendSlot();
            }
            const f: frame.Frame = switch (path_frame) {
                .none => return,
                .challenge => |data| .{ .path_challenge = .{ .data = data } },
                .response => |data| .{ .path_response = .{ .data = data } },
            };
            var fpos = frame.encodeFrame(&self.pkt_scratch, f);
            var ack_len: usize = 0;
            if (with_ack and !self.path_validated) ack_len = self.encodeAck(2, self.pkt_scratch[fpos..]);
            fpos += ack_len;
            // RFC 9000 §8.2.1, §8.2.2: expand the datagram to 1200 bytes, unless
            // the address limit does not allow it.
            const overhead = 1 + @as(usize, self.peer_scid_len) + 4 + 16;
            const fits = switch (expand) {
                .always => true,
                .never => false,
                .within_limit => !self.addressLimited() or
                    self.bytes_unvalidated_sent +| PATH_DATAGRAM_SIZE <= self.bytes_unvalidated_recv *| 3,
            };
            if (fits and fpos + overhead < PATH_DATAGRAM_SIZE) {
                // PADDING frames are zero bytes.
                @memset(self.pkt_scratch[fpos .. PATH_DATAGRAM_SIZE - overhead], 0);
                fpos = PATH_DATAGRAM_SIZE - overhead;
            }
            // A PATH_RESPONSE is ack-eliciting (RFC 9002 §2): when it is lost, the PTO
            // sends a PING, which adds to the address limit of the peer that waits.
            // A lost PATH_CHALLENGE has its own timer. With the sent table full there is
            // a PTO already, and the PATH_RESPONSE takes no slot.
            _ = try self.sendShortHeaderPacket(fpos, null, path_frame == .response and !self.sentTableFull());
            if (ack_len > 0) {
                self.rx.acked = true;
                if (path_frame == .challenge) self.path_challenge_due = false;
            }
            self.sq_meta[(self.sq_tail -% 1) & (SEND_QUEUE_DEPTH - 1)].path_frame = path_frame;
            if (path_frame == .challenge) self.moveLastToFront();
        }

        fn challengeQueued(self: *const Self) bool {
            var i = self.sq_head;
            while (i != self.sq_tail) : (i +%= 1) {
                if (self.sq_meta[i & (SEND_QUEUE_DEPTH - 1)].path_frame == .challenge) return true;
            }
            return false;
        }

        /// Take one packet out of the full send queue to make room for a
        /// PATH_CHALLENGE. Only a packet whose content cannot get lost this way is
        /// taken: stream data is queued again later, and an ACK is built again.
        fn freeSendSlot(self: *Self) void {
            const mask = SEND_QUEUE_DEPTH - 1;
            var i = self.sq_tail;
            search: while (i != self.sq_head) {
                i -%= 1;
                const meta = self.sq_meta[i & mask];
                if (meta.path_frame != .none) continue;
                const frames = meta.frame_info.frames[0..meta.frame_info.count];
                for (frames) |fi| if (fi != .stream) continue :search;
                if (meta.ack_eliciting and frames.len == 0) continue;

                if (meta.ack_eliciting) self.bytes_queued -|= meta.size else self.pending_ack[meta.epoch] = true;
                for (frames) |fi| {
                    var whole = fi.stream;
                    if (meta.rest) |rest| {
                        whole.len += rest.stream.len;
                        whole.fin = rest.stream.fin;
                    }
                    self.deferStreamRetx(whole.stream_id, whole.offset, whole.len, whole.fin);
                }
                self.removeQueued(i);
                return;
            }
        }

        /// Remove the queued packet at position `at`, keeping the order of the rest.
        fn removeQueued(self: *Self, at: @TypeOf(self.sq_tail)) void {
            const mask = SEND_QUEUE_DEPTH - 1;
            var i = at;
            while (i +% 1 != self.sq_tail) : (i +%= 1) {
                self.sq[i & mask] = self.sq[(i +% 1) & mask];
                self.sq_meta[i & mask] = self.sq_meta[(i +% 1) & mask];
            }
            self.sq_tail -%= 1;
        }

        /// A new PATH_CHALLENGE replaces one that is still queued, and its ACK if it
        /// has one. What that packet counted against the address limit is free again.
        fn dropQueuedChallenges(self: *Self) void {
            var i = self.sq_head;
            while (i != self.sq_tail) {
                const meta = self.sq_meta[i & (SEND_QUEUE_DEPTH - 1)];
                if (meta.path_frame != .challenge) {
                    i +%= 1;
                    continue;
                }
                if (!meta.uncounted) self.bytes_unvalidated_sent -|= meta.charged;
                self.removeQueued(i);
            }
        }

        /// The connection ends: every way to `.closing`, `.draining` and `.closed` comes
        /// through here. What is queued is dropped. The only timer from now on is the end
        /// of the closing or draining period, see startClosingPeriod().
        fn endConnection(self: *Self, state: ConnState) void {
            self.hot.state = state;
            self.disarmLossTimers();
            self.drain_deadline_ns = null;
            self.dropSendQueue();
        }

        /// The closing and draining periods last 3 PTOs (RFC 9000 §10.2). close() is not
        /// told the time, and the last receive() or tick() can be long ago. So every call
        /// that is told the time starts a period that has not started yet.
        fn startClosingPeriod(self: *Self, now_ns: i64) void {
            if (self.drain_deadline_ns != null) return;
            if (self.hot.state != .closing and self.hot.state != .draining) return;
            const pto = self.loss.rtt.ptoBase(self.cached_max_ack_delay_ns);
            self.drain_deadline_ns = now_ns +| @as(i64, @intCast(@min(pto *| 3, std.math.maxInt(i64))));
        }

        /// Drop every queued packet. What they counted against the limit of the peer
        /// address is free again, so CONNECTION_CLOSE can use it. A PATH_RESPONSE to
        /// another address did not count against that limit.
        fn dropSendQueue(self: *Self) void {
            while (self.sq_head != self.sq_tail) : (self.sq_head +%= 1) {
                const meta = self.sq_meta[self.sq_head & (SEND_QUEUE_DEPTH - 1)];
                const to_peer = meta.dest == null or meta.dest.?.eql(self.peer_addr);
                if (to_peer and !meta.uncounted) self.bytes_unvalidated_sent -|= meta.charged;
            }
            self.bytes_queued = 0;
        }

        /// Move the last enqueued packet to the front of the send queue.
        /// Used for PATH_CHALLENGE so it is the first packet sent on a new
        /// path, bypassing any pacing-blocked data without reordering the FIFO.
        pub fn moveLastToFront(self: *Self) void {
            if (self.sendQueueLen() < 2) return; // only 0-1 items, nothing to move
            const mask = SEND_QUEUE_DEPTH - 1;
            const tail_idx = (self.sq_tail -% 1) & mask;
            self.sq_head -%= 1;
            const head_idx = self.sq_head & mask;
            if (head_idx != tail_idx) {
                self.sq[head_idx] = self.sq[tail_idx];
                self.sq_meta[head_idx] = self.sq_meta[tail_idx];
            }
            self.sq_tail -%= 1;
        }

        fn rememberRetiredPeerCid(self: *Self, entry: PeerCidEntry) !void {
            if (self.findCidRetirement(entry.seq) != null) return;
            for (&self.cid_retirements) |*slot| {
                if (slot.* == null) {
                    slot.* = .{ .seq = entry.seq };
                    self.retired_peer_cids[self.retired_peer_next] = entry;
                    self.retired_peer_next = (self.retired_peer_next + 1) % RETIRED_PEER_CID_HISTORY;
                    return;
                }
            }
            return error.ConnectionIdLimitError;
        }

        fn checkPeerCidIdentity(known: PeerCidEntry, received: PeerCidEntry) !void {
            if (!std.mem.eql(u8, known.cid.slice(), received.cid.slice()) or
                !std.meta.eql(known.reset_token, received.reset_token)) return error.ProtocolViolation;
        }

        /// Apply a peer CID announcement outside the packet parser. Closes the
        /// connection when the announcement is invalid.
        pub fn processNewConnectionId(self: *Self, ncid: frame.NewConnectionIdFrame) void {
            self.applyNewConnectionId(ncid) catch |err| self.close(transportErrorCode(err), false, "") catch {};
        }

        fn applyNewConnectionId(self: *Self, ncid: frame.NewConnectionIdFrame) !void {
            if (ncid.retire_prior_to > ncid.sequence_number or ncid.cid_len == 0 or ncid.cid_len > ncid.cid.len)
                return error.FrameEncodingError;
            if (self.peer_initial_scid_set and self.peer_initial_scid_len == 0)
                return error.ProtocolViolation;

            const entry: PeerCidEntry = .{
                .cid = PeerCid.init(ncid.cid[0..ncid.cid_len]),
                .seq = ncid.sequence_number,
                .reset_token = ncid.stateless_reset_token,
                .valid = true,
            };
            for (self.retired_peer_cids) |known| {
                if (!known.valid) continue;
                if (known.seq == entry.seq) return checkPeerCidIdentity(known, entry);
                if (std.mem.eql(u8, known.cid.slice(), entry.cid.slice())) return error.ProtocolViolation;
            }

            var duplicate = false;
            for (self.peer_cid_table) |known| {
                if (!known.valid) continue;
                if (known.seq == entry.seq) {
                    try checkPeerCidIdentity(known, entry);
                    duplicate = true;
                } else if (std.mem.eql(u8, known.cid.slice(), entry.cid.slice())) {
                    return error.ProtocolViolation;
                }
            }

            self.peer_cid_retire_prior = @max(self.peer_cid_retire_prior, ncid.retire_prior_to);
            if (self.peer_dcid_sequence < self.peer_cid_retire_prior) {
                self.peer_dcid_sequence = entry.seq;
                @memcpy(self.peer_scid[0..entry.cid.len], entry.cid.slice());
                self.peer_scid_len = entry.cid.len;
                @memset(&self.peer_cid.bytes, 0);
                const n = @min(entry.cid.len, cid_mod.len);
                @memcpy(self.peer_cid.bytes[0..n], entry.cid.bytes[0..n]);
            }

            for (&self.peer_cid_table) |*known| {
                if (known.valid and known.seq < self.peer_cid_retire_prior) {
                    try self.rememberRetiredPeerCid(known.*);
                    known.* = .{};
                }
            }

            if (entry.seq < self.peer_cid_retire_prior) {
                try self.rememberRetiredPeerCid(entry);
                return;
            }

            if (!duplicate) {
                for (&self.peer_cid_table) |*known| {
                    if (!known.valid) {
                        known.* = entry;
                        break;
                    }
                } else return error.ConnectionIdLimitError;
            }
        }

        fn findCidRetirement(self: *Self, seq: u62) ?*?CidRetirement {
            for (&self.cid_retirements) |*slot| {
                if (slot.* != null and slot.*.?.seq == seq) return slot;
            }
            return null;
        }

        fn flushCidRetirements(self: *Self) void {
            if (self.hot.state != .established) return;
            for (&self.cid_retirements) |*slot| {
                if (slot.*) |*retirement| {
                    if (retirement.state == .queued) continue;
                    if (retirement.state == .in_flight and self.loss.sent.get(retirement.packet_number, 2) != null)
                        continue;
                    const pos = frame.encodeFrame(&self.pkt_scratch, .{ .retire_connection_id = retirement.seq });
                    var fi = loss_recovery_mod.SentFrameInfo{ .count = 1 };
                    fi.frames[0] = .{ .retire_connection_id = retirement.seq };
                    retirement.packet_number = self.sendShortHeaderPacket(pos, fi, true) catch return;
                    retirement.state = .queued;
                }
            }
        }

        /// Return whether a locally issued CID still routes to this connection. The
        /// alternate ID counts only once it was issued to the peer.
        pub fn acceptsLocalCid(self: *const Self, dcid: []const u8) bool {
            return (!self.local_cid_retired and std.mem.eql(u8, &self.local_cid.bytes, dcid)) or
                (self.alt_local_cid_issued and !self.alt_local_cid_retired and
                    std.mem.eql(u8, &self.alt_local_cid.bytes, dcid));
        }

        /// Return whether the peer has retired this locally issued ID. Packets sent to
        /// it must be dropped.
        pub fn isRetiredLocalCid(self: *const Self, dcid: []const u8) bool {
            return (self.local_cid_retired and std.mem.eql(u8, &self.local_cid.bytes, dcid)) or
                (self.alt_local_cid_retired and std.mem.eql(u8, &self.alt_local_cid.bytes, dcid));
        }

        fn processRetireConnectionId(self: *Self, seq: u62, dcid: []const u8) !void {
            const cid = switch (seq) {
                0 => &self.local_cid.bytes,
                1 => if (self.alt_local_cid_issued) &self.alt_local_cid.bytes else return error.ProtocolViolation,
                else => return error.ProtocolViolation,
            };
            if (std.mem.eql(u8, cid, dcid)) return error.ProtocolViolation;

            // This connection issues a fixed set. A valid packet retiring one
            // of these IDs must arrive on a different, still-active local ID.
            if (!self.acceptsLocalCid(dcid)) return error.ProtocolViolation;
            if (seq == 0) self.local_cid_retired = true else self.alt_local_cid_retired = true;
        }

        /// Queue a MAX_STREAM_DATA frame advertising `new_max` bytes for `stream_id`.
        fn queueMaxStreamData(self: *Self, stream_id: u62, new_max: u62) !void {
            var fpos: usize = 0;
            fpos += frame.encodeFrame(self.pkt_scratch[fpos..], .{ .max_stream_data = .{
                .stream_id = stream_id,
                .max_data = new_max,
            } });
            var fi = loss_recovery_mod.SentFrameInfo{};
            fi.frames[0] = .{ .max_stream_data = .{ .stream_id = stream_id, .max_data = new_max } };
            fi.count = 1;
            _ = try self.sendShortHeaderPacket(fpos, fi, true);
        }

        /// Queue a STREAM_DATA_BLOCKED frame (RFC 9000 §19.13) for the given stream.
        /// Sent when the sender is blocked by flow control at `max` bytes.
        fn queueStreamDataBlocked(self: *Self, stream_id: u62, max: u62) !void {
            var fpos: usize = 0;
            fpos += frame.encodeFrame(self.pkt_scratch[fpos..], .{ .stream_data_blocked = .{
                .stream_id = stream_id,
                .max = max,
            } });
            // Informational; not tracked for loss recovery.
            _ = try self.sendShortHeaderPacket(fpos, null, false);
        }

        /// A blocked write is retried often, so a limit is reported once, and again
        /// only after a PTO in case the frame was lost.
        fn blockedReportDue(self: *const Self, limit: u64, last_limit: u64, last_ns: i64) bool {
            const pto: i64 = @intCast(@min(self.loss.rtt.ptoBase(self.cached_max_ack_delay_ns), @as(u64, std.math.maxInt(i64))));
            return limit != last_limit or self.current_time_ns -| last_ns >= pto;
        }

        fn reportStreamBlocked(self: *Self, st: *stream_mod.Stream) void {
            if (!self.blockedReportDue(st.send_max, st.blocked_sdb_max, st.blocked_sdb_sent_ns)) return;
            self.queueStreamDataBlocked(st.id, @intCast(st.send_max)) catch {};
            st.blocked_sdb_max = st.send_max;
            st.blocked_sdb_sent_ns = self.current_time_ns;
        }

        /// DATA_BLOCKED (RFC 9000 §19.12).
        fn reportDataBlocked(self: *Self) void {
            const limit = self.conn_flow.send_max;
            if (!self.blockedReportDue(limit, self.blocked_data_max, self.blocked_data_sent_ns)) return;
            const len = frame.encodeFrame(&self.pkt_scratch, .{ .data_blocked = @intCast(limit) });
            // Informational; not tracked for loss recovery.
            _ = self.sendShortHeaderPacket(len, null, false) catch {};
            self.blocked_data_max = limit;
            self.blocked_data_sent_ns = self.current_time_ns;
        }

        /// Scan all streams and send MAX_STREAM_DATA frames for any whose recv window grew.
        fn flushPendingMaxStreamData(self: *Self) void {
            for (0..max_streams) |i| {
                if (!self.streams.occupied(i)) continue;
                const st = &self.streams.streams[i];
                if (st.shouldSendMaxStreamData()) {
                    const new_max = st.takeMaxStreamData();
                    self.queueMaxStreamData(st.id, new_max) catch return;
                    st.last_sent_max_stream_data = new_max;
                }
            }
        }

        /// Batch MAX_DATA and MAX_STREAM_DATA frames into a single 1-RTT packet.
        /// Called from tick() to replace the individual queueMaxData +
        /// flushPendingMaxStreamData calls when the connection is established.
        ///
        /// MAX_DATA: tracked in SentFrameInfo (loss recovery sets pending_max_data on loss).
        /// MAX_STREAM_DATA: tracked too; on loss the watermark is reset so it is sent again.
        pub fn flushControlFrames(self: *Self) !void {
            try self.flushHandshakeDone();
            while (try self.flushControlPacket(0)) {}
        }

        fn flushHandshakeDone(self: *Self) !void {
            if (!self.pending_handshake_done) return;
            try self.queueHandshakeDone(true);
            self.pending_handshake_done = false;
        }

        /// Queue one batch of credit updates. Returns true if more updates are due.
        fn flushControlPacket(self: *Self, min_payload: usize) !bool {
            if (self.app_keys == null) return false;

            // Leave room for Short Header (~13 bytes) + AEAD tag (16 bytes).
            // maxDatagramSize() is at most MAX_SEND_PACKET_SIZE, the size of
            // pkt_scratch; MAX_PACKET_SIZE would let fpos exceed its bounds.
            const frame_budget = self.maxDatagramSize() - 30;
            var fpos: usize = 0;
            var fi = loss_recovery_mod.SentFrameInfo{};
            var has_ack_eliciting = false;
            var more = false;

            // Data can be read through the pointer from `streams.get()`.
            var it = self.streams.iter();
            while (it.next()) |st| self.releaseReceived(st);

            // 1. Pending MAX_DATA frame
            if (self.pending_max_data) {
                const new_max: u62 = @intCast(@min(self.conn_flow.recv_max, std.math.maxInt(u62)));
                fpos += frame.encodeFrame(self.pkt_scratch[fpos..], .{ .max_data = new_max });
                if (fi.count < loss_recovery_mod.MAX_FRAMES_PER_PACKET) {
                    fi.frames[fi.count] = .{ .max_data = new_max };
                    fi.count += 1;
                }
                has_ack_eliciting = true;
            }

            // 1b. Pending MAX_STREAMS_BIDI frame
            if (self.pending_max_streams_bidi) |max_bidi| {
                const f_frame: frame.Frame = .{ .max_streams_bidi = max_bidi };
                const encoded_len = frame.encodeFrame(self.pkt_scratch[fpos..], f_frame);
                if (fpos + encoded_len <= frame_budget) {
                    fpos += encoded_len;
                    if (fi.count < loss_recovery_mod.MAX_FRAMES_PER_PACKET) {
                        fi.frames[fi.count] = .{ .max_streams_bidi = max_bidi };
                        fi.count += 1;
                    }
                    has_ack_eliciting = true;
                }
            }

            // 1c. Pending MAX_STREAMS_UNI frame
            if (self.pending_max_streams_uni) |max_uni| {
                const f_frame: frame.Frame = .{ .max_streams_uni = max_uni };
                const encoded_len = frame.encodeFrame(self.pkt_scratch[fpos..], f_frame);
                if (fpos + encoded_len <= frame_budget) {
                    fpos += encoded_len;
                    if (fi.count < loss_recovery_mod.MAX_FRAMES_PER_PACKET) {
                        fi.frames[fi.count] = .{ .max_streams_uni = max_uni };
                        fi.count += 1;
                    }
                    has_ack_eliciting = true;
                }
            }

            // 2. Pending MAX_STREAM_DATA frames.
            for (0..max_streams) |i| {
                if (!self.streams.occupied(i)) continue;
                const st = &self.streams.streams[i];
                if (!st.shouldSendMaxStreamData()) continue;
                if (fi.count == loss_recovery_mod.MAX_FRAMES_PER_PACKET) {
                    more = true;
                    break;
                }
                const new_max = st.takeMaxStreamData();
                const f_frame: frame.Frame = .{ .max_stream_data = .{
                    .stream_id = st.id,
                    .max_data = new_max,
                } };
                const encoded_len = frame.encodeFrame(self.pkt_scratch[fpos..], f_frame);
                if (fpos + encoded_len > frame_budget) break; // packet full
                fpos += encoded_len;
                fi.frames[fi.count] = .{ .max_stream_data = .{ .stream_id = st.id, .max_data = new_max } };
                fi.count += 1;
                has_ack_eliciting = true;
            }

            if (fpos == 0) return false;
            if (fpos < min_payload) {
                fpos += frame.encodeFrame(self.pkt_scratch[fpos..], .{ .padding = min_payload - fpos });
            }
            _ = try self.sendShortHeaderPacket(fpos, fi, has_ack_eliciting);
            for (fi.frames[0..fi.count]) |info| switch (info) {
                .max_data => self.pending_max_data = false,
                .max_streams_bidi => self.pending_max_streams_bidi = null,
                .max_streams_uni => self.pending_max_streams_uni = null,
                .max_stream_data => |m| if (self.streams.get(m.stream_id)) |st| {
                    st.last_sent_max_stream_data = m.max_data;
                },
                else => unreachable,
            };
            return more;
        }

        // -----------------------------------------------------------------------
        // Key update (RFC 9001 §6)
        // -----------------------------------------------------------------------

        /// Rotate application keys: promote next → current, flip key_phase bit,
        /// derive the new next generation.  Called on peer-initiated key updates
        /// (inside processShortHeaderPacket) and as part of initiateKeyUpdate.
        pub fn rotateKeys(self: *Self) void {
            // Retain old RX keys so in-flight packets from the peer (sent before it
            // saw our new key-phase bit) can still be decrypted (RFC 9001 §6.1).
            // Cleared once the peer confirms the new phase (first same-phase RX hit).
            // Zero any previously-retained old keys before overwriting them, matching
            // the defence-in-depth zeroing of app_keys below (a second rotation before
            // the prior old keys were cleared must not drop their material un-wiped).
            if (self.old_app_keys) |*prev_old| {
                std.crypto.secureZero(u8, @as(*volatile [@sizeOf(tls.AppKeys)]u8, @ptrCast(prev_old)));
            }
            self.old_app_keys = self.app_keys;
            // Zero the outgoing application keys before replacing them (RFC 9001 §6,
            // defence-in-depth: previous-epoch key material must not linger in memory).
            if (self.app_keys) |*old| {
                std.crypto.secureZero(u8, @as(*volatile [@sizeOf(tls.AppKeys)]u8, @ptrCast(old)));
            }
            self.app_keys = self.next_app_keys;
            // Zero old cached key schedule (defense-in-depth: AES round keys are key material).
            if (self.cached_app_keys) |*old_cached| {
                std.crypto.secureZero(u8, @as(*volatile [@sizeOf(crypto_simd.CachedKeyCtx)]u8, @ptrCast(old_cached)));
            }
            self.cached_app_keys = self.cached_next_keys;
            self.current_key_phase = !self.current_key_phase;
            self.current_key_generation += 1;
            self.key_update_pending = false;
            // RFC 9001 §6.6: the confidentiality budget is per-key — restart it for the
            // new app send key (covers both locally-forced and peer-initiated updates).
            self.app_tx_pkts = 0;
            std.log.scoped(.quic).info("[KPHS] key phase rotated to {d}", .{@intFromBool(self.current_key_phase)});

            // Derive next-next generation from the (now-current) secrets.
            const new_client = crypto.deriveNextAppSecret(self.next_client_secret, self.quic_version);
            const new_server = crypto.deriveNextAppSecret(self.next_server_secret, self.quic_version);

            // Zero the outgoing secrets before overwriting (defence-in-depth).
            std.crypto.secureZero(u8, @as(*volatile [32]u8, @ptrCast(&self.next_client_secret)));
            std.crypto.secureZero(u8, @as(*volatile [32]u8, @ptrCast(&self.next_server_secret)));

            self.next_client_secret = new_client;
            self.next_server_secret = new_server;
            const cipher = self.tls_state.negotiatedCipher();
            self.next_app_keys = tls.AppKeys{
                .client = crypto.derivePacketKeysWithSuite(self.next_client_secret, self.quic_version, cipher),
                .server = crypto.derivePacketKeysWithSuite(self.next_server_secret, self.quic_version, cipher),
            };
            // RFC 9001 §6.1: header protection key does not change with key updates.
            if (self.app_keys) |cur| {
                self.next_app_keys.?.client.hp = cur.client.hp;
                self.next_app_keys.?.server.hp = cur.server.hp;
            }
            // Cache rotated key schedule.
            self.cached_next_keys = crypto_simd.CachedKeyCtx.init(self.rxNextAppKeys().?);
        }

        /// Initiate a locally-triggered key update (RFC 9001 §6).
        /// Returns error.NotEstablished if the handshake is not complete,
        /// or error.KeyUpdatePending if a previous update has not been acknowledged.
        pub fn initiateKeyUpdate(self: *Self) !void {
            if (self.app_keys == null) return error.NotEstablished;
            if (self.key_update_pending) return error.KeyUpdatePending;
            self.rotateKeys(); // flips phase, derives new next, clears pending
            self.key_update_pending = true; // signal TX side to use new key_phase
        }

        /// Derive client and server secrets for a given generation (0=initial, 1+=rotations).
        /// Used for SSLKEYLOG to track all key generations.
        pub fn deriveSecretsForGeneration(self: *const Self, generation: u32) struct { client: [32]u8, server: [32]u8 } {
            var client = self.tls_state.clientAppSecret();
            var server = self.tls_state.serverAppSecret();
            for (0..generation) |_| {
                client = crypto.deriveNextAppSecret(client, self.quic_version);
                server = crypto.deriveNextAppSecret(server, self.quic_version);
            }
            return .{ .client = client, .server = server };
        }

        // -----------------------------------------------------------------------
        // Path migration (RFC 9000 §9)
        // -----------------------------------------------------------------------

        /// Follow the peer to the source address of the current datagram (RFC 9000
        /// §9.2, §9.3). The caller has checked that it carried a packet that is not
        /// probing and has the highest packet number so far among those.
        fn updatePeerAddr(self: *Self, io: ?std.Io) void {
            const src = self.rx.src orelse return;
            if (self.peer_addr.eql(src)) return;
            if (self.hot.state != .established) return;

            // Going back to the address validated last needs no new validation (§9.3).
            if (self.validated_peer_addr) |validated| {
                if (validated.eql(src)) return self.returnToValidatedAddr(src);
            }

            var challenge: [8]u8 = undefined;
            (io orelse return).random(&challenge);
            // Read before the RTT estimate restarts.
            const old_pto = self.loss.rtt.ptoBase(self.cached_max_ack_delay_ns);
            // §9.4: a port-only change is usually a NAT rebinding and keeps the
            // recovery state. The new port is an unvalidated address all the same.
            if (!SocketAddr.isPortOnlyChange(self.peer_addr, src)) self.resetPathRecovery();
            self.path_validated = false;
            self.prev_peer_addr = self.peer_addr;
            self.peer_addr = src;
            self.resetPathChallenges();
            // The budget of the new address starts with this datagram (§8, §9.3.1).
            self.startAddressBudget(self.rx.len);
            self.startValidationTimers(old_pto);
            // Without the ACK: the frames of this packet are not processed yet, so it
            // cannot be acknowledged here. receive() does that after them.
            self.pending_path_challenge = challenge;
            self.path_challenge_due = true;
            self.queuePathFrame(.{ .challenge = challenge }, false, .within_limit) catch {};
            self.events.push(.path_migrated);
        }

        /// Set the validation deadline and the PATH_CHALLENGE resend timer. `old_pto`
        /// is the PTO from before the path changed.
        fn startValidationTimers(self: *Self, old_pto: u64) void {
            // RFC 9000 §8.2.4: give up after three times the larger of that PTO and
            // the PTO of a new path, which starts at an RTT of 333 ms (RFC 9002 §6.2.2).
            const new_path: loss_recovery_mod.RttEstimator = .{ .smoothed_rtt = 333_000_000, .rtt_var = 166_500_000 };
            const pto = @max(old_pto, new_path.ptoBase(self.cached_max_ack_delay_ns));
            self.path_validation_deadline_ns = self.current_time_ns +| @as(i64, @intCast(@min(pto *| 3, std.math.maxInt(i64))));
            self.path_challenge_interval_ns = @intCast(@min(old_pto, PATH_CHALLENGE_MAX_INTERVAL_NS));
            self.path_challenge_resend_ns = self.current_time_ns +| self.path_challenge_interval_ns;
        }

        /// Start the anti-amplification limit of the peer address (RFC 9000 §8.1,
        /// §9.3.1) with `received` bytes. Queued packets count against the limit of
        /// the address they are sent to: until it is validated, send() builds those
        /// for this one again, and keeps the ones that do not fit yet.
        fn startAddressBudget(self: *Self, received: usize) void {
            self.bytes_unvalidated_recv = received;
            self.bytes_unvalidated_sent = 0;
            if (self.path_validated) return;
            var i = self.sq_head;
            while (i != self.sq_tail) : (i +%= 1) {
                const meta = &self.sq_meta[i & (SEND_QUEUE_DEPTH - 1)];
                meta.uncounted = if (meta.dest) |dest| dest.eql(self.peer_addr) else true;
            }
        }

        /// True unless `payload` has a frame that is not a probing frame (RFC 9000
        /// §9.1). A malformed probing frame does not count as one. This runs for almost
        /// every 1-RTT packet, so the first frame that is not probing decides without
        /// being parsed.
        fn isProbing(payload: []const u8) bool {
            var pos: usize = 0;
            while (pos < payload.len) {
                switch (payload[pos]) {
                    0x00 => pos += 1, // PADDING
                    // NEW_CONNECTION_ID, PATH_CHALLENGE, PATH_RESPONSE
                    0x18, 0x1a, 0x1b => pos += (frame.parseFrame(payload[pos..]) catch return true).consumed,
                    else => return false,
                }
            }
            return true;
        }

        /// The PATH_RESPONSE goes to the address the challenge came from (RFC 9000
        /// §8.2.2). One datagram gets one, for its first PATH_CHALLENGE. When the
        /// address is not the peer address, the reply stays within three times the
        /// size of the datagram (§8, §9.3.1).
        fn answerPathChallenge(self: *Self, data: [8]u8) !void {
            if (self.rx.responded) return;
            const src = self.rx.src orelse self.peer_addr;
            var expand: Expand = .within_limit;
            if (!src.eql(self.peer_addr)) {
                const limit = self.rx.len *| 3;
                expand = if (PATH_DATAGRAM_SIZE <= limit) .always else .never;
                if (expand == .never and 1 + @as(usize, self.peer_scid_len) + 4 + 9 + 16 > limit) return;
            }
            self.queuePathResponse(data, src, expand) catch return;
            self.rx.responded = true;
        }

        fn returnToValidatedAddr(self: *Self, addr: SocketAddr) void {
            if (!SocketAddr.isPortOnlyChange(self.peer_addr, addr)) self.resetPathRecovery();
            self.prev_peer_addr = self.peer_addr;
            self.peer_addr = addr;
            self.path_validated = true;
            self.pending_path_challenge = null;
            self.path_validation_deadline_ns = null;
            self.resetPathChallenges();
            self.events.push(.path_migrated);
        }

        /// RFC 9000 §9.3.2: validation of a new peer address failed, so go back to
        /// the last validated one.
        fn onPathValidationFailed(self: *Self) void {
            self.path_validation_deadline_ns = null;
            // The address stays validated when only the MTU check times out.
            if (self.path_mtu_check) {
                self.path_mtu_check = false;
                self.pending_path_challenge = null;
                return;
            }
            if (self.hot.state != .established or self.pending_path_challenge == null) return;
            const addr = self.validated_peer_addr orelse return;
            if (!addr.eql(self.peer_addr)) self.returnToValidatedAddr(addr);
        }

        /// Next time to resend a PATH_CHALLENGE, with the usual PTO backoff.
        fn challengePto(self: *const Self) i64 {
            const shift: u6 = @intCast(@min(self.loss.pto_count, 5));
            const pto = self.loss.rtt.ptoBase(self.cached_max_ack_delay_ns) *| (@as(u64, 1) << shift);
            return self.current_time_ns +| @as(i64, @intCast(@min(pto, std.math.maxInt(i64))));
        }

        /// Restart RTT estimation and PTO for a new path.
        fn resetPathRecovery(self: *Self) void {
            // RFC 9000 §9.4 permits resetting congestion state on migration,
            // but resetting cwnd to INITIAL_CWND kills throughput: the server
            // must re-probe bandwidth from scratch after every address change.
            // Instead, preserve the congestion controller.  Reset smoothed_rtt
            // and rtt_var (the new path may differ), but KEEP min_rtt — resetting
            // it to the 10ms default causes time-loss thresholds (9/8 × 10ms) to
            // fire before retransmitted packets can be ACKed on a 30ms path,
            // creating an infinite retransmission loop.
            const saved_min_rtt = self.loss.rtt.min_rtt;
            self.loss.rtt = loss_recovery_mod.RttEstimator{};
            self.loss.rtt.min_rtt = saved_min_rtt;
            self.loss.pto_count = 0;
            // Don't proactively retransmit all in-flight packets — many may
            // have already been received by the client (ACKs still in transit).
            // Reset bytes_in_flight to unblock the cwnd check and clear
            // in_flight flags so old packets don't subtract from the counter
            // when later ACKed (which would desync bif and kill PTO).
            self.loss.bytes_in_flight = 0;
            self.loss.sent.clearInflight();
            self.time_loss_alarm_ns = null;
            self.pto_deadline_ns = self.current_time_ns +| @as(i64, @intCast(self.loss.rtt.ptoBase(self.cached_max_ack_delay_ns)));
        }

        /// Note that the peer has migrated to our advertised preferred_address
        /// (RFC 9000 §9.6).  Unlike a source-address migration, the peer keeps its
        /// source address and only changes the server destination it sends to, so
        /// the source-based detection above never fires; the owner of the sockets
        /// (which can see that `largest_nonprobing_pn` changed with a datagram on the
        /// preferred-address path) drives this instead.  Re-arm path validation and
        /// the per-path anti-amplification limit (RFC 9000 §8 / §9.3-§9.4), seeded
        /// with the triggering datagram's size, send a PATH_CHALLENGE, and emit the
        /// path_migrated event.  Congestion/RTT state is preserved — the underlying
        /// path is physically unchanged; only the server's local address differs.
        /// `recv_bytes` is the size of the datagram that triggered the migration so
        /// the 3x amplification budget starts from a real received amount. With 0,
        /// nothing is sent until a datagram arrives from the peer.
        pub fn notePreferredAddressMigration(self: *Self, recv_bytes: usize, io: std.Io) !void {
            if (self.hot.state != .established) return;
            self.path_validated = false;
            self.resetPathChallenges();
            self.startAddressBudget(recv_bytes);
            self.startValidationTimers(self.loss.rtt.ptoBase(self.cached_max_ack_delay_ns));
            var challenge: [8]u8 = undefined;
            io.random(&challenge);
            try self.sendPathChallenge(challenge);
            self.events.push(.path_migrated);
        }

        /// Helper: normalize address to IPv6 for token hashing.
        fn normalizeAddressToIPv6(src: SocketAddr) [16]u8 {
            var ipv6: [16]u8 = @as([16]u8, @splat(0));
            switch (src) {
                .v4 => |v4| {
                    ipv6[10] = 0xff;
                    ipv6[11] = 0xff;
                    @memcpy(ipv6[12..16], &v4.addr);
                },
                .v6 => |v6| {
                    @memcpy(ipv6[0..16], &v6.addr);
                },
            }
            return ipv6;
        }

        /// Generate a stateless Retry token (62 bytes).
        /// Format: [12]u8 nonce || [34]u8 AES-128-GCM(plaintext) || [16]u8 tag
        /// Plaintext: [16]u8 IPv6-normalized address || [2]u8 port || [8]u8 timestamp || [8]u8 ODCID
        // Token size: nonce(12) + ciphertext(47) + tag(16) = 75 bytes.
        // Plaintext layout: odcid_len(1) + odcid(20, zero-padded) + addr(16) + port(2) + ts(8) = 47 bytes.
        pub const TOKEN_SIZE: usize = 75;

        pub fn generateToken(self: *const Self, src: SocketAddr, odcid: []const u8, now_ns: i64, io: std.Io) [TOKEN_SIZE]u8 {
            // Normalize address to IPv6 for consistent handling
            const addr_ipv6 = normalizeAddressToIPv6(src);

            // Build plaintext (47 bytes): odcid_len(1) + odcid(20) + addr(16) + port(2) + ts(8)
            var plaintext: [47]u8 = @as([47]u8, @splat(0));
            var pos: usize = 0;

            // Original DCID length (1 byte) + DCID bytes (padded to 20)
            plaintext[pos] = @intCast(@min(odcid.len, 20));
            pos += 1;
            const copy_len = @min(odcid.len, 20);
            @memcpy(plaintext[pos..][0..copy_len], odcid[0..copy_len]);
            pos += 20; // always advance by 20 (zero-padded)

            // Address (16 bytes)
            @memcpy(plaintext[pos..][0..16], &addr_ipv6);
            pos += 16;

            // Port (2 bytes, big-endian)
            const port: u16 = switch (src) {
                .v4 => |v4| v4.port,
                .v6 => |v6| v6.port,
            };
            std.mem.writeInt(u16, plaintext[pos..][0..2], port, .big);
            pos += 2;

            // Timestamp (8 bytes, unsigned, saturating)
            const now_u64: u64 = @intCast(@max(now_ns, 0));
            std.mem.writeInt(u64, plaintext[pos..][0..8], now_u64, .little);
            pos += 8;

            std.debug.assert(pos == 47);

            // Generate random nonce
            var token: [TOKEN_SIZE]u8 = undefined;
            var nonce: [12]u8 = undefined;
            io.random(&nonce);

            // Derive token key from secret via HKDF-Expand
            var token_key: [16]u8 = undefined;
            const label = "zquic retry token key";
            std.crypto.kdf.hkdf.HkdfSha256.expand(&token_key, label, self.config.token_secret);

            // Encrypt plaintext with AES-128-GCM
            var ciphertext: [47]u8 = undefined;
            var tag: [16]u8 = undefined;
            std.crypto.aead.aes_gcm.Aes128Gcm.encrypt(&ciphertext, &tag, &plaintext, &.{}, nonce, token_key);

            // Assemble token: nonce || ciphertext || tag
            @memcpy(token[0..12], &nonce);
            @memcpy(token[12..59], &ciphertext);
            @memcpy(token[59..75], &tag);

            // Defense-in-depth: zero plaintext after encryption (no longer needed)
            std.crypto.secureZero(u8, @as(*volatile [47]u8, @ptrCast(&plaintext)));
            // Also zero the temporary token_key (though it's derived from config secret)
            std.crypto.secureZero(u8, @as(*volatile [16]u8, @ptrCast(&token_key)));

            return token;
        }

        /// Validate a token from an Initial packet.
        /// Returns the original DCID (raw bytes, length) on success, null on failure.
        pub const ValidatedToken = struct { raw: [20]u8, len: u8 };
        pub fn validateToken(self: *const Self, token: []const u8, src: SocketAddr, now_ns: i64) ?ValidatedToken {
            // Token must be exactly TOKEN_SIZE (75) bytes
            if (token.len != TOKEN_SIZE) return null;

            // Extract components: nonce(12) + ciphertext(47) + tag(16)
            const nonce = token[0..12];
            const ciphertext = token[12..59];
            const tag_in = token[59..75];

            // Derive token key
            var token_key: [16]u8 = undefined;
            const label = "zquic retry token key";
            std.crypto.kdf.hkdf.HkdfSha256.expand(&token_key, label, self.config.token_secret);

            // Decrypt with AES-128-GCM
            var plaintext: [47]u8 = undefined;
            // Defense-in-depth: zero plaintext after validation (no longer needed)
            defer std.crypto.secureZero(u8, @as(*volatile [47]u8, @ptrCast(&plaintext)));
            var tag_arr: [16]u8 = undefined;
            @memcpy(&tag_arr, tag_in);

            var nonce_arr: [12]u8 = undefined;
            @memcpy(&nonce_arr, nonce);

            std.crypto.aead.aes_gcm.Aes128Gcm.decrypt(
                &plaintext,
                ciphertext[0..47],
                tag_arr,
                &.{},
                nonce_arr,
                token_key,
            ) catch return null;

            // Extract fields from plaintext: odcid_len(1) + odcid(20) + addr(16) + port(2) + ts(8)
            var pos: usize = 0;

            // Original DCID length + bytes
            const odcid_len: u8 = if (plaintext[pos] <= 20) plaintext[pos] else return null;
            pos += 1;
            var odcid_raw: [20]u8 = @as([20]u8, @splat(0));
            @memcpy(&odcid_raw, plaintext[pos..][0..20]);
            pos += 20;

            // Address (16 bytes, must match normalized version)
            const addr_ipv6_stored = plaintext[pos..][0..16];
            const addr_ipv6_current = normalizeAddressToIPv6(src);
            if (!std.mem.eql(u8, addr_ipv6_stored, &addr_ipv6_current)) return null;
            pos += 16;

            // Port (2 bytes, must match)
            const port_stored = std.mem.readInt(u16, plaintext[pos..][0..2], .big);
            const port_current: u16 = switch (src) {
                .v4 => |v4| v4.port,
                .v6 => |v6| v6.port,
            };
            if (port_stored != port_current) return null;
            pos += 2;

            // Timestamp validation
            const issued_at_u64 = std.mem.readInt(u64, plaintext[pos..][0..8], .little);
            pos += 8;

            std.debug.assert(pos == 47);

            const now_u64: u64 = @intCast(@max(now_ns, 0));

            // Reject tokens from the future (clock skew)
            if (issued_at_u64 > now_u64) return null;

            // Reject expired tokens
            const elapsed_u64 = now_u64 - issued_at_u64;
            const validity_u64: u64 = @intCast(@max(self.config.token_validity_ns, 0));
            if (elapsed_u64 > validity_u64) return null;

            return .{ .raw = odcid_raw, .len = odcid_len };
        }
    };
}

test "negotiated idle deadline: omitted peer value leaves the local timeout in effect" {
    const ms = std.time.ns_per_ms;
    const now = 1000 * ms;
    var conn = try Connection(16).accept(.{ .idle_timeout_ns = 6000 * ms }, std.testing.io);
    defer conn.deinit();
    conn.current_time_ns = now;
    conn.rx.src = .{ .v4 = .{ .addr = .{ 127, 0, 0, 1 }, .port = 12345 } };
    const peer = try transport_params.decode(&.{});
    conn.applyPeerIdleTimeout(peer.max_idle_timeout_ms);
    try std.testing.expectEqual(@as(?i64, now + 6000 * ms), conn.idle_deadline_ns);
}

test "negotiated idle deadline: rearming applies three current PTOs" {
    const ms = std.time.ns_per_ms;
    const now = 1000 * ms;
    var conn = try Connection(16).accept(.{ .idle_timeout_ns = 10 * ms }, std.testing.io);
    defer conn.deinit();
    conn.current_time_ns = now;
    conn.rx.src = .{ .v4 = .{ .addr = .{ 127, 0, 0, 1 }, .port = 12345 } };
    conn.loss.rtt.smoothed_rtt = 40 * ms;
    conn.loss.rtt.rtt_var = 5 * ms;
    conn.applyPeerIdleTimeout(5);
    // PTO = 40ms + 4 × 5ms + 25ms.
    try std.testing.expectEqual(@as(?i64, now + 255 * ms), conn.idle_deadline_ns);

    conn.current_time_ns += ms;
    conn.loss.rtt.smoothed_rtt = 50 * ms;
    conn.onPacketAccepted(2);
    try std.testing.expectEqual(@as(?i64, now + 286 * ms), conn.idle_deadline_ns);
    conn.tick(now + 286 * ms - 1);
    try std.testing.expect(!conn.isClosed());
    conn.tick(now + 286 * ms);
    try std.testing.expect(conn.isClosed());
}

test "stateless reset: the token of a server with an empty connection ID is kept" {
    const testing = std.testing;
    const io = testing.io;
    const NetSim = @import("netsim.zig").NetSim;
    var sim = NetSim.init(.{ .seed = 152 });
    var server = try Connection(16).accept(.{}, io);
    defer server.deinit();
    var client = try Connection(16).connect(.{ .insecure_skip_server_verification = true }, io);
    defer client.deinit();
    try testing.expect(try sim.runPairHandshake(&client, &server, io));

    // Complete the handshake again as if the server had used an empty ID, which
    // this implementation never does itself.
    client.peer_cid_table = @splat(.{});
    client.peer_initial_scid_set = false;
    client.notePeerInitialScid(&.{});
    client.peer_scid_len = 0;
    client.hot.state = .handshake;
    client.tls_state.client.peer_transport_params.stateless_reset_token = @splat(0x77);
    try client.completeHandshake();
    try client.queuePing();
    var out: [1500]u8 = undefined;
    while (client.send(&out, sim.now_ns) != 0) {}
    try testing.expect(client.checkStatelessReset(&@as([32]u8, @splat(0x77))));
}

test "connection: acknowledged CRYPTO ranges merge and leave the rest to send" {
    var acked: AckedCrypto = .{};
    _ = acked.add(100, 200);
    _ = acked.add(300, 400);
    _ = acked.add(0, 50);
    try std.testing.expectEqual(@as(u8, 3), acked.count);
    try std.testing.expectEqual(@as(usize, 50), acked.unacked(0, 500).?.start);
    try std.testing.expectEqual(@as(usize, 100), acked.unacked(0, 500).?.end);
    try std.testing.expectEqual(@as(usize, 400), acked.unacked(300, 500).?.start);
    try std.testing.expect(acked.unacked(110, 190) == null);
    try std.testing.expectEqual(@as(u32, 150), acked.add(50, 320));
    try std.testing.expectEqual(@as(u32, 0), acked.add(60, 300));
    try std.testing.expectEqual(@as(u8, 1), acked.count);
    try std.testing.expectEqual(@as(usize, 400), acked.unacked(0, 500).?.start);

    var full: AckedCrypto = .{};
    for (0..20) |i| _ = full.add(@intCast(i * 10), @intCast(i * 10 + 5));
    try std.testing.expectEqual(@as(u8, 16), full.count);
    try std.testing.expectEqual(@as(u32, 0), full.add(500, 510));
    try std.testing.expectEqual(@as(u32, 5), full.add(5, 10));
    try std.testing.expectEqual(@as(u8, 15), full.count);
    try std.testing.expectEqual(@as(usize, 15), full.unacked(0, 500).?.start);
}
