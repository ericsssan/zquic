//! QUIC stream multiplexing (RFC 9000 §2, §19.8).
//!
//! Stream ID encoding:
//!   bit 0: 0 = client-initiated, 1 = server-initiated
//!   bit 1: 0 = bidirectional,   1 = unidirectional

const std = @import("std");
const build_options = @import("build_options");

pub const STREAM_BUF_SIZE: usize = 32768;
/// Per-stream send-side retransmission buffer. Must exceed the connection BDP to avoid
/// throughput stall: at 10 Mbps / 100ms RTT, BDP ≈ 125 KB. Set -Dsend_buf_size=N
/// (power of 2) at build time to 2× your target BDP. True per-stream dynamic sizing
/// (via allocator + runtime RingBuf) is a future improvement.
/// Recv buffer stays at 32 KB (app consumes promptly via peekContiguous/inline borrow).
pub const SEND_BUF_SIZE: usize = build_options.send_buf_size;
comptime {
    if (SEND_BUF_SIZE < 1 or (SEND_BUF_SIZE & (SEND_BUF_SIZE - 1)) != 0)
        @compileError("send_buf_size must be a power of 2 >= 1");
}

pub const StreamState = enum(u8) {
    open,
    half_closed_local, // we sent FIN
    half_closed_remote, // remote sent FIN
    closed,
    reset,
};

/// Direction of the stream from the perspective of this endpoint.
pub const StreamDir = enum(u1) {
    client_initiated = 0,
    server_initiated = 1,
};

pub const StreamKind = enum(u1) {
    bidirectional = 0,
    unidirectional = 1,
};

pub fn streamDir(id: u62) StreamDir {
    return @fromBackingInt(@as(u1, @intCast(id & 1)));
}

pub fn streamKind(id: u62) StreamKind {
    return @fromBackingInt(@as(u1, @intCast((id >> 1) & 1)));
}

/// A heap-allocated ring buffer for the stream send side.
/// `cap` (buf.len) must be a power of two.
pub const SendBufDyn = struct {
    buf: []u8,
    rp: usize = 0,
    wp: usize = 0,

    pub fn init(cap: usize) !SendBufDyn {
        std.debug.assert(cap > 0 and cap & (cap - 1) == 0);
        return .{ .buf = try std.heap.page_allocator.alloc(u8, cap), .rp = 0, .wp = 0 };
    }

    pub fn deinit(self: *SendBufDyn) void {
        std.heap.page_allocator.free(self.buf);
        self.buf = &.{};
    }

    pub fn writable(self: *const SendBufDyn) usize {
        return self.buf.len - (self.wp - self.rp);
    }

    pub fn readable(self: *const SendBufDyn) usize {
        return self.wp - self.rp;
    }

    pub fn write(self: *SendBufDyn, data: []const u8) usize {
        const cap = self.buf.len;
        const n = @min(data.len, self.writable());
        if (n == 0) return 0;
        const start = self.wp & (cap - 1);
        const first = @min(n, cap - start);
        @memcpy(self.buf[start..][0..first], data[0..first]);
        if (n > first) @memcpy(self.buf[0 .. n - first], data[first..n]);
        self.wp += n;
        return n;
    }

    pub fn read(self: *SendBufDyn, out: []u8) usize {
        const cap = self.buf.len;
        const n = @min(out.len, self.readable());
        if (n == 0) return 0;
        const start = self.rp & (cap - 1);
        const first = @min(n, cap - start);
        @memcpy(out[0..first], self.buf[start..][0..first]);
        if (n > first) @memcpy(out[first..n], self.buf[0 .. n - first]);
        self.rp += n;
        return n;
    }

    pub fn writeAt(self: *SendBufDyn, rel_offset: usize, data: []const u8) usize {
        const cap = self.buf.len;
        if (rel_offset >= cap) return 0;
        const available = cap - rel_offset;
        const n = @min(data.len, available);
        if (n == 0) return 0;
        const start = (self.rp + rel_offset) & (cap - 1);
        const first = @min(n, cap - start);
        @memcpy(self.buf[start..][0..first], data[0..first]);
        if (n > first) @memcpy(self.buf[0 .. n - first], data[first..n]);
        return n;
    }

    pub fn peek(self: *const SendBufDyn, rel_offset: usize, out: []u8) usize {
        const cap = self.buf.len;
        const avail = self.readable();
        if (rel_offset >= avail) return 0;
        const n = @min(out.len, avail - rel_offset);
        if (n == 0) return 0;
        const start = (self.rp + rel_offset) & (cap - 1);
        const first = @min(n, cap - start);
        @memcpy(out[0..first], self.buf[start..][0..first]);
        if (n > first) @memcpy(out[first..n], self.buf[0 .. n - first]);
        return n;
    }

    pub fn discard(self: *SendBufDyn, n: usize) usize {
        const actual = @min(n, self.readable());
        self.rp += actual;
        return actual;
    }

    pub fn peekContiguous(self: *const SendBufDyn) []const u8 {
        const cap = self.buf.len;
        const n = self.readable();
        if (n == 0) return &.{};
        const start = self.rp & (cap - 1);
        const first = @min(n, cap - start);
        return self.buf[start..][0..first];
    }

    pub fn consume(self: *SendBufDyn, n: usize) void {
        self.rp += @min(n, self.readable());
    }
};

/// A fixed-size ring buffer for stream data (receive or send side).
/// `cap` must be a power of two (enforced by comptime assert).
pub fn RingBuf(comptime cap: usize) type {
    comptime {
        std.debug.assert(cap > 0 and cap & (cap - 1) == 0);
    }
    return struct {
        const Self = @This();
        buf: [cap]u8 = undefined,
        rp: usize = 0,
        wp: usize = 0,

        pub fn writable(self: *const Self) usize {
            return cap - (self.wp - self.rp);
        }

        pub fn readable(self: *const Self) usize {
            return self.wp - self.rp;
        }

        pub fn write(self: *Self, data: []const u8) usize {
            const n = @min(data.len, self.writable());
            if (n == 0) return 0;
            const start = self.wp & (cap - 1);
            const first = @min(n, cap - start);
            @memcpy(self.buf[start..][0..first], data[0..first]);
            if (n > first) {
                @memcpy(self.buf[0 .. n - first], data[first..n]);
            }
            self.wp += n;
            return n;
        }

        pub fn read(self: *Self, out: []u8) usize {
            const n = @min(out.len, self.readable());
            if (n == 0) return 0;
            const start = self.rp & (cap - 1);
            const first = @min(n, cap - start);
            @memcpy(out[0..first], self.buf[start..][0..first]);
            if (n > first) {
                @memcpy(out[first..n], self.buf[0 .. n - first]);
            }
            self.rp += n;
            return n;
        }

        /// Write data at `rel_offset` from the read pointer without advancing `wp`.
        /// Used by out-of-order reassembly; caller is responsible for advancing wp
        /// once contiguous bytes are determined.
        /// Returns the number of bytes actually written (capped by ring buffer window).
        pub fn writeAt(self: *Self, rel_offset: usize, data: []const u8) usize {
            if (rel_offset >= cap) return 0;
            const available = cap - rel_offset;
            const n = @min(data.len, available);
            if (n == 0) return 0;
            const start = (self.rp + rel_offset) & (cap - 1);
            const first = @min(n, cap - start);
            @memcpy(self.buf[start..][0..first], data[0..first]);
            if (n > first) @memcpy(self.buf[0 .. n - first], data[first..n]);
            return n;
        }

        /// Read bytes at rel_offset from the read pointer without consuming.
        pub fn peek(self: *const Self, rel_offset: usize, out: []u8) usize {
            const avail = self.readable();
            if (rel_offset >= avail) return 0;
            const n = @min(out.len, avail - rel_offset);
            if (n == 0) return 0;
            const start = (self.rp + rel_offset) & (cap - 1);
            const first = @min(n, cap - start);
            @memcpy(out[0..first], self.buf[start..][0..first]);
            if (n > first) {
                @memcpy(out[first..n], self.buf[0 .. n - first]);
            }
            return n;
        }

        /// Discard n bytes from the read side (advance rp without copying).
        pub fn discard(self: *Self, n: usize) usize {
            const actual = @min(n, self.readable());
            self.rp += actual;
            return actual;
        }

        /// Zero-copy read: return a slice into the internal buffer for the
        /// contiguous region starting at the read pointer.  If data wraps
        /// around the ring boundary, only the first (non-wrapped) portion
        /// is returned — call again after consume() to get the rest.
        ///
        /// The returned slice is valid until the next write/writeAt or
        /// until consume() advances past it.  Callers in the sans-IO model
        /// must finish reading before the next receive() call.
        pub fn peekContiguous(self: *const Self) []const u8 {
            const n = self.readable();
            if (n == 0) return &.{};
            const start = self.rp & (cap - 1);
            const first = @min(n, cap - start);
            return self.buf[start..][0..first];
        }

        /// Advance the read pointer by `n` bytes without copying.
        /// Paired with peekContiguous() for zero-copy reads.
        pub fn consume(self: *Self, n: usize) void {
            self.rp += @min(n, self.readable());
        }
    };
}

// ---------------------------------------------------------------------------
// Out-of-order reassembly: gap tracking (RFC 9000 §2.2)
// ---------------------------------------------------------------------------

/// Missing ranges tracked per stream. Data that would need one more is not
/// recorded and its packet not acknowledged, so this bounds memory, not
/// correctness. In simulated transfers with frames of 20 to 180 bytes and losses
/// up to 24 % at most 53 were open at once. 64 take 1 KiB, next to the 32 KiB
/// receive buffer.
pub const MAX_GAPS: usize = 64;

const Gap = struct {
    start: u64,
    end: u64,
};

/// Fixed-size sorted list of `[start, end)` byte ranges that have NOT yet been
/// received.  When a range is received (`fill`), overlapping gaps are trimmed,
/// split, or removed.  `contiguousFrom` returns how far from a base offset the
/// data stream is contiguous (no gaps).
pub const GapList = struct {
    gaps: [MAX_GAPS]Gap,
    count: usize,
    /// Highest stream offset we know about (highest `end` seen via `fill`).
    /// When `count == 0`, this is the contiguous frontier.
    window_end: u64,

    pub fn init(start: u64, end: u64) GapList {
        var gl = GapList{
            .gaps = undefined,
            .count = 1,
            .window_end = end,
        };
        gl.gaps[0] = .{ .start = start, .end = end };
        return gl;
    }

    /// Whether fill() can record `[offset, offset+len)`. A range needs a free slot
    /// when it lies strictly inside one gap or past the current window end.
    /// A range that starts at the first gap never does, so in-order data always fits.
    pub fn canFill(self: *const GapList, offset: u64, len: usize) bool {
        if (len == 0 or self.count < MAX_GAPS) return true;
        if (offset > self.window_end) return false;
        for (self.gaps[0..self.count]) |g| {
            if (g.start < offset and offset + len < g.end) return false;
        }
        return true;
    }

    /// Mark `[offset, offset+len)` as received. Does nothing unless canFill().
    /// If `offset` is past the current window end, a gap for the hole is added.
    pub fn fill(self: *GapList, offset: u64, len: usize) void {
        if (len == 0 or !self.canFill(offset, len)) return;
        const fstart = offset;
        const fend = offset + @as(u64, len);

        // If the new data starts beyond our tracked window, create a gap for the hole.
        if (fstart > self.window_end) {
            self.gaps[self.count] = .{ .start = self.window_end, .end = fstart };
            self.count += 1;
        }

        if (fend > self.window_end) self.window_end = fend;

        // Remove/trim gaps overlapping [fstart, fend).
        var i: usize = 0;
        while (i < self.count) {
            const g = &self.gaps[i];
            // No overlap: gap is entirely before or after the fill range.
            if (g.end <= fstart or g.start >= fend) {
                i += 1;
                continue;
            }
            if (fstart <= g.start and fend >= g.end) {
                // Fill covers entire gap → remove it.
                var j: usize = i;
                while (j + 1 < self.count) : (j += 1) {
                    self.gaps[j] = self.gaps[j + 1];
                }
                self.count -= 1;
                // Don't increment i (now points to the next gap after removal).
            } else if (fstart <= g.start and fend < g.end) {
                // Fill trims the start of the gap.
                g.start = fend;
                i += 1;
            } else if (fstart > g.start and fend >= g.end) {
                // Fill trims the end of the gap.
                g.end = fstart;
                i += 1;
            } else {
                // fstart > g.start and fend < g.end → split gap into two.
                // Shift gaps right to make room for the trailing fragment.
                var j: usize = self.count;
                while (j > i + 1) : (j -= 1) {
                    self.gaps[j] = self.gaps[j - 1];
                }
                self.gaps[i + 1] = .{ .start = fend, .end = g.end };
                g.end = fstart;
                self.count += 1;
                i += 2;
            }
        }
    }

    /// Return the highest stream offset reachable from `base` without a gap.
    /// - If a gap starts at `base`, returns `base` (no progress).
    /// - If the first gap starts after `base`, returns that gap's start.
    /// - If no gaps remain, returns `window_end` (all received).
    pub fn contiguousFrom(self: *const GapList, base: u64) u64 {
        if (self.count == 0) return self.window_end;
        for (self.gaps[0..self.count]) |g| {
            if (g.start <= base and base < g.end) return base; // gap at base
            if (g.start > base) return g.start; // gap after base
        }
        return self.window_end; // all gaps are before base
    }
};

/// Stream bytes `[offset, end)`.
pub const ByteRange = struct { offset: u64, end: u64 };

pub const Stream = struct {
    id: u62,
    state: StreamState,
    send_offset: u64,
    recv_offset: u64,
    recv_buf: RingBuf(STREAM_BUF_SIZE),
    /// Maximum bytes the remote is allowed to send on this stream.
    recv_max: u64,
    /// How far past the data read recv_max may go. At most STREAM_BUF_SIZE.
    recv_window: u64 = STREAM_BUF_SIZE,
    /// Part of the connection receive window this stream has given back.
    recv_released: u64 = 0,
    /// Maximum bytes we are allowed to send on this stream (set by remote).
    send_max: u64,

    // Send-side buffer: holds data until acknowledged (for retransmission).
    // Heap-allocated; sized at stream creation to 2× BDP (min SEND_BUF_SIZE).
    send_buf: SendBufDyn,
    /// Cumulative bytes acknowledged on the send side.
    send_acked: u64,
    /// Acknowledged ranges above send_acked. No two of them touch. When the list
    /// is full the highest range is forgotten, so its bytes are sent again.
    sack_ranges: [128]ByteRange,
    sack_count: u8,
    /// Bytes to send again that no list has room for: one range that covers all
    /// of them. An empty range stands for a lost FIN.
    lost: ?ByteRange = null,
    /// Longest frame sent so far; retransmissions need not be shorter.
    max_frame_len: u16 = 0,
    /// FIN has been queued for sending.
    send_fin: bool,
    /// FIN has been acknowledged by the remote.
    fin_acked: bool,
    /// RESET_STREAM to send. The connection takes it over and sends it until it is
    /// acknowledged.
    pending_reset: ?struct { error_code: u62, final_size: u62 },
    /// Pending STOP_SENDING error code (set when we want to stop receiving).
    pending_stop: ?u62,
    /// Byte offset at which the remote sent FIN; null until FIN received.
    /// State transition is deferred until recv_offset reaches this value.
    fin_recv_offset: ?u64,
    /// Final size of the peer's data, once a FIN or RESET_STREAM gave it.
    final_size: ?u64 = null,
    /// A FIN of the peer was received; data before it may still be missing.
    fin_received: bool = false,
    /// We reset our sending side: nothing more is sent on the stream.
    send_reset: bool = false,
    /// The peer reset its sending side with RESET_STREAM.
    peer_reset: bool = false,
    /// We reset the stream after our FIN or after the peer's reset: unread data is
    /// dropped from here on, but still counted. Never cleared.
    drop_unread: bool = false,
    /// Last recv_max value advertised to the peer via MAX_STREAM_DATA.
    /// When recv_max grows beyond this, a new MAX_STREAM_DATA frame is needed.
    last_sent_max_stream_data: u64,
    acked_max_stream_data: u62 = 0,
    /// Gap list for out-of-order reassembly (RFC 9000 §2.2).
    /// Tracks missing byte ranges within the current receive window.
    gap_list: GapList,
    /// Highest byte offset (exclusive end) ever seen on this stream's receive side.
    /// RFC 9000 §4.1: connection-level flow control tracks the sum of per-stream
    /// high-water marks, not raw bytes per frame. Updated by processStreamFrame.
    highest_recv_offset: u64,

    /// Inline borrow: slice of the packet holding in-order data that is not yet in
    /// recv_buf. Connection.receive() copies it to recv_buf before it returns.
    /// If non-null, peekInline() returns this instead of reading from recv_buf.
    inline_recv: ?[]const u8 = null,

    /// STREAM_DATA_BLOCKED throttle (RFC 9000 §19.13). The send loop retries a
    /// flow-control-blocked stream every ~1ms, so without throttling the server
    /// emits one STREAM_DATA_BLOCKED packet per retry (thousands/sec). Track the
    /// limit we last advertised as blocked and when, so we send one per distinct
    /// blocked limit and re-send at most once per PTO interval (loss resilience).
    blocked_sdb_max: u64 = std.math.maxInt(u64),
    blocked_sdb_sent_ns: i64 = 0,

    /// Create a stream with a heap-allocated send buffer of `buf_cap` bytes.
    /// `buf_cap` must be a power of two and >= 1.
    pub fn init(id: u62, buf_cap: usize) !Stream {
        return .{
            .id = id,
            .state = .open,
            .send_offset = 0,
            .recv_offset = 0,
            .recv_buf = .{},
            .recv_max = STREAM_BUF_SIZE,
            .send_max = STREAM_BUF_SIZE,
            .send_buf = try SendBufDyn.init(buf_cap),
            .send_acked = 0,
            .sack_ranges = undefined,
            .sack_count = 0,
            .send_fin = false,
            .fin_acked = false,
            .pending_reset = null,
            .pending_stop = null,
            .fin_recv_offset = null,
            .last_sent_max_stream_data = STREAM_BUF_SIZE,
            .gap_list = GapList.init(0, STREAM_BUF_SIZE),
            .highest_recv_offset = 0,
            .inline_recv = null,
        };
    }

    pub fn deinit(self: *Stream) void {
        self.send_buf.deinit();
    }

    pub fn isReadable(self: *const Stream) bool {
        return self.inline_recv != null or self.recv_buf.readable() > 0;
    }

    /// The inline-borrowed slice, if there is one. There is none once
    /// Connection.receive() has returned: the data is then in recv_buf.
    pub fn peekInline(self: *const Stream) ?[]const u8 {
        return self.inline_recv;
    }

    /// Consume inline-borrowed data and update flow control.
    pub fn consumeInline(self: *Stream) void {
        if (self.inline_recv) |data| {
            // The bytes never entered the ring buffer; move past their place in it.
            self.recv_buf.wp += data.len;
            self.inline_recv = null;
            self.advanceFrontier();
            self.consumeRecv(data.len);
        }
    }

    /// Flush inline borrow to ring buffer.
    /// Also advances recv_buf.wp for any out-of-order data (written via writeAt)
    /// that is now contiguous after the inline range was filled.
    pub fn flushInline(self: *Stream) void {
        if (self.inline_recv) |data| {
            const written = self.recv_buf.write(data);
            std.debug.assert(written == data.len); // canBorrow checked the window
            self.inline_recv = null;
            self.advanceFrontier();
        }
    }

    /// Whether in-order data can be handed out as a slice of the packet: it is
    /// next in line, nothing older is unread, and it is within all limits.
    pub fn canBorrow(self: *const Stream, offset: u64, end: u64) bool {
        return offset == self.recv_offset and end > offset and end <= self.recv_max and
            self.inline_recv == null and self.recv_buf.readable() == 0 and
            self.final_size == null;
    }

    fn setFinalSize(self: *Stream, size: u64) void {
        self.fin_recv_offset = size;
        self.final_size = size;
    }

    /// Check a final size given by a FIN or a RESET_STREAM (RFC 9000 §4.5): it never
    /// changes and is not below data already received.
    fn checkFinalSize(self: *const Stream, size: u64) !void {
        if (self.final_size) |known| {
            if (size != known) return error.FinalSizeError;
        } else if (size < @max(self.recv_offset, self.highest_recv_offset)) return error.FinalSizeError;
    }

    /// Expose the bytes that became contiguous to the reader.
    fn advanceFrontier(self: *Stream) void {
        const frontier = self.gap_list.contiguousFrom(self.recv_offset);
        if (frontier > self.recv_offset) {
            self.recv_buf.wp += @intCast(frontier - self.recv_offset);
            self.recv_offset = frontier;
        }
        self.checkFinTransition();
    }

    pub fn canSend(self: *const Stream, bytes: u64) bool {
        if (self.send_reset or
            self.state == .half_closed_local or
            self.state == .closed or
            self.state == .reset) return false;
        // Use checked addition to prevent wrap-around bypassing flow control.
        const end = std.math.add(u64, self.send_offset, bytes) catch return false;
        return end <= self.send_max;
    }

    /// Buffer incoming data. Supports out-of-order reassembly via the gap list.
    /// Returns an error if it exceeds the receive window or offset + len overflows
    /// u64. error.BufferFull means that nothing was recorded, for lack of space in
    /// the ring buffer or the gap list: the packet must not be acknowledged.
    pub fn receiveData(self: *Stream, offset: u64, data: []const u8, fin: bool) !void {
        const end = std.math.add(u64, offset, data.len) catch return error.OffsetOverflow;
        if (end > self.recv_max) return error.FlowControlViolation;

        // RFC 9000 §4.5: once the final size is known, data beyond it is an error.
        if (self.final_size) |size| {
            if (end > size) return error.FinalSizeError;
        }

        // Record the final byte offset when FIN is received; defer state transition
        // until recv_offset catches up (handles out-of-order FIN).
        if (fin) try self.checkFinalSize(end);
        const sets_final_size = fin and self.final_size == null;

        // Pure duplicate: all data already received.
        if (end <= self.recv_offset) {
            if (fin) self.fin_received = true;
            if (sets_final_size) self.setFinalSize(end);
            self.checkFinTransition();
            return;
        }

        // Trim leading overlap with already-received bytes.
        const effective_offset: u64 = if (offset < self.recv_offset) self.recv_offset else offset;
        const trim: usize = @intCast(effective_offset - offset);
        const effective_data = data[trim..];

        // Check both limits before anything is changed.
        // rel = offset from rp (bytes the app has already consumed).
        const rel: usize = @intCast(effective_offset - @as(u64, self.recv_buf.rp));
        if (effective_data.len > STREAM_BUF_SIZE -| rel or
            !self.gap_list.canFill(effective_offset, effective_data.len)) return error.BufferFull;

        if (fin) self.fin_received = true;
        if (sets_final_size) self.setFinalSize(end);
        _ = self.recv_buf.writeAt(rel, effective_data);
        self.gap_list.fill(effective_offset, effective_data.len);
        self.advanceFrontier();
    }

    /// Whether the peer's FIN and all data before it were received, or both sides
    /// have ended. A RESET_STREAM of the peer alone does not count.
    pub fn isFinished(self: *const Stream) bool {
        // After a reset the state does not tell whether the peer's data is complete.
        if (self.peer_reset or self.send_reset)
            return self.fin_received and self.recv_offset >= self.final_size.?;
        return switch (self.state) {
            .half_closed_remote, .closed => true,
            .reset => self.fin_received and self.recv_offset >= self.final_size.?,
            .open, .half_closed_local => false,
        };
    }

    /// Attempt to transition state when all bytes up to the FIN offset have arrived.
    fn checkFinTransition(self: *Stream) void {
        if (self.fin_recv_offset) |fro| {
            if (self.recv_offset >= fro) {
                self.fin_recv_offset = null;
                switch (self.state) {
                    .open => self.state = .half_closed_remote,
                    .half_closed_local => self.state = .closed,
                    .half_closed_remote, .closed, .reset => {},
                }
            }
        }
    }

    /// Read buffered receive data into `out`. Returns bytes read.
    /// Advances recv_max to reflect freed buffer space, allowing the remote to send more.
    pub fn read(self: *Stream, out: []u8) usize {
        const n = self.recv_buf.read(out);
        if (n > 0) self.extendRecvMax();
        return n;
    }

    /// Zero-copy consume: advance read pointer by `n` bytes without copying.
    /// Paired with recv_buf.peekContiguous() for zero-copy reads.
    /// Updates recv_max (flow control) so the remote can send more data.
    pub fn consumeRecv(self: *Stream, n: usize) void {
        self.recv_buf.consume(n);
        if (n > 0) self.extendRecvMax();
    }

    /// Set the receive window of a stream that has no data yet.
    pub fn setRecvWindow(self: *Stream, window: u64) void {
        self.recv_window = @min(window, STREAM_BUF_SIZE);
        self.recv_max = self.recv_window;
        self.last_sent_max_stream_data = self.recv_window;
    }

    /// Raise recv_max to a window past the data read, in steps of at least a
    /// quarter of the window: each step is advertised, so the limit that is
    /// enforced is the one the peer is told (RFC 9000 §4.1).
    fn extendRecvMax(self: *Stream) void {
        const new_max = self.recv_buf.rp + self.recv_window;
        if (new_max > self.recv_max and new_max - self.recv_max >= self.recv_window / 4)
            self.recv_max = new_max;
    }

    /// The limit to put in a MAX_STREAM_DATA frame: recv_max, raised to all
    /// that has been read by now.
    pub fn takeMaxStreamData(self: *Stream) u62 {
        self.recv_max = @max(self.recv_max, self.recv_buf.rp + self.recv_window);
        return @intCast(@min(self.recv_max, std.math.maxInt(u62)));
    }

    /// True when recv_max has grown significantly beyond what we last advertised.
    /// Uses a 25% threshold to avoid sending MAX_STREAM_DATA for tiny reads
    /// (RFC 9000 §4.2: implementations SHOULD use a threshold).
    pub fn shouldSendMaxStreamData(self: *const Stream) bool {
        if (self.recv_max <= self.last_sent_max_stream_data) return false;
        return self.recv_max - self.last_sent_max_stream_data >= self.recv_window / 4;
    }

    /// Record that we sent `bytes` (advances send_offset).
    pub fn onSent(self: *Stream, bytes: usize) void {
        self.send_offset += bytes;
        self.max_frame_len = @max(self.max_frame_len, @as(u16, @intCast(@min(bytes, 0xffff))));
    }

    /// Mark local side as done sending.
    pub fn sendFin(self: *Stream) void {
        switch (self.state) {
            .open => self.state = .half_closed_local,
            .half_closed_remote => self.state = .closed,
            else => {},
        }
    }

    // -----------------------------------------------------------------------
    // Send-side buffer API (Phase 3)
    // -----------------------------------------------------------------------

    /// Write data into the send buffer (retained until ACKed for retransmission).
    /// Returns the number of bytes actually buffered.
    pub fn bufferSendData(self: *Stream, data: []const u8) usize {
        return self.send_buf.write(data);
    }

    /// Free space remaining in the send buffer.
    pub fn sendBufferFree(self: *const Stream) usize {
        return self.send_buf.writable();
    }

    /// Called when the remote acknowledges bytes [offset, offset+len).
    /// Advances send_acked and frees the corresponding space in send_buf.
    /// Acknowledged ranges above a hole are kept until the hole is filled.
    pub fn onAcked(self: *Stream, offset: u64, len: u16) void {
        var new: ByteRange = .{ .offset = offset, .end = offset + len };
        if (len == 0 or new.end <= self.send_acked) return;

        // Take in every range the new one touches.
        var i: usize = 0;
        while (i < self.sack_count) {
            const r = self.sack_ranges[i];
            if (new.offset <= r.end and new.end >= r.offset) {
                new = .{ .offset = @min(new.offset, r.offset), .end = @max(new.end, r.end) };
                self.sack_count -= 1;
                self.sack_ranges[i] = self.sack_ranges[self.sack_count];
            } else i += 1;
        }

        if (new.offset <= self.send_acked) {
            _ = self.send_buf.discard(@intCast(new.end - self.send_acked));
            self.send_acked = new.end;
            return;
        }
        if (self.sack_count == self.sack_ranges.len) {
            // Keep the lowest ranges and send the highest one again.
            for (&self.sack_ranges) |*r| {
                if (r.offset > new.offset) std.mem.swap(ByteRange, r, &new);
            }
            self.addLost(new);
            return;
        }
        self.sack_ranges[self.sack_count] = new;
        self.sack_count += 1;
    }

    /// Remember that `range` has to be sent again.
    pub fn addLost(self: *Stream, range: ByteRange) void {
        const old = self.lost orelse range;
        self.lost = .{ .offset = @min(old.offset, range.offset), .end = @max(old.end, range.end) };
    }

    /// The first part of `range` that still has to reach the peer. It starts at
    /// `range.end` when there is none, as on a stream we have reset.
    pub fn firstUnacked(self: *const Stream, range: ByteRange) ByteRange {
        if (self.send_reset) return .{ .offset = range.end, .end = range.end };
        const acked = self.sack_ranges[0..self.sack_count];
        var part: ByteRange = .{ .offset = @max(range.offset, self.send_acked), .end = range.end };
        for (acked) |r| {
            if (r.offset <= part.offset and part.offset < r.end) {
                part.offset = r.end; // ranges never touch, so no other one starts here
                break;
            }
        }
        if (part.offset >= range.end) return .{ .offset = range.end, .end = range.end };
        for (acked) |r| {
            if (r.offset > part.offset) part.end = @min(part.end, r.offset);
        }
        return part;
    }

    /// Whether data or a FIN that was sent still has to reach the peer. After a
    /// reset none does (RFC 9000 §3.1).
    pub fn hasUnacked(self: *const Stream) bool {
        if (self.send_reset) return false;
        return self.send_acked < self.send_offset or (self.send_fin and !self.fin_acked);
    }

    /// Whether a FIN that was sent has to go again when it is lost.
    pub fn owesFin(self: *const Stream) bool {
        return !self.fin_acked and !self.send_reset;
    }

    /// Whether the stream is not needed any more to send: the peer has all data and
    /// the FIN, or the connection has taken over the RESET_STREAM.
    pub fn sendEnded(self: *const Stream) bool {
        if (self.send_reset) return self.pending_reset == null;
        return self.fin_acked and self.send_acked >= self.send_offset;
    }

    /// Return a peek of buffered send data starting at `offset`.
    /// Returns 0 if offset is below send_acked (already freed).
    pub fn getSendData(self: *const Stream, offset: u64, out: []u8) usize {
        if (offset < self.send_acked) return 0;
        const rel: usize = @intCast(offset - self.send_acked);
        return self.send_buf.peek(rel, out);
    }

    // -----------------------------------------------------------------------
    // Reset / stop-sending state machine (Phase 3 / Step 6)
    // -----------------------------------------------------------------------

    /// Handle an incoming RESET_STREAM frame.
    pub fn onResetReceived(self: *Stream, error_code: u62, final_size: u62) !void {
        _ = error_code;
        try self.checkFinalSize(final_size);
        // RFC 9000 §4.5: the final size counts against flow control like data.
        if (final_size > self.recv_max) return error.FlowControlViolation;
        self.final_size = final_size;
        self.fin_recv_offset = null; // missing data no longer matters
        self.peer_reset = true;
        switch (self.state) {
            .open, .half_closed_remote => self.state = .reset,
            .half_closed_local => self.state = .closed,
            .closed, .reset => {},
        }
    }

    /// Handle an incoming STOP_SENDING frame — we respond by resetting the stream.
    pub fn onStopSendingReceived(self: *Stream, error_code: u62) void {
        self.queueReset(error_code);
    }

    /// The content of a RESET_STREAM must not change (RFC 9000 §13.3), so only the
    /// first reset gives the error code.
    fn queueReset(self: *Stream, error_code: u62) void {
        if (self.send_reset) return;
        self.send_reset = true;
        self.pending_reset = .{
            .error_code = error_code,
            .final_size = @intCast(self.send_offset),
        };
    }

    /// Initiate a local reset of this stream.
    pub fn initiateReset(self: *Stream, error_code: u62) void {
        if (self.send_fin or self.peer_reset) self.drop_unread = true;
        self.queueReset(error_code);
        switch (self.state) {
            .open, .half_closed_remote => self.state = .reset,
            .half_closed_local => self.state = .closed,
            .closed, .reset => {},
        }
    }
};

// ---------------------------------------------------------------------------
// Stream table — open-addressing hash map, O(1) amortised lookup.
// ---------------------------------------------------------------------------

const SlotState = enum(u8) { empty, occupied, tombstone };

/// Which streams of one type are closed: the newest `SIZE` stream numbers, and the
/// last `OLD` streams that closed far behind the newest one.
const ClosedStreams = struct {
    const SIZE = 1024;
    const OLD = 64;
    /// One past the highest closed stream number.
    end: u64 = 0,
    /// Bit `number % SIZE`, for the numbers in [end - SIZE, end).
    bits: std.StaticBitSet(SIZE) = .empty,
    /// The closed streams that had received the peer's FIN and all data before it.
    finished: std.StaticBitSet(SIZE) = .empty,
    /// Streams more than SIZE / 2 behind `end` when they closed. The window drops
    /// them soon or does not cover them at all, however recently they closed.
    old: [OLD]?struct { number: u64, finished: bool } = @splat(null),
    old_next: usize = 0,

    fn add(self: *ClosedStreams, number: u64, finished: bool) void {
        if (number + SIZE / 2 < self.end) {
            self.old[self.old_next] = .{ .number = number, .finished = finished };
            self.old_next = (self.old_next + 1) % OLD;
        }
        if (number + SIZE < self.end) return;
        if (number >= self.end) {
            if (number - self.end >= SIZE) self.bits = .empty else {
                var n = self.end;
                while (n < number) : (n += 1) self.bits.unset(@intCast(n % SIZE));
            }
            self.end = number + 1;
        }
        self.bits.set(@intCast(number % SIZE));
        self.finished.setValue(@intCast(number % SIZE), finished);
    }

    fn inWindow(self: *const ClosedStreams, number: u64) bool {
        return number < self.end and number + SIZE >= self.end and self.bits.isSet(@intCast(number % SIZE));
    }

    fn contains(self: *const ClosedStreams, number: u64) bool {
        if (self.inWindow(number)) return true;
        for (self.old) |entry| {
            if (entry) |old| if (old.number == number) return true;
        }
        return false;
    }

    fn containsFinished(self: *const ClosedStreams, number: u64) bool {
        if (self.inWindow(number)) return self.finished.isSet(@intCast(number % SIZE));
        for (self.old) |entry| {
            if (entry) |old| if (old.number == number) return old.finished;
        }
        return false;
    }
};

/// Pre-allocated hash table for concurrent streams on a single connection.
/// Uses linear probing with tombstone deletion; capacity is the comptime parameter.
/// Hash: id & (capacity - 1) — works well because QUIC stream IDs increment
/// by 4 (bits 0-1 encode direction/kind), so consecutive IDs map to distinct slots.
/// No allocator needed: all memory is inline in the Connection struct.
pub fn StreamTable(comptime capacity: usize) type {
    comptime std.debug.assert(capacity > 0 and (capacity & (capacity - 1)) == 0);
    return struct {
        const Self = @This();
        streams: [capacity]Stream = undefined,
        ids: [capacity]u62 = undefined,
        states: [capacity]SlotState = @as([capacity]SlotState, @splat(.empty)),
        count: usize = 0,
        buf_cap: usize = SEND_BUF_SIZE,
        /// Per stream type (the two low ID bits).
        closed: [4]ClosedStreams = @splat(.{}),

        /// Whether the stream was closed. Its late frames are ignored.
        pub fn wasClosed(self: *const Self, id: u62) bool {
            return self.closed[@intCast(id & 3)].contains(id >> 2);
        }

        /// Whether the stream is too old for the table to tell whether it was closed.
        pub fn beforeClosedWindow(self: *const Self, id: u62) bool {
            return (id >> 2) + ClosedStreams.SIZE < self.closed[@intCast(id & 3)].end;
        }

        /// Whether a closed stream had received the peer's FIN and all data.
        pub fn wasFinished(self: *const Self, id: u62) bool {
            return self.closed[@intCast(id & 3)].containsFinished(id >> 2);
        }

        /// Return true if slot i holds a live stream.
        pub fn occupied(self: *const Self, i: usize) bool {
            return self.states[i] == .occupied;
        }

        /// Open or retrieve a stream by ID.
        /// Returns null only when all capacity slots are simultaneously active.
        /// Returns error.OutOfMemory if the send buffer allocation fails.
        pub fn getOrCreate(self: *Self, id: u62) !?*Stream {
            if (self.get(id)) |st| return st;
            if (self.count >= capacity) return null;
            const mask = capacity - 1;
            const start: usize = @as(usize, @intCast(id)) & mask;
            var first_tombstone: ?usize = null;
            var probe: usize = 0;
            while (probe < capacity) : (probe += 1) {
                const i = (start + probe) & mask;
                switch (self.states[i]) {
                    .occupied => {
                        if (self.ids[i] == id) return &self.streams[i];
                    },
                    .tombstone => {
                        if (first_tombstone == null) first_tombstone = i;
                    },
                    .empty => {
                        // ID not present; insert at first tombstone (recycling) or here.
                        const slot = first_tombstone orelse i;
                        self.ids[slot] = id;
                        self.streams[slot] = try Stream.init(id, self.buf_cap);
                        self.states[slot] = .occupied;
                        self.count += 1;
                        return &self.streams[slot];
                    },
                }
            }
            // No empty slot — table is tombstone-saturated but count < capacity.
            if (first_tombstone) |slot| {
                self.ids[slot] = id;
                self.streams[slot] = try Stream.init(id, self.buf_cap);
                self.states[slot] = .occupied;
                self.count += 1;
                return &self.streams[slot];
            }
            return null;
        }

        pub fn get(self: *Self, id: u62) ?*Stream {
            const mask = capacity - 1;
            const start: usize = @as(usize, @intCast(id)) & mask;
            var probe: usize = 0;
            while (probe < capacity) : (probe += 1) {
                const i = (start + probe) & mask;
                switch (self.states[i]) {
                    .occupied => {
                        if (self.ids[i] == id) return &self.streams[i];
                    },
                    .tombstone => {}, // keep probing
                    .empty => return null, // id cannot be past an empty slot
                }
            }
            return null;
        }

        /// Iterate live streams (order is slot order, not ID order).
        pub fn iter(self: *Self) Iterator {
            return .{ .table = self, .i = 0 };
        }

        pub const Iterator = struct {
            table: *Self,
            i: usize,
            pub fn next(it: *Iterator) ?*Stream {
                while (it.i < capacity) {
                    const idx = it.i;
                    it.i += 1;
                    if (it.table.states[idx] == .occupied) return &it.table.streams[idx];
                }
                return null;
            }
        };

        pub fn close(self: *Self, id: u62) void {
            const mask = capacity - 1;
            const start: usize = @as(usize, @intCast(id)) & mask;
            var probe: usize = 0;
            while (probe < capacity) : (probe += 1) {
                const i = (start + probe) & mask;
                switch (self.states[i]) {
                    .occupied => {
                        if (self.ids[i] == id) {
                            const finished = self.streams[i].isFinished();
                            self.streams[i].deinit();
                            self.states[i] = .tombstone;
                            self.count -= 1;
                            self.closed[@intCast(id & 3)].add(id >> 2, finished);
                            return;
                        }
                    },
                    .tombstone => {}, // keep probing
                    .empty => return, // not found
                }
            }
        }

        pub fn deinit(self: *Self) void {
            for (0..capacity) |i| {
                if (self.states[i] == .occupied) {
                    self.streams[i].deinit();
                    self.states[i] = .tombstone;
                }
            }
            self.count = 0;
        }
    };
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------
test "stream: receive and read in-order" {
    const testing = std.testing;
    var s = try Stream.init(4, SEND_BUF_SIZE);
    try s.receiveData(0, "hello", false);
    var buf: [16]u8 = undefined;
    const n = s.read(&buf);
    try testing.expectEqual(@as(usize, 5), n);
    try testing.expectEqualSlices(u8, "hello", buf[0..n]);
}

test "stream: fin transitions state" {
    const testing = std.testing;
    var s = try Stream.init(0, SEND_BUF_SIZE);
    try s.receiveData(0, "data", true);
    try testing.expectEqual(StreamState.half_closed_remote, s.state);
    s.sendFin();
    try testing.expectEqual(StreamState.closed, s.state);
}

test "stream: flow control violation" {
    var s = try Stream.init(0, SEND_BUF_SIZE);
    s.recv_max = 4;
    const err = s.receiveData(0, "12345", false);
    try std.testing.expectError(error.FlowControlViolation, err);
}

test "stream_table: getOrCreate and get" {
    const testing = std.testing;
    var table: StreamTable(64) = .{};
    const s = (try table.getOrCreate(0)).?;
    s.send_offset = 42;
    const s2 = table.get(0).?;
    try testing.expectEqual(@as(u64, 42), s2.send_offset);
}

test "stream_table: capacity limit" {
    const capacity = 64;
    var table: StreamTable(capacity) = .{};
    var i: u62 = 0;
    while (i < capacity) : (i += 1) {
        _ = try table.getOrCreate(i * 4);
    }
    // Next allocation should fail
    const overflow = try table.getOrCreate(@intCast(capacity * 4));
    const testing = std.testing;
    try testing.expectEqual(@as(?*Stream, null), overflow);
}

test "stream_table: a stream in a full table is found" {
    const testing = std.testing;
    var table: StreamTable(4) = .{};
    defer table.deinit();
    for (0..4) |i| _ = try table.getOrCreate(@intCast(i * 4));
    for (0..4) |i| try testing.expectEqual(table.get(@intCast(i * 4)).?, (try table.getOrCreate(@intCast(i * 4))) orelse return error.NotFound);
    try testing.expectEqual(@as(?*Stream, null), try table.getOrCreate(16));
}

test "stream: data that arrives after both sides ended keeps the state" {
    const testing = std.testing;
    for ([_]bool{ false, true }) |own_reset| {
        var s = try Stream.init(0, SEND_BUF_SIZE);
        defer s.deinit();
        s.sendFin();
        if (own_reset) s.initiateReset(1);
        try s.receiveData(3, "def", true);
        try s.onResetReceived(1, 6);
        try testing.expectEqual(StreamState.closed, s.state);
        try testing.expectEqual(@as(?u64, null), s.fin_recv_offset);
        try s.receiveData(0, "abc", false);
        try testing.expectEqual(StreamState.closed, s.state);
    }
    // A stream we reset before the FIN of the peer stays reset.
    var s = try Stream.init(0, SEND_BUF_SIZE);
    defer s.deinit();
    s.initiateReset(1);
    try s.receiveData(0, "abc", true);
    try testing.expectEqual(StreamState.reset, s.state);
}

test "stream: streamDir and streamKind decode ID bits" {
    const testing = std.testing;
    // ID bit 0: 0=client, 1=server.  Bit 1: 0=bidi, 1=uni.
    try testing.expectEqual(StreamDir.client_initiated, streamDir(0)); // 0b00
    try testing.expectEqual(StreamKind.bidirectional, streamKind(0));
    try testing.expectEqual(StreamDir.server_initiated, streamDir(1)); // 0b01
    try testing.expectEqual(StreamKind.bidirectional, streamKind(1));
    try testing.expectEqual(StreamDir.client_initiated, streamDir(2)); // 0b10
    try testing.expectEqual(StreamKind.unidirectional, streamKind(2));
    try testing.expectEqual(StreamDir.server_initiated, streamDir(3)); // 0b11
    try testing.expectEqual(StreamKind.unidirectional, streamKind(3));
}

test "stream: onSent advances send_offset" {
    const testing = std.testing;
    var s = try Stream.init(0, SEND_BUF_SIZE);
    try testing.expectEqual(@as(u64, 0), s.send_offset);
    s.onSent(100);
    try testing.expectEqual(@as(u64, 100), s.send_offset);
    s.onSent(200);
    try testing.expectEqual(@as(u64, 300), s.send_offset);
}

test "stream: out-of-order receive and reassembly" {
    const testing = std.testing;
    var s = try Stream.init(0, SEND_BUF_SIZE);
    // Data at offset 5 arrives before offset 0 — buffered, not dropped.
    try s.receiveData(5, "world", false);
    var buf: [16]u8 = undefined;
    const n = s.read(&buf);
    // No contiguous bytes yet (gap at [0, 5)).
    try testing.expectEqual(@as(usize, 0), n);
    // Fill the gap: now [0, 10) is contiguous.
    try s.receiveData(0, "hello", false);
    const n2 = s.read(&buf);
    try testing.expectEqual(@as(usize, 10), n2);
    try testing.expectEqualSlices(u8, "helloworld", buf[0..n2]);
}

test "stream: receiveData returns BufferFull when ring buffer is full" {
    var s = try Stream.init(0, SEND_BUF_SIZE);
    // Fill the ring buffer to capacity with in-order data
    var data: [STREAM_BUF_SIZE]u8 = undefined;
    @memset(&data, 0xaa);
    try s.receiveData(0, &data, false);

    // Extend flow-control window so the check doesn't fire early
    s.recv_max = STREAM_BUF_SIZE + 100;

    // Buffer is full; another byte at the next offset must fail with BufferFull
    try std.testing.expectError(error.BufferFull, s.receiveData(STREAM_BUF_SIZE, &[_]u8{0x01}, false));
}

test "stream: recv_max extends after read" {
    const testing = std.testing;
    var s = try Stream.init(4, SEND_BUF_SIZE);
    const quarter = STREAM_BUF_SIZE / 4;
    const data: [quarter]u8 = @splat('x');
    try s.receiveData(0, &data, false);
    var buf: [quarter]u8 = undefined;

    // Less than a quarter of the window read: the limit stays.
    try testing.expectEqual(@as(usize, quarter - 1), s.read(buf[0 .. quarter - 1]));
    try testing.expectEqual(@as(u64, STREAM_BUF_SIZE), s.recv_max);

    // A quarter: consumed + STREAM_BUF_SIZE.
    try testing.expectEqual(@as(usize, 1), s.read(&buf));
    try testing.expectEqual(@as(u64, STREAM_BUF_SIZE + quarter), s.recv_max);
}

test "stream: a smaller receive window is enforced and slides" {
    const testing = std.testing;
    var s = try Stream.init(4, SEND_BUF_SIZE);
    defer s.deinit();
    s.setRecvWindow(100);
    try testing.expectEqual(@as(u64, 100), s.recv_max);
    try testing.expect(!s.shouldSendMaxStreamData());

    const data: [101]u8 = @splat('x');
    try testing.expectError(error.FlowControlViolation, s.receiveData(0, &data, false));
    try s.receiveData(0, data[0..100], false);
    var buf: [100]u8 = undefined;
    try testing.expectEqual(@as(usize, 100), s.read(&buf));
    try testing.expectEqual(@as(u64, 200), s.recv_max);
    try testing.expect(s.shouldSendMaxStreamData());
}

test "stream: the receive window is no larger than the buffer" {
    const testing = std.testing;
    var s = try Stream.init(4, SEND_BUF_SIZE);
    defer s.deinit();
    s.setRecvWindow(std.math.maxInt(u64));
    try testing.expectEqual(@as(u64, STREAM_BUF_SIZE), s.recv_max);
}

test "ringbuf: wrap-around" {
    const testing = std.testing;
    var rb: RingBuf(8) = .{};
    _ = rb.write("abcdefg"); // 7 bytes
    var out: [4]u8 = undefined;
    _ = rb.read(&out); // consume 4 → "abcd"
    _ = rb.write("xyz"); // write 3 more, wrap
    var out2: [6]u8 = undefined;
    const n = rb.read(&out2);
    try testing.expectEqual(@as(usize, 6), n);
    try testing.expectEqualSlices(u8, "efgxyz", out2[0..n]);
}

// ---------------------------------------------------------------------------
// New tests — send-side buffer (Step 2)
// ---------------------------------------------------------------------------

test "stream_send: bufferSendData and getSendData round-trip" {
    const testing = std.testing;
    var s = try Stream.init(0, SEND_BUF_SIZE);
    const n = s.bufferSendData("hello");
    try testing.expectEqual(@as(usize, 5), n);

    var buf: [16]u8 = undefined;
    const m = s.getSendData(0, &buf);
    try testing.expectEqual(@as(usize, 5), m);
    try testing.expectEqualSlices(u8, "hello", buf[0..m]);
}

test "stream_send: onAcked advances send_acked and frees send_buf space" {
    const testing = std.testing;
    var s = try Stream.init(0, SEND_BUF_SIZE);
    _ = s.bufferSendData("hello world"); // 11 bytes
    s.send_offset = 11; // simulate having sent all

    const writable_before = s.send_buf.writable();
    s.onAcked(0, 5); // ack first 5 bytes
    try testing.expectEqual(@as(u64, 5), s.send_acked);
    try testing.expect(s.send_buf.writable() > writable_before);
}

test "stream_send: getSendData returns data for un-acked offset" {
    const testing = std.testing;
    var s = try Stream.init(0, SEND_BUF_SIZE);
    _ = s.bufferSendData("abcdefgh"); // 8 bytes at offset 0

    var buf: [8]u8 = undefined;
    const n = s.getSendData(0, &buf);
    try testing.expectEqual(@as(usize, 8), n);
    try testing.expectEqualSlices(u8, "abcdefgh", buf[0..n]);
}

test "stream_send: getSendData returns 0 for already-acked offset" {
    const testing = std.testing;
    var s = try Stream.init(0, SEND_BUF_SIZE);
    _ = s.bufferSendData("hello");
    s.onAcked(0, 5);

    var buf: [16]u8 = undefined;
    const n = s.getSendData(0, &buf); // offset 0 is already acked
    try testing.expectEqual(@as(usize, 0), n);
}

test "stream_send: out-of-order onAcked (SACK) frees ring buffer when gap filled" {
    // Simulates: pkt at offset 0 sent, then out-of-order ACK for offset 1200 arrives
    // before ACK for offset 0. When offset 0 is finally acked, the ring buffer should
    // advance through both ranges (0-1200 and 1200-2400) in one flush.
    const testing = std.testing;
    var s = try Stream.init(0, SEND_BUF_SIZE);
    // Buffer 2400 bytes (two 1200-byte chunks)
    var data: [2400]u8 = undefined;
    _ = s.bufferSendData(&data);
    s.send_offset = 2400;

    // Out-of-order: ACK for offset 1200 arrives first (gap at 0)
    s.onAcked(1200, 1200);
    try testing.expectEqual(@as(u64, 0), s.send_acked); // gap not filled yet
    try testing.expectEqual(@as(usize, 1), s.sack_count); // stored in SACK buffer

    // Now ACK for offset 0 arrives — fills the gap
    s.onAcked(0, 1200);
    // send_acked should advance through both ranges: 0→1200→2400
    try testing.expectEqual(@as(u64, 2400), s.send_acked);
    try testing.expectEqual(@as(usize, 0), s.sack_count); // SACK buffer drained
    // Ring buffer should be fully freed (2400 bytes written, 2400 discarded)
    try testing.expectEqual(@as(usize, SEND_BUF_SIZE), s.send_buf.writable());
}

test "stream_send: multiple out-of-order SACK ranges resolved in one flush" {
    // Three chunks: offsets 0, 1200, 2400. Chunks 1200 and 2400 acked before 0.
    const testing = std.testing;
    var s = try Stream.init(0, SEND_BUF_SIZE);
    var data: [3600]u8 = undefined;
    _ = s.bufferSendData(&data);
    s.send_offset = 3600;

    s.onAcked(1200, 1200); // out-of-order
    s.onAcked(2400, 1200); // out-of-order, merged with [1200,2400) → [1200,3600)
    try testing.expectEqual(@as(u64, 0), s.send_acked);
    try testing.expectEqual(@as(usize, 1), s.sack_count);

    s.onAcked(0, 1200); // fills gap → cascades through 1200 and 2400
    try testing.expectEqual(@as(u64, 3600), s.send_acked);
    try testing.expectEqual(@as(usize, 0), s.sack_count);
    // Ring buffer fully freed (3600 bytes written, 3600 discarded)
    try testing.expectEqual(@as(usize, SEND_BUF_SIZE), s.send_buf.writable());
}

test "stream_send: stale SACK ranges (before send_acked) are discarded" {
    const testing = std.testing;
    var s = try Stream.init(0, SEND_BUF_SIZE);
    var data: [1200]u8 = undefined;
    _ = s.bufferSendData(&data);
    s.send_offset = 1200;

    // Contiguous ACK advances send_acked to 1200
    s.onAcked(0, 1200);
    try testing.expectEqual(@as(u64, 1200), s.send_acked);

    // Stale duplicate ACK for offset 0 (already past send_acked)
    s.onAcked(0, 1200);
    // Should not corrupt state or double-free
    try testing.expectEqual(@as(u64, 1200), s.send_acked);
    try testing.expectEqual(@as(usize, 0), s.sack_count);
}

test "stream_send: send_fin and fin_acked flags" {
    const testing = std.testing;
    var s = try Stream.init(0, SEND_BUF_SIZE);
    try testing.expect(!s.send_fin);
    try testing.expect(!s.fin_acked);

    s.send_fin = true;
    try testing.expect(s.send_fin);
    s.fin_acked = true;
    try testing.expect(s.fin_acked);
}

test "ringbuf: peek does not consume" {
    const testing = std.testing;
    var rb: RingBuf(16) = .{};
    _ = rb.write("hello world");

    var buf1: [5]u8 = undefined;
    const n1 = rb.peek(0, &buf1);
    try testing.expectEqual(@as(usize, 5), n1);
    try testing.expectEqualSlices(u8, "hello", buf1[0..n1]);
    // readable count unchanged
    try testing.expectEqual(@as(usize, 11), rb.readable());

    var buf2: [5]u8 = undefined;
    const n2 = rb.peek(6, &buf2);
    try testing.expectEqual(@as(usize, 5), n2);
    try testing.expectEqualSlices(u8, "world", buf2[0..n2]);
}

test "ringbuf: discard advances rp" {
    const testing = std.testing;
    var rb: RingBuf(16) = .{};
    _ = rb.write("hello");
    const discarded = rb.discard(3);
    try testing.expectEqual(@as(usize, 3), discarded);
    try testing.expectEqual(@as(usize, 2), rb.readable());
    var buf: [4]u8 = undefined;
    const n = rb.read(&buf);
    try testing.expectEqual(@as(usize, 2), n);
    try testing.expectEqualSlices(u8, "lo", buf[0..n]);
}

// ---------------------------------------------------------------------------
// New tests — stream state machine (Step 6)
// ---------------------------------------------------------------------------

test "stream_reset: onResetReceived open to reset" {
    const testing = std.testing;
    var s = try Stream.init(0, SEND_BUF_SIZE);
    try s.onResetReceived(42, 0);
    try testing.expectEqual(StreamState.reset, s.state);
}

test "stream_reset: onResetReceived half_closed_local to closed" {
    const testing = std.testing;
    var s = try Stream.init(0, SEND_BUF_SIZE);
    s.state = .half_closed_local;
    try s.onResetReceived(0, 0);
    try testing.expectEqual(StreamState.closed, s.state);
}

test "stream_reset: onResetReceived bad final_size returns FinalSizeError" {
    var s = try Stream.init(0, SEND_BUF_SIZE);
    s.recv_offset = 100;
    try std.testing.expectError(error.FinalSizeError, s.onResetReceived(0, 50));
}

test "stream_reset: onStopSendingReceived sets pending_reset" {
    const testing = std.testing;
    var s = try Stream.init(0, SEND_BUF_SIZE);
    s.send_offset = 200;
    s.onStopSendingReceived(7);
    try testing.expect(s.pending_reset != null);
    try testing.expectEqual(@as(u62, 7), s.pending_reset.?.error_code);
    try testing.expectEqual(@as(u62, 200), s.pending_reset.?.final_size);
}

test "stream: receiveData overflow-safe offset + len check" {
    // offset near u64 max: offset + data.len would overflow — must return OffsetOverflow
    var s = try Stream.init(0, SEND_BUF_SIZE);
    s.recv_max = std.math.maxInt(u64);
    const err = s.receiveData(std.math.maxInt(u64) - 2, "hello", false);
    try std.testing.expectError(error.OffsetOverflow, err);
}

test "stream: out-of-order FIN does not prematurely close" {
    // FIN arrives with a future offset before the gap data arrives.
    // Stream state must remain open until recv_offset catches up.
    const testing = std.testing;
    var s = try Stream.init(0, SEND_BUF_SIZE);
    s.recv_max = 1024;

    // FIN at offset=10 with 5 bytes of data (bytes 10-14), but recv_offset=0.
    // Data is buffered; gap [0, 10) prevents recv_offset from advancing.
    try s.receiveData(10, "hello", true);
    try testing.expectEqual(StreamState.open, s.state);
    try testing.expectEqual(@as(u64, 0), s.recv_offset);
}

test "stream: FIN applied when recv_offset catches up" {
    // After the gap is filled, state must transition to half_closed_remote.
    const testing = std.testing;
    var s = try Stream.init(0, SEND_BUF_SIZE);
    s.recv_max = 1024;

    // FIN at offset=5 (10 bytes total: "world" at [5,10)), arrives out of order first.
    try s.receiveData(5, "world", true);
    try testing.expectEqual(StreamState.open, s.state); // gap [0,5) prevents advance

    // Fill the gap: [0,10) becomes fully contiguous.
    try s.receiveData(0, "hello", false);
    // recv_offset jumps to 10 (= fin_recv_offset=10) → state transitions immediately.
    try testing.expectEqual(StreamState.half_closed_remote, s.state);
    try testing.expectEqual(@as(u64, 10), s.recv_offset);

    // All 10 bytes are now readable: "helloworld".
    var buf: [16]u8 = undefined;
    const n = s.read(&buf);
    try testing.expectEqual(@as(usize, 10), n);
    try testing.expectEqualSlices(u8, "helloworld", buf[0..n]);
}

test "stream: in-order FIN still works" {
    // When FIN arrives in order with data, state transitions immediately.
    const testing = std.testing;
    var s = try Stream.init(0, SEND_BUF_SIZE);
    s.recv_max = 1024;

    try s.receiveData(0, "hello", true);
    try testing.expectEqual(StreamState.half_closed_remote, s.state);
    try testing.expectEqual(@as(u64, 5), s.recv_offset);
}

test "ringbuf: two-segment write and read crossing wrap boundary" {
    const testing = std.testing;
    var rb: RingBuf(8) = .{};
    _ = rb.write("abcdef");
    var sink: [5]u8 = undefined;
    _ = rb.read(&sink);

    const written = rb.write("WXYZ");
    try testing.expectEqual(@as(usize, 4), written);

    var out: [5]u8 = undefined;
    const n = rb.read(&out);
    try testing.expectEqual(@as(usize, 5), n);
    try testing.expectEqualSlices(u8, "fWXYZ", out[0..n]);
}

test "ringbuf: two-segment peek crossing wrap boundary" {
    const testing = std.testing;
    var rb: RingBuf(8) = .{};
    _ = rb.write("abcdef");
    var sink: [5]u8 = undefined;
    _ = rb.read(&sink);
    _ = rb.write("WXYZ");

    var p1: [3]u8 = undefined;
    const n1 = rb.peek(0, &p1);
    try testing.expectEqual(@as(usize, 3), n1);
    try testing.expectEqualSlices(u8, "fWX", p1[0..n1]);

    var p2: [2]u8 = undefined;
    const n2 = rb.peek(3, &p2); // should yield "YZ"
    try testing.expectEqual(@as(usize, 2), n2);
    try testing.expectEqualSlices(u8, "YZ", p2[0..n2]);

    // rp must be unchanged
    try testing.expectEqual(@as(usize, 5), rb.readable());
}

test "stream_table: getOrCreate after close still finds correct stream" {
    // Verify that a stream closed (tombstone) does not block retrieval of others.
    const testing = std.testing;
    var table: StreamTable(64) = .{};
    _ = try table.getOrCreate(10);
    _ = try table.getOrCreate(20);
    _ = try table.getOrCreate(30);
    table.close(20); // tombstone at 20's slot

    // New ID must be created successfully and be retrievable.
    const s = (try table.getOrCreate(99)).?;
    try testing.expectEqual(@as(u62, 99), s.id);
    const s2 = table.get(99).?;
    try testing.expectEqual(@as(u62, 99), s2.id);
    // Previous streams still accessible.
    try testing.expect(table.get(10) != null);
    try testing.expect(table.get(30) != null);
    // Closed stream is gone.
    try testing.expect(table.get(20) == null);
}

test "stream_table: closed streams are remembered within a fixed window" {
    const testing = std.testing;
    var t: ClosedStreams = .{};
    t.add(5, false);
    t.add(2, false);
    for (0..8) |n| try testing.expectEqual(n == 5 or n == 2, t.contains(n));
    t.add(5 + ClosedStreams.SIZE - 1, false);
    try testing.expect(t.contains(5));
    try testing.expect(!t.contains(2));
    try testing.expect(!t.contains(2 + ClosedStreams.SIZE));
    t.add(10_000, false);
    try testing.expect(!t.contains(5) and t.contains(10_000) and !t.contains(9_999));
    // A stream that closes far behind the newest one is remembered too.
    t.add(3, true);
    t.add(4, false);
    try testing.expect(t.containsFinished(3));
    try testing.expect(t.contains(4) and !t.containsFinished(4));
    for (0..ClosedStreams.OLD - 1) |n| t.add(100 + n, false);
    try testing.expect(!t.contains(3) and t.contains(4));
}

test "stream_table: tombstone slot is recycled on insert" {
    // Tombstone recycling: inserting an id that hashes to the same bucket as a
    // tombstone should reuse that tombstone slot rather than a later empty slot.
    const testing = std.testing;
    var table: StreamTable(64) = .{};
    // id=0 and id=512 both hash to slot 0 (0 & 511 == 0, 512 & 511 == 0).
    _ = try table.getOrCreate(0); // slot 0
    _ = try table.getOrCreate(512); // slot 1 (probe past occupied slot 0)
    table.close(0); // slot 0 becomes tombstone; count=1
    // id=1024 also hashes to slot 0: probe 0 (tombstone → record), 1 (id=512≠1024), 2 (empty).
    // Insert at first tombstone (slot 0), not slot 2.
    const s = (try table.getOrCreate(1024)).?;
    try testing.expectEqual(@as(u62, 1024), s.id);
    try testing.expectEqual(&table.streams[0], s);
    try testing.expectEqual(@as(usize, 2), table.count);
}

test "stream_table: reuse after cycling capacity streams" {
    // Open and close capacity streams one at a time; table must stay usable.
    const capacity = 64;
    var table: StreamTable(capacity) = .{};
    var i: u62 = 0;
    while (i < capacity) : (i += 1) {
        const s = (try table.getOrCreate(i * 4)).?;
        _ = s;
        table.close(i * 4);
    }
    try std.testing.expectEqual(@as(usize, 0), table.count);
    // Table has tombstones but no occupied slots; must accept a new stream.
    const s = (try table.getOrCreate(9999)).?;
    try std.testing.expectEqual(@as(u62, 9999), s.id);
    try std.testing.expectEqual(@as(usize, 1), table.count);
}

test "stream: receiveData exact-boundary: offset + len == u64 max is not overflow" {
    // offset + len == u64 max exactly (no overflow) — verified as OffsetOverflow-safe.
    // Data is astronomically far from the ring buffer window → BufferFull (not OffsetOverflow).
    var s = try Stream.init(0, SEND_BUF_SIZE);
    s.recv_max = std.math.maxInt(u64);
    const offset: u64 = std.math.maxInt(u64) - 4;
    const data = [_]u8{ 1, 2, 3, 4 }; // len=4; offset+4 == u64 max (no overflow)
    // rel = offset - recv_buf.rp(0) = u64 max - 4 >> STREAM_BUF_SIZE → writeAt returns 0 → BufferFull.
    try std.testing.expectError(error.BufferFull, s.receiveData(offset, &data, false));
}

test "stream_reset: initiateReset sets pending and transitions state" {
    const testing = std.testing;
    var s = try Stream.init(0, SEND_BUF_SIZE);
    s.send_offset = 100;
    s.initiateReset(5);
    try testing.expect(s.pending_reset != null);
    try testing.expectEqual(@as(u62, 5), s.pending_reset.?.error_code);
    try testing.expectEqual(@as(u62, 100), s.pending_reset.?.final_size);
    try testing.expectEqual(StreamState.reset, s.state);
}

test "stream: canSend returns false in half_closed_local state" {
    const testing = std.testing;
    var s = try Stream.init(0, SEND_BUF_SIZE);
    s.sendFin(); // transitions to half_closed_local
    try testing.expectEqual(StreamState.half_closed_local, s.state);
    try testing.expect(!s.canSend(1));
}

test "stream: canSend returns false in closed state" {
    const testing = std.testing;
    var s = try Stream.init(0, SEND_BUF_SIZE);
    s.sendFin(); // half_closed_local
    // Simulate receiving FIN → closed
    try s.receiveData(0, &.{}, true); // fin on recv side → half_closed_remote then closed
    try testing.expectEqual(StreamState.closed, s.state);
    try testing.expect(!s.canSend(1));
}

test "stream_reset: a reset leaves nothing to send again, and its content stays" {
    const testing = std.testing;
    var s = try Stream.init(0, SEND_BUF_SIZE);
    defer s.deinit();
    try testing.expectEqual(@as(usize, 5), s.bufferSendData("hello"));
    s.onSent(5);
    s.send_fin = true;
    s.sendFin();
    try testing.expect(s.hasUnacked() and s.owesFin());
    s.initiateReset(7);
    try testing.expect(!s.hasUnacked() and !s.owesFin());
    try testing.expectEqual(@as(u64, 5), s.firstUnacked(.{ .offset = 0, .end = 5 }).offset);
    // A second reset, also one the peer asks for, does not change the first.
    s.onStopSendingReceived(8);
    s.initiateReset(9);
    try testing.expectEqual(@as(u62, 7), s.pending_reset.?.error_code);
    try testing.expectEqual(@as(u62, 5), s.pending_reset.?.final_size);
    try testing.expect(!s.sendEnded());
    s.pending_reset = null;
    try testing.expect(s.sendEnded());
}

test "stream: canSend returns false in reset state" {
    const testing = std.testing;
    var s = try Stream.init(0, SEND_BUF_SIZE);
    s.initiateReset(0);
    try testing.expectEqual(StreamState.reset, s.state);
    try testing.expect(!s.canSend(1));
}

test "stream: canSend returns false when window exhausted" {
    const testing = std.testing;
    var s = try Stream.init(0, SEND_BUF_SIZE);
    // send_max = STREAM_BUF_SIZE, send_offset = 0: exactly send_max is fine.
    try testing.expect(s.canSend(STREAM_BUF_SIZE));
    // Asking for one more byte exceeds window
    try testing.expect(!s.canSend(STREAM_BUF_SIZE + 1));
}

test "stream: onAcked with non-consecutive offset buffers for later" {
    const testing = std.testing;
    var s = try Stream.init(0, SEND_BUF_SIZE);
    const data = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 };
    _ = s.bufferSendData(&data);
    s.onSent(data.len);
    // send_acked = 0, send_offset = 8; ack for offset=4 (non-consecutive)
    // New behavior: store in SACK buffer, don't advance send_acked yet.
    s.onAcked(4, 4);
    try testing.expectEqual(@as(u64, 0), s.send_acked); // not contiguous, deferred
    try testing.expectEqual(@as(usize, 1), s.sack_count); // buffered in SACK
    // When offset=0 is acked, both ranges drain
    s.onAcked(0, 4);
    try testing.expectEqual(@as(u64, 8), s.send_acked); // cascades through saved range
    try testing.expectEqual(@as(usize, 0), s.sack_count);
}

// ---------------------------------------------------------------------------
// New tests — MAX_STREAM_DATA signaling (Step 6)
// ---------------------------------------------------------------------------

test "stream: shouldSendMaxStreamData false initially" {
    const testing = std.testing;
    const s = try Stream.init(0, SEND_BUF_SIZE);
    // last_sent_max_stream_data = recv_max = STREAM_BUF_SIZE at init
    try testing.expect(!s.shouldSendMaxStreamData());
}

test "stream: shouldSendMaxStreamData true after reading 25%+ of buffer" {
    const testing = std.testing;
    var s = try Stream.init(0, SEND_BUF_SIZE);
    // Small reads below threshold should NOT trigger MAX_STREAM_DATA
    try s.receiveData(0, "hello world", false);
    var buf: [16]u8 = undefined;
    _ = s.read(&buf);
    try testing.expect(!s.shouldSendMaxStreamData()); // 11 bytes < 25% of buffer

    // Reading >= 25% of buffer SHOULD trigger it
    const quarter = STREAM_BUF_SIZE / 4;
    var big_data: [quarter]u8 = undefined;
    @memset(&big_data, 0x42);
    try s.receiveData(11, &big_data, false);
    var big_buf: [quarter]u8 = undefined;
    _ = s.read(&big_buf);
    try testing.expect(s.shouldSendMaxStreamData());
    // After acknowledging the new max, flag clears
    s.last_sent_max_stream_data = s.recv_max;
    try testing.expect(!s.shouldSendMaxStreamData());
}

// ---------------------------------------------------------------------------
// New tests — Phase 4: writeAt, GapList, out-of-order reassembly
// ---------------------------------------------------------------------------

test "ringbuf: writeAt basic" {
    const testing = std.testing;
    var rb: RingBuf(16) = .{};
    // Write 5 bytes at rel_offset=0 without advancing wp.
    const n = rb.writeAt(0, "hello");
    try testing.expectEqual(@as(usize, 5), n);
    // wp was NOT advanced by writeAt; advance manually.
    rb.wp += 5;
    var buf: [8]u8 = undefined;
    const r = rb.read(&buf);
    try testing.expectEqual(@as(usize, 5), r);
    try testing.expectEqualSlices(u8, "hello", buf[0..r]);
}

test "ringbuf: writeAt fills gap before existing data" {
    const testing = std.testing;
    var rb: RingBuf(16) = .{};
    const n = rb.writeAt(5, "world");
    try testing.expectEqual(@as(usize, 5), n);
    const n2 = rb.writeAt(0, "hello");
    try testing.expectEqual(@as(usize, 5), n2);
    rb.wp += 10;
    var buf: [16]u8 = undefined;
    const r = rb.read(&buf);
    try testing.expectEqual(@as(usize, 10), r);
    try testing.expectEqualSlices(u8, "helloworld", buf[0..r]);
}

test "ringbuf: writeAt with wrap" {
    const testing = std.testing;
    var rb: RingBuf(16) = .{};
    _ = rb.write("0123456789ab");
    var sink: [10]u8 = undefined;
    _ = rb.read(&sink);
    const n = rb.writeAt(2, "UVWXYZ");
    try testing.expectEqual(@as(usize, 6), n);
    rb.wp += 6;

    var buf: [10]u8 = undefined;
    const r = rb.read(&buf);
    try testing.expectEqual(@as(usize, 8), r);
    try testing.expectEqualSlices(u8, "abUVWXYZ", buf[0..r]);
}

test "ringbuf: writeAt beyond cap returns 0" {
    const testing = std.testing;
    var rb: RingBuf(8) = .{};
    const n = rb.writeAt(8, "data");
    try testing.expectEqual(@as(usize, 0), n);
    try testing.expectEqual(@as(usize, 0), rb.readable());
}

test "gap_list: init creates single gap" {
    const testing = std.testing;
    const gl = GapList.init(0, 4096);
    try testing.expectEqual(@as(usize, 1), gl.count);
    try testing.expectEqual(@as(u64, 0), gl.gaps[0].start);
    try testing.expectEqual(@as(u64, 4096), gl.gaps[0].end);
    try testing.expectEqual(@as(u64, 4096), gl.window_end);
}

test "gap_list: fill removes gap entirely" {
    const testing = std.testing;
    var gl = GapList.init(0, 100);
    gl.fill(0, 100);
    try testing.expectEqual(@as(usize, 0), gl.count);
    // No gaps → contiguousFrom returns window_end.
    try testing.expectEqual(@as(u64, 100), gl.contiguousFrom(0));
}

test "gap_list: fill trims gap start" {
    const testing = std.testing;
    var gl = GapList.init(0, 100);
    gl.fill(0, 40);
    try testing.expectEqual(@as(usize, 1), gl.count);
    try testing.expectEqual(@as(u64, 40), gl.gaps[0].start);
    try testing.expectEqual(@as(u64, 100), gl.gaps[0].end);
    try testing.expectEqual(@as(u64, 40), gl.contiguousFrom(0));
}

test "gap_list: fill trims gap end" {
    const testing = std.testing;
    var gl = GapList.init(0, 100);
    gl.fill(60, 40);
    try testing.expectEqual(@as(usize, 1), gl.count);
    try testing.expectEqual(@as(u64, 0), gl.gaps[0].start);
    try testing.expectEqual(@as(u64, 60), gl.gaps[0].end);
    try testing.expectEqual(@as(u64, 0), gl.contiguousFrom(0));
}

test "gap_list: fill splits gap" {
    const testing = std.testing;
    var gl = GapList.init(0, 100);
    gl.fill(40, 20);
    try testing.expectEqual(@as(usize, 2), gl.count);
    try testing.expectEqual(@as(u64, 0), gl.gaps[0].start);
    try testing.expectEqual(@as(u64, 40), gl.gaps[0].end);
    try testing.expectEqual(@as(u64, 60), gl.gaps[1].start);
    try testing.expectEqual(@as(u64, 100), gl.gaps[1].end);
    try testing.expectEqual(@as(u64, 0), gl.contiguousFrom(0));
}

test "gap_list: fill overlap across multiple gaps" {
    const testing = std.testing;
    var gl = GapList.init(0, 100);
    gl.fill(20, 20);
    gl.fill(60, 20);
    try testing.expectEqual(@as(usize, 3), gl.count);
    gl.fill(15, 50);
    try testing.expectEqual(@as(usize, 2), gl.count);
    try testing.expectEqual(@as(u64, 0), gl.gaps[0].start);
    try testing.expectEqual(@as(u64, 15), gl.gaps[0].end);
    try testing.expectEqual(@as(u64, 80), gl.gaps[1].start);
    try testing.expectEqual(@as(u64, 100), gl.gaps[1].end);
}

test "gap_list: contiguousFrom advances past filled gaps" {
    const testing = std.testing;
    var gl = GapList.init(0, 100);
    gl.fill(30, 30);
    try testing.expectEqual(@as(u64, 0), gl.contiguousFrom(0));
    gl.fill(0, 30);
    try testing.expectEqual(@as(u64, 60), gl.contiguousFrom(0));
    gl.fill(60, 40);
    try testing.expectEqual(@as(u64, 100), gl.contiguousFrom(0));
}

test "gap_list: a fill that needs more than MAX_GAPS gaps is refused whole" {
    const testing = std.testing;
    var gl = GapList.init(0, 100 * MAX_GAPS + 200);
    // [0, 50), [100, 150), ...: each one leaves a gap behind it.
    for (0..MAX_GAPS) |i| gl.fill(100 * i, 50);
    try testing.expectEqual(MAX_GAPS, gl.count);
    // A fill inside the last gap would split it.
    const last = gl.gaps[MAX_GAPS - 1];
    try testing.expect(!gl.canFill(last.start + 50, 50));
    try testing.expect(!gl.canFill(last.end + 1, 50));
    gl.fill(last.start + 50, 50);
    try testing.expectEqual(MAX_GAPS, gl.count);
    try testing.expectEqual(last, gl.gaps[MAX_GAPS - 1]);
    // Fills that need no new gap still count.
    try testing.expect(gl.canFill(last.start, 50));
    try testing.expect(gl.canFill(50, 50));
    for (0..MAX_GAPS) |i| gl.fill(100 * i + 50, 50);
    // The frontier stops at bytes that never arrived (#131).
    try testing.expectEqual(@as(u64, 100 * MAX_GAPS), gl.contiguousFrom(0));
}

test "stream: data past MAX_GAPS is refused and accepted when sent again (#131)" {
    const testing = std.testing;
    var s = try Stream.init(0, SEND_BUF_SIZE);
    defer s.deinit();
    const step = 200;
    var src: [step * (MAX_GAPS + 2)]u8 = undefined;
    for (&src, 0..) |*b, i| b.* = @truncate(i *% 31 +% 7);

    // Odd 100-byte segments arrive first: holes at 0, 200, ... until no gap is left.
    for (0..MAX_GAPS - 1) |i| try s.receiveData(step * i + 100, src[step * i + 100 ..][0..100], false);
    try testing.expectEqual(MAX_GAPS, s.gap_list.count);
    const late = step * MAX_GAPS + 100;
    try testing.expectError(error.BufferFull, s.receiveData(late, src[late..], true));
    try testing.expectEqual(@as(?u64, null), s.fin_recv_offset);
    // Then every hole up to `late` is filled.
    for (0..MAX_GAPS + 1) |i| try s.receiveData(step * i, src[step * i ..][0..100], false);
    try s.receiveData(late - step, src[late - step ..][0..100], false);

    var out: [src.len]u8 = undefined;
    try testing.expectEqual(@as(usize, late), s.read(&out));
    try testing.expectEqualSlices(u8, src[0..late], out[0..late]);
    try s.receiveData(late, src[late..], true);
    try testing.expectEqual(src.len - late, s.read(out[late..]));
    try testing.expectEqualSlices(u8, &src, &out);
    try testing.expectEqual(StreamState.half_closed_remote, s.state);
}

test "stream_send: only acknowledged bytes count as acknowledged when the range list is full" {
    const testing = std.testing;
    var s = try Stream.init(0, SEND_BUF_SIZE);
    defer s.deinit();
    const n = s.sack_ranges.len + 4;
    const data: [20]u8 = @splat(1);
    for (0..n) |_| {
        try testing.expectEqual(data.len, s.bufferSendData(&data));
        s.onSent(data.len);
    }
    // Bytes [20 i + 10, 20 i + 20) are acknowledged, [20 i, 20 i + 10) never are.
    for (0..n) |i| s.onAcked(20 * i + 10, 10);
    for (0..s.sack_ranges.len) |i| {
        try testing.expectEqual(@as(u64, 20 * i), s.send_acked);
        s.onAcked(20 * i, 10);
    }
    try testing.expectEqual(@as(u64, 20 * s.sack_ranges.len), s.send_acked);
    // The ranges that did not fit are sent again.
    try testing.expectEqual(ByteRange{ .offset = 20 * s.sack_ranges.len + 10, .end = 20 * n }, s.lost.?);
}

test "stream_send: an ACK that starts below send_acked advances it" {
    const testing = std.testing;
    var s = try Stream.init(0, SEND_BUF_SIZE);
    defer s.deinit();
    _ = s.bufferSendData(&@as([100]u8, @splat(1)));
    s.onSent(100);
    s.onAcked(0, 50);
    s.onAcked(60, 10);
    try testing.expectEqual(ByteRange{ .offset = 50, .end = 60 }, s.firstUnacked(.{ .offset = 0, .end = 100 }));
    try testing.expectEqual(ByteRange{ .offset = 70, .end = 100 }, s.firstUnacked(.{ .offset = 60, .end = 100 }));
    try testing.expectEqual(ByteRange{ .offset = 70, .end = 70 }, s.firstUnacked(.{ .offset = 60, .end = 70 }));
    s.onAcked(20, 45);
    try testing.expectEqual(@as(u64, 70), s.send_acked);
    try testing.expectEqual(@as(usize, 30), s.send_buf.readable());
}

test "stream: a consumed inline slice keeps later data in place" {
    const testing = std.testing;
    var s = try Stream.init(0, SEND_BUF_SIZE);
    defer s.deinit();
    try testing.expect(s.canBorrow(0, 3));
    s.inline_recv = "abc";
    s.recv_offset = 3;
    s.gap_list.fill(0, 3);
    s.consumeInline();
    try testing.expectEqual(@as(usize, 3), s.recv_buf.rp);
    try s.receiveData(3, "def", true);
    var out: [8]u8 = undefined;
    try testing.expectEqualStrings("def", out[0..s.read(&out)]);
}

test "stream: overlapping segments are harmless" {
    const testing = std.testing;
    var s = try Stream.init(0, SEND_BUF_SIZE);
    try s.receiveData(0, "hello", false);
    try s.receiveData(3, "loXYZ", false);
    var buf: [16]u8 = undefined;
    const n = s.read(&buf);
    try testing.expectEqual(@as(usize, 8), n);
    try testing.expectEqualSlices(u8, "helloXYZ", buf[0..n]);
}

test "stream: duplicate segment is harmless" {
    const testing = std.testing;
    var s = try Stream.init(0, SEND_BUF_SIZE);
    try s.receiveData(0, "hello", false);
    // Exact duplicate — should be a no-op.
    try s.receiveData(0, "hello", false);
    var buf: [16]u8 = undefined;
    const n = s.read(&buf);
    try testing.expectEqual(@as(usize, 5), n);
    try testing.expectEqualSlices(u8, "hello", buf[0..n]);
}

test "stream: FIN with out-of-order data defers transition" {
    const testing = std.testing;
    var s = try Stream.init(0, SEND_BUF_SIZE);
    s.recv_max = 1024;
    try s.receiveData(10, "final", true);
    try testing.expectEqual(StreamState.open, s.state);
    try testing.expectEqual(@as(u64, 0), s.recv_offset);

    try s.receiveData(0, "0123456789", false);
    try testing.expectEqual(StreamState.half_closed_remote, s.state);
    try testing.expectEqual(@as(u64, 15), s.recv_offset);
}

// BUG-2 regression: gap-list saturated + data beyond window_end must not
// write to the ring buffer and leave unreachable (phantom) bytes.
test "stream: gap-list saturated rejects data beyond window (no phantom write)" {
    const testing = std.testing;
    var s = try Stream.init(0, SEND_BUF_SIZE);
    // Simulate the app consuming 1 000 bytes so rp > 0 and rel < cap.
    s.recv_buf.rp = 1000;
    s.recv_buf.wp = 1000;
    s.recv_offset = 1000;
    // Extend the flow-control window to permit data at offset 3 000.
    s.recv_max = 1000 + STREAM_BUF_SIZE;
    // Fill the gap list to capacity with synthetic gaps below the window end.
    s.gap_list.count = MAX_GAPS;
    for (0..MAX_GAPS) |i| {
        s.gap_list.gaps[i] = .{
            .start = @as(u64, i) * 128,
            .end = @as(u64, i) * 128 + 64,
        };
    }
    s.gap_list.window_end = 1000;
    // offset=3000: rel = 3000-1000 = 2000 < STREAM_BUF_SIZE (ring buffer slot valid),
    // BUT fill() cannot record the hole [1000, 3000) — count == MAX_GAPS.
    // The fix must reject up-front to prevent phantom bytes in the ring buffer.
    try testing.expectError(error.BufferFull, s.receiveData(3000, "hello", false));
    // Ring buffer must be completely untouched.
    try testing.expectEqual(@as(usize, 0), s.recv_buf.readable());
}

// ---------------------------------------------------------------------------
// RFC 9000 §3.3 final-size enforcement tests
// ---------------------------------------------------------------------------

test "stream: conflicting FIN offsets return FinalSizeError" {
    // FIN at offset 10 (final_size=10) arrives first, then a second FIN at 20.
    const testing = std.testing;
    var s = try Stream.init(0, SEND_BUF_SIZE);
    s.recv_max = 1024;
    try s.receiveData(0, "hello", true); // FIN → final_size = 5
    // Second FIN with different final size must be rejected.
    try testing.expectError(error.FinalSizeError, s.receiveData(0, "hello world", true));
}

test "stream: duplicate FIN at same offset is silently accepted" {
    // Retransmitted FIN with the same final offset must not be an error.
    var s = try Stream.init(0, SEND_BUF_SIZE);
    s.recv_max = 1024;
    try s.receiveData(0, "hello", true); // FIN → final_size = 5
    // Exact retransmission: same data, same FIN offset.
    try s.receiveData(0, "hello", true); // must succeed
}

test "stream: data beyond established final size returns FinalSizeError" {
    // FIN received at offset 5 (final_size=5). Later data arrives beyond that.
    const testing = std.testing;
    var s = try Stream.init(0, SEND_BUF_SIZE);
    s.recv_max = 1024;
    try s.receiveData(0, "hello", true); // final_size = 5
    // Data frame ending at offset 7 violates the known final size.
    try testing.expectError(error.FinalSizeError, s.receiveData(3, "xyz", false));
}
