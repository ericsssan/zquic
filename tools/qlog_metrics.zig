const std = @import("std");

const header =
    "\x1e{\"file_schema\":\"urn:ietf:params:qlog:file:sequential\"," ++
    "\"serialization_format\":\"application/qlog+json-seq\"," ++
    "\"trace\":{\"vantage_point\":{\"type\":\"client\"}," ++
    "\"event_schemas\":[\"urn:ietf:params:qlog:events:quic-16\"]," ++
    "\"common_fields\":{\"time_format\":\"relative_to_epoch\"," ++
    "\"reference_time\":{\"clock_type\":\"monotonic\",\"epoch\":\"unknown\"}}}}\n";

pub const Metrics = struct {
    congestion_window: u64,
    bytes_in_flight: u64,
    smoothed_rtt_ns: ?u64,
};

pub const Encoder = struct {
    writer: ?*std.Io.Writer = null,
    start_ns: i64 = 0,
    previous: ?Metrics = null,

    /// Write a snapshot only when a metric changes. The first sample defines
    /// the trace's monotonic epoch. RTT is omitted until it has been measured.
    pub fn record(self: *Encoder, now_ns: i64, metrics: Metrics) std.Io.Writer.Error!void {
        const writer = self.writer orelse return;
        if (self.previous) |previous| {
            if (std.meta.eql(previous, metrics)) return;
        } else {
            try writer.writeAll(header);
            self.start_ns = now_ns;
        }

        const elapsed: u64 = @intCast(@max(0, now_ns -| self.start_ns));
        var buffer: [256]u8 = undefined;
        var event = std.Io.Writer.fixed(&buffer);
        try event.print(
            "\x1e{{\"time\":{d}.{d:0>6},\"name\":\"quic:recovery_metrics_updated\"," ++
                "\"data\":{{\"congestion_window\":{d},\"bytes_in_flight\":{d}",
            .{ elapsed / std.time.ns_per_ms, elapsed % std.time.ns_per_ms, metrics.congestion_window, metrics.bytes_in_flight },
        );
        if (metrics.smoothed_rtt_ns) |rtt| {
            try event.print(",\"smoothed_rtt\":{d}.{d:0>6}", .{ rtt / std.time.ns_per_ms, rtt % std.time.ns_per_ms });
        }
        try event.writeAll("}}\n");
        try writer.writeAll(event.buffered());
        self.previous = metrics;
    }
};

test "qlog metrics JSON-SEQ header, fields, milliseconds and deduplication" {
    var buffer: [1024]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buffer);
    var encoder: Encoder = .{ .writer = &writer };
    const initial: Metrics = .{ .congestion_window = 12000, .bytes_in_flight = 1200, .smoothed_rtt_ns = null };
    try encoder.record(10_000_000, initial);
    try encoder.record(10_100_000, initial);
    try encoder.record(11_250_000, .{ .congestion_window = 13200, .bytes_in_flight = 0, .smoothed_rtt_ns = 1_250_000 });

    try std.testing.expectEqualStrings(
        "\x1e{\"file_schema\":\"urn:ietf:params:qlog:file:sequential\"," ++
            "\"serialization_format\":\"application/qlog+json-seq\"," ++
            "\"trace\":{\"vantage_point\":{\"type\":\"client\"}," ++
            "\"event_schemas\":[\"urn:ietf:params:qlog:events:quic-16\"]," ++
            "\"common_fields\":{\"time_format\":\"relative_to_epoch\"," ++
            "\"reference_time\":{\"clock_type\":\"monotonic\",\"epoch\":\"unknown\"}}}}\n" ++
            "\x1e{\"time\":0.000000,\"name\":\"quic:recovery_metrics_updated\"," ++
            "\"data\":{\"congestion_window\":12000,\"bytes_in_flight\":1200}}\n" ++
            "\x1e{\"time\":1.250000,\"name\":\"quic:recovery_metrics_updated\"," ++
            "\"data\":{\"congestion_window\":13200,\"bytes_in_flight\":0,\"smoothed_rtt\":1.250000}}\n",
        writer.buffered(),
    );
}

test "qlog metrics without a writer do not start a trace" {
    var encoder: Encoder = .{};
    try encoder.record(5_000_000, .{ .congestion_window = 12000, .bytes_in_flight = 1200, .smoothed_rtt_ns = null });
    try std.testing.expect(encoder.previous == null);
    try std.testing.expectEqual(0, encoder.start_ns);
}
