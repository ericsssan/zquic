//! Tests that build.zig compiles with max_sent = 131072 and send_queue_depth = 16384.
const std = @import("std");
const SentPacketTable = @import("loss_recovery.zig").SentPacketTable;
const Conn = @import("connection.zig").Connection(1);

test "sent table: a PTO looks for data to probe among more than 65,535 open packets" {
    const c = try std.testing.allocator.create(Conn);
    defer std.testing.allocator.destroy(c);
    try c.acceptInto(.{}, std.testing.io);
    defer c.deinit();
    const open = std.math.maxInt(u16) + 2;
    comptime std.debug.assert(open <= SentPacketTable.EPOCH_SIZES[2]);
    for (0..open) |pn| c.loss.onPacketSent(pn, 2, 40, true, 0, 0, .{});
    try std.testing.expectEqual(@as(u32, open), c.loss.sent.valid_per_epoch[2]);
    try std.testing.expect(!c.probeUnackedStreamData());
}
