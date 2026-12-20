# zquic

A QUIC protocol library for Zig. Sans-I/O — you own the socket; the library owns the state machine.

## Features

- QUIC v1 (RFC 9000) and v2 (RFC 9369)
- TLS 1.3 client and server handshake with AES-128-GCM and ChaCha20-Poly1305 (RFC 9001)
- Session resumption and 0-RTT. Replay protection for 0-RTT is opt-in: set
  `Config.replay_cache` to a `tls.ReplayCache` to accept each ticket's 0-RTT
  once. Without it, only the 10 s ticket-age window limits replay, so enable it
  if your 0-RTT requests are not idempotent.
- Loss recovery, RTT estimation, PTO (RFC 9002)
- CUBIC (RFC 9438) with HyStart++ ([RFC 9406](https://www.rfc-editor.org/rfc/rfc9406.html)) and BBR v3 congestion control
- Stream multiplexing and flow control
- Path migration and NAT rebinding
- Pacing with wire-time accounting
- Packet coalescing (RFC 9000 §12.2)
- PMTUD, retry tokens, key rotation, ECN
- Ed25519 and P-256 certificates
- Client verifies the server by default: chain to the system trust store or a
  custom CA bundle, validity, hostname / IP (RFC 9525), CertificateVerify

## Client certificate verification

A client connection authenticates the server unless told not to:

```zig
var ca = try quic.cert_verify.loadPemFile(gpa, io, "ca.pem"); // optional
defer ca.deinit(gpa);
var conn = try quic.Connection(16).connect(.{
    .server_name = "example.com", // SNI + certificate name check; required
    .trust_store = &ca,           // omit to use the OS trust store
}, io);
```

`insecure_skip_server_verification = true` accepts any server and is meant only
for tests and interop harnesses.
- Zero external dependencies

## Build

```sh
zig build test                  # run tests (default: BBR)
zig build test -Dcongestion=cubic  # run tests with CUBIC
zig build                       # build server binary
zig build -Dcongestion=cubic    # build with CUBIC
```

Requires Zig 0.17.0 or later. CI builds and runs the default BBR tests in Debug
on Linux x86_64 with 0.17.0. The broader CI suite uses 0.17.1.

### Client congestion metrics

Build with `zig build -Dqlog_metrics=true` and set
`QLOG_FILE=/path/to/transfer.sqlog` for an interop client run with
`TESTCASE=transfer`. Use a new output path for each run. The client writes
JSON-SEQ snapshots of the congestion window and bytes in flight in bytes,
plus the smoothed RTT in milliseconds once it has a sample. Output follows
the [qlog main schema draft 16](https://datatracker.ietf.org/doc/html/draft-ietf-quic-qlog-main-schema-16#section-11.2)
and the [QUIC events draft 16](https://datatracker.ietf.org/doc/html/draft-ietf-quic-qlog-quic-events-16#section-7.2).
The build flag defaults to false. With the flag enabled, leaving `QLOG_FILE`
unset also disables output.

## Interop Results

<!-- INTEROP_START -->
The [December 20, 2026 Interop run](https://github.com/ericsssan/zquic/actions/runs/50585871193)
tested zquic as the server at revision
[`80e72fdadbac14a05f15d72635f6d3d75044c3d8`](https://github.com/ericsssan/zquic/commit/80e72fdadbac14a05f15d72635f6d3d75044c3d8).
All 16 client jobs pulled the image published by the
[matching Docker build](https://github.com/ericsssan/zquic/actions/runs/50585614902).

✅ Passed, ❌ Failed, and — Unsupported are runner-reported outcomes.
All 352 cells have a published result.

| Test | quic-go | ngtcp2 | mvfst | quiche | kwik | picoquic | aioquic | neqo | msquic | chrome | xquic | lsquic | quinn | s2n-quic | go-x-net | rama |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| amplificationlimit | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ | ✅ | ❌ | — | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ |
| blackhole | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| chacha20 | ✅ | ✅ | — | — | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ | ✅ | ✅ | — | — | ✅ |
| connectionmigration | ❌ | ✅ | ❌ | ❌ | ❌ | ✅ | ✅ | ❌ | ❌ | — | ❌ | ✅ | ❌ | ❌ | ❌ | ✅ |
| ecn | — | ✅ | — | — | — | ✅ | — | ✅ | — | — | — | ❌ | ✅ | ✅ | — | ✅ |
| handshake | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| handshakecorruption | ✅ | ✅ | ❌ | ❌ | ✅ | ✅ | ✅ | ❌ | ✅ | — | ✅ | ❌ | ✅ | ❌ | — | ❌ |
| handshakeloss | ✅ | ❌ | ❌ | ❌ | ✅ | ✅ | ✅ | ❌ | ✅ | — | ✅ | ❌ | ✅ | ❌ | — | ❌ |
| http3 | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | ❌ | ✅ | — | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ |
| ipv6 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| keyupdate | ✅ | ✅ | — | — | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ | — | ✅ | — | ✅ | ✅ |
| longrtt | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| multiplexing | ✅ | ✅ | ❌ | ✅ | ✅ | ❌ | ✅ | ❌ | ✅ | — | ✅ | ❌ | ✅ | ❌ | ✅ | ✅ |
| rebind-addr | ✅ | ✅ | ❌ | ❌ | ✅ | ✅ | ✅ | ✅ | ✅ | — | ❌ | ✅ | ✅ | ✅ | ❌ | ✅ |
| rebind-port | ✅ | ✅ | ❌ | ❌ | ✅ | ✅ | ✅ | ✅ | ✅ | — | ❌ | ✅ | ✅ | ✅ | ❌ | ✅ |
| resumption | ✅ | ✅ | — | ❌ | ✅ | ❌ | ❌ | ✅ | ✅ | — | ✅ | ❌ | ✅ | ❌ | — | ✅ |
| retry | ✅ | ✅ | — | ✅ | ✅ | ❌ | ❌ | ✅ | ✅ | — | ❌ | ❌ | ❌ | ❌ | — | ❌ |
| transfer | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| transfercorruption | ✅ | ✅ | ❌ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| transferloss | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| v2 | — | ✅ | — | — | ✅ | ✅ | ✅ | ✅ | ✅ | — | — | ✅ | ❌ | — | — | ✅ |
| zerortt | ✅ | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | — | ✅ | ❌ | ❌ | — | — | ❌ |
<!-- INTEROP_END -->

Open a run under [Actions → Interop](https://github.com/ericsssan/zquic/actions/workflows/interop.yml) and download the `interop-logs-<client>` artifact from its **Artifacts** section. Newly uploaded log artifacts are kept for 30 days from upload. The log artifacts from the December 20 run linked above keep their original seven-day expiration.

## Testing

Beyond the [quic-interop-runner](https://github.com/quic-interop/quic-interop-runner) suite above, an in-tree oracle harness (`oracle/run.sh`) cross-checks zquic — as both server and client — against quic-go, ngtcp2, and quiche through a capturing proxy. Its server-direction loss cases run **deterministically**: `transferloss` (6% drop) and `transfercorruption` (2% bit-flip) pass reliably under a fixed seed, and `oracle/run.sh -n N` gates on N consecutive all-green runs.

## Limitations

- The interop matrix above is server-side; the client is implemented and verified against reference servers for core cases, but its coverage is narrower than the server's.

## License

MIT
