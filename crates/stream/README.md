# pcap-evidence-stream

The bounded-window streaming engine: one pass over the capture, retention
limited to an analysis window, typed events (`Event`, `events::Payload`)
written as a hash-chained NDJSON log, analyzer plugins (`Registry`,
`AnalyzerPlugin`) and the window-close correlators. Every budget or idle cut
is an event; no protocol state crosses a cut. The `pcap-stream` binary runs
it. The event contract is [docs/streaming/CONTRACT.md](../../docs/streaming/CONTRACT.md).

A window/session ID names an analysis scope, not an endpoint TCP connection.
The parity harness in `tests/it/parity` compares this engine with the
snapshot engine; every difference is a named allowlist row.
