# Import a completed live recording

Keep the [recording](LIVE_CAPTURE.md) in a stable directory under the capture
root. In **Investigator**, enter the directory path in the import field and
refresh the snapshot after import. Use a path relative to the capture root,
such as `station/morning`. An optional capture point names the observation.
A directory represents one capture and cannot have gaps.

From the checkout, with the [workspace binaries](INVESTIGATOR.md) built,
the same import works offline. This example assumes that the recording
is in `captures/station/morning` and that the desktop server is stopped.

```bash
ws=(python3 -B -m tools.desktop.workspace --workspace workspace
    --capture-root captures --bin-dir "${CARGO_TARGET_DIR:-target}/debug"
    --disk-bytes 1073741824)
"${ws[@]}" init
"${ws[@]}" import '{"path":"station/morning","capture_point":"station"}'
"${ws[@]}" refresh
```

The workspace checks `receipt.json`, `capture.pcapng` and `events.ndjson`
on every directory import. All three must be regular files. Symlinked
paths are refused. The local limits are 32 KiB for the receipt, 16 MiB
each for the capture and event stream, and 100,000 packets. The usual
[workspace storage limits](INVESTIGATOR.md#workspace-lifetime-and-limits)
also apply. An incomplete or inconsistent recording fails before indexing.
The index uses strict container checks. A recording made in evidence mode
can verify against its receipt yet fail those checks, just as it would
when imported as a file.

The workspace copies the PCAPNG, checks its byte length and SHA-256 against
the verified receipt, then indexes the private copy. The object key in this
example is `station/morning/capture.pcapng`. Retrying with the same capture
point and unchanged bytes checks the stored copy and keeps the current
revision. Use a new directory for a new recording. Replacing the source at
an existing object key is refused even if the capture point changes.

Keep the original directory to retain the live receipt, provider statistics
and event archive. Snapshots and portable cases use the ordinary standalone
capture identity and index receipt. Passing the PCAPNG file path directly
selects that same identity and skips the live recording checks. Directory
verification establishes local consistency only. It cannot establish who
produced the recording, whether any packets were missed or what an endpoint
did.
