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
paths are [refused](DEPLOYMENT.md#capture-folders-where-other-people-can-write). The local limits are 32 KiB for the receipt, 16 MiB
each for the capture and event stream, and 100,000 packets. The usual
[workspace storage limits](INVESTIGATOR.md#workspace-lifetime-and-limits)
also apply. An incomplete or inconsistent recording fails before indexing.
The index uses strict container checks. A recording made in evidence mode
can verify against its receipt yet fail those checks, just as it would
when imported as a file.

The workspace copies the PCAPNG, checks its byte length and SHA-256 against
the verified receipt, then indexes the private copy. The object key in this
example is `station/morning/capture.pcapng`. The immutable input descriptor
keeps the verified statistics, the SHA-256 of the canonical receipt and
the final event digest. After refresh, [Capture quality](QUALITY.md)
shows the provider's last interface readings even if the original directory
has moved. Each Quality build reads the complete private capture again to
verify its hash. This costs up to 16 MiB per verified live member in
addition to the packet header reads, including on each page request.

Retrying with the same capture point, source and receipt checks the stored
copy and keeps the current revision. Use a new directory for a new recording.
The importer refuses a different source or a different verified receipt for
an existing object version, even if the capture point changes. To keep two
recordings with identical capture bytes in one snapshot, use distinct
capture points or omit both names so the directory paths identify them.

Importing the PCAPNG file directly skips live verification. A later directory
import with the same capture point can add the verified statistics without
copying the capture again. A file retry cannot erase a verified binding.
The native standalone capture identity and index receipt stay the same.

If the workspace predates support for provider counters, re-import the
original recording directory and refresh to pin the added evidence.
Earlier snapshots keep their original coverage. If an older snapshot uses
a different Quality projection, refresh and open Quality on the new snapshot.

Keep the original directory for the full live receipt, event archive and
independent verification. The workspace retains a summary. Directory
verification establishes local consistency only. It cannot establish who
produced the recording, whether any packets were missed or what an endpoint
did.
