# Security and trust boundaries

This source passes the local gates in `scripts/check.py`, but it has not had an
independent security audit, sustained fuzzing (each of the 18 targets has run for
one hour; see [STATUS](docs/STATUS.md#measured)) or representative-corpus
qualification. It is not a hardened service ready to accept arbitrary public
uploads. Use resource-isolated local processing until those gates establish the
intended deployment envelope.

Every crate except `pcap-evidence-ffi`, the C ABI, forbids unsafe Rust, and the
parsers use checked slices and lengths.
That does not prove absence of logic bugs, panics, allocation failure, denial of
service, or defects in dependencies/toolchains. Logical caps are not an RSS bound.
Default source analysis is limited to 256 MiB; reports and retained reconstructions
add memory. OS process memory/CPU/time limits remain recommended for hostile input.

On Linux and macOS the desktop and the workspace command line keep the workspace
directory closed to other users, whatever the umask is, and create files that only
their user can read. Windows access rules are neither set nor checked. A native
program that the workspace starts may write only as much output as the caller
reads, must finish before a deadline, and on Linux gets at most 4 GiB of address
space. These bound accidents and malformed captures. They are not a sandbox.

No packet sending, remote execution, secret collection or telemetry is
implemented. The desktop and the workspace command line send nothing off the
machine by default. The desktop listens on `127.0.0.1` only. An operator has to
opt in to the two exceptions: a startup profile that names a PostgreSQL server,
and the separately installed [shared worker](docs/product/SHARED.md), which uses
remote storage.

The [question feature](docs/product/QUESTIONS.md) answers with fixed rules and
contains no language model. A Python program that embeds the workspace can
register its own provider for it, which might call a model or another service.
No request, configuration file, command or desktop control can do that. Such a
provider is trusted code with the host's full rights. It decides what it sends,
and the workspace can neither see nor limit that. The workspace does guarantee
the following:

- The provider receives no workspace handle. Planning gets the question, the
  snapshot digest, the time, the unit and a row limit. Completion gets one text,
  which `question-preview` returns in full.
- Completion runs only when the caller passes the SHA-256 of that previewed text
  and the evidence still produces it.
- Sentences marked as verified are written by the workspace from its own
  evidence. Provider text is marked unchecked, and writes that the provider
  leaves out are listed.
- A provider's answer cannot be saved to a case.

The previewed text leaves out raw packet bytes but holds addresses, names, times
and values. It is not anonymized.

There are two ways to capture live, and both need the option `--allow-live-capture`.
[`pcap-product live`](docs/product/LIVE_CAPTURE.md) starts a trusted `dumpcap`. The Linux helper
[described in FFI_LIVE](docs/product/FFI_LIVE.md) opens a packet socket itself. Neither asks for more
privileges than it has. Metadata and packet payloads can themselves be sensitive. JSON redacts Decryption Secrets Block bytes
even with payload export; this is not general secret detection/redaction inside
packet payloads or metadata.
`packet` deliberately exports bytes of the selected packet.

Filesystem publication uses a new temporary file in an existing destination parent,
file sync, and no-overwrite hard-link publication. On Unix it starts with owner-only
permissions and syncs the parent directory. It requires a trusted, stable parent
directory and a filesystem supporting these operations. There is no unsafe
rename-overwrite fallback. A failure after the commit point is explicitly reported
as potentially committed; inspect the destination instead of blindly retrying.
No claim of equivalent directory durability is made on non-Unix systems.

SHA-256 identifies content and detects changes. It is not an authenticity signature
or proof of capture origin. Index loading re-parses the source to prevent a
self-consistent forged sidecar from controlling packet extraction. External labels
are untrusted claims and can create only candidate correlations.

For a suspected vulnerability, contact the repository owners privately using their
chosen channel. No dedicated security address or bounty program has been established
for this repository. Do not put credentials or private captures in public issues.
Provide a minimized synthetic reproducer, exact revision/toolchain, stable error,
resource bounds, and expected versus actual behavior when safe to do so.
