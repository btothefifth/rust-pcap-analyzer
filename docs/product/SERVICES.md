# Rehearse the local search and storage services

Profile B compares the [native investigation](DEPLOYMENT.md) with two
disposable service containers on Linux x86-64. It uses a fixed set of
synthetic captures. The command accepts no user workspace, endpoint or
credential. The native full gate remains independent of Podman.

## Run

Follow the [native setup](DEPLOYMENT.md#prepare-a-machine). Use rootless Podman
with slirp4netns, working memory and process limits and room for at least
4 GiB of container storage in addition to the native scratch allowance.
Check total project use against the [disk ceiling](../../AGENTS.md) before
pulling images. The two Linux amd64 digests identify OpenSearch 2.19.3 and
SeaweedFS 4.57. The initial image fetch can use a network. Both roles run
with `--pull=never` and check the installed digest.

```sh
python3 -B -c 'from scripts.local_services import IMAGES; print(*IMAGES.values(), sep="\n")' |
while read -r image; do podman pull "$image" || exit 1; done
timeout 240 python3 -B -m scripts.qualify_services
```

The command charges 4 GiB for the service profile and uses the native
[preflight](DEPLOYMENT.md#profile-a-demo). Add `--external-bytes N` for
other project storage. Use `--bin DIR` to select built executables.
A successful run emits one JSON record with `step` set to `complete`.
An error identifies the active step and returns a nonzero exit status.
An unsupported object or publication condition stops the rehearsal.
A failed alias capability leaves visibility under the committed marker.

Run only on a trusted, single-user machine. Each container publishes one
random port on 127.0.0.1. The services use anonymous fixture access for the
duration of the run. Other users on the same host could read or change the
test data. No host directory is mounted into the containers. In the default run the storage
directory uses 250 MiB of tmpfs and the search data directory uses 380 MiB.
One service runs at a time, with a 700 MiB or 1,600 MiB memory cap and a
420-second lifetime. The command removes the containers on exit. The
downloaded image cache is retained. Every HTTP request has a 30-second
socket timeout and a 16 MiB body limit in each direction. Each service
allows 2,048 requests including readiness probes. The receipt counts body
bytes and requests, excluding HTTP headers.

## What is compared

1. The native workspace exports a reproducible case, computes both session
   exports, and pins all investigation snapshots. The service projection
   stores each snapshot's ordered session and unassigned rows plus coverage.
   A page containing a cursor fails. The fixture permits up to 100 rows
   per page and 512 search documents in total.
2. OpenSearch checks each bulk item, blocks subsequent writes to the staged
   index, refreshes, then verifies counts and document hashes. A child
   publisher exits after staging. The previous marker must still resolve.
   The parent checks the staged results before publishing with sequence and
   primary-term conditions. The script compares the complete rows before
   and after compaction, tests stale publication and duplicate creation,
   and queries each selected session by snapshot, input and identity.
   A separate alias probe checks removal of a missing member with
   `must_exist` and repairs the test alias. The reader always resolves a
   pinned marker. Rolling the marker back must reproduce the earlier view.
3. The S3-compatible service enables versioning and accepts the native
   inventory with create-only writes. The script replaces one source under
   an ETag condition and checks stale writes and both cross-version ETag
   mismatches. A substituted version with an incorrect digest must be
   rejected. Every restored object must satisfy the original version ID,
   ETag, length and SHA-256 checks before activation.
4. The native rehearsal rebuilds disposable catalogs from the restored
   evidence. After the service exits, the workspace verifies the retained
   pins and case, compares all pages and exported packet witnesses with the
   original, then rolls back to the original workspace.

## Exercise replacement and recovery

```sh
timeout 360 python3 -B -m scripts.qualify_services --restart --external-bytes "$EXTERNAL_BYTES"
```

This opt-in run creates a private Podman data volume per role in place of
tmpfs. Each replacement uses its predecessor's volume. The 4 GiB preflight
allowance includes these volumes. It is a planning allowance, not a volume
quota. Each container has its own request ceiling. The command removes
volumes after use, including on ordinary errors. A killed host process can
leave volumes behind. Keep an inventory before and after the run.

The replacement search service must reopen the rolled-back marker and
return all expected rows. The storage exercise writes and syncs the
manifest and immutable version locators, keeps the digest in memory, then
checks the reloaded document against that digest. A successful bucket
listing can precede volume availability. Readiness therefore checks the
largest pinned object, allowing 15 more attempts one second apart on HTTP
500 or 503. The receipt reports this retry count. An identity or content
mismatch stops immediately. The subsequent restore checks every version
once, including the original of the replaced object.

The service containers run in sequence. These fixtures do not qualify
authenticated service access, concurrent writers, power loss, recovery
after losing the control process, large deployments or remote endpoints.
Production operation needs access controls, durable publication of the
locator digest and independent recovery tests.
