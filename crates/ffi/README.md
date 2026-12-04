# pcap-evidence-ffi

The C ABI over the snapshot engine and the only crate in the workspace that may
use `unsafe`. Callers supply valid readable and writable allocations for every
pointer and length pair; a null check cannot establish the validity of an
arbitrary non-null pointer. The `linked-abi` gate builds and links it.
