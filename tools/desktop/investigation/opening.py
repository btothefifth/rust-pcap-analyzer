"""Whether the first captured packet of a connection opened it, as an independent reading of its
packets shows."""

from pathlib import Path
from tempfile import TemporaryDirectory

from .common import Problem

PROGRAM = "pcap-history"
_KEPT = 256


def _possible(row):
    tcp = row["tcp"]
    return not (tcp["midstream"] or tcp["late_syn_after_data"] or int(row["ambiguous_frames"]))


def shown(service, source, sha256, row, producer):
    """`source` holds all packets of the session `row`."""
    if not _possible(row):
        return False
    key = (sha256, producer)
    proof = service.opening_proofs.get(key)
    if proof is None:
        with TemporaryDirectory(dir=service.repo.path) as tmp:
            proof = service.workspace.native(PROGRAM, "opening", source, Path(tmp) / "history")
        if proof["source_sha256"] != sha256:
            raise Problem("identity_mismatch", "session.pcapng", "verify_job")
        if len(service.opening_proofs) >= _KEPT:
            service.opening_proofs.pop(next(iter(service.opening_proofs)))
        service.opening_proofs[key] = proof
    return (
        proof["first_tcp"]
        == dict(row["initiator"], frame="1", observed_syn_generation_boundary=True)
        and proof["packets"] == proof["tcp_records"] == str(sum(map(int, row["packets"].values())))
        and proof["one_selected_generation"]
        and not proof["simultaneous_open_candidate"]
    )


def examine(service, snapshot, folder, result, row):
    """What a search keeps of this, so that it is still known when the result is gone. None if
    the result is of a part, or if the program is not the one that the snapshot names."""
    export = result["export"]
    if "part" in export:
        return None
    program = service.workspace.native.paths[PROGRAM]
    producer = snapshot["analysis"]["executables"].get(PROGRAM)
    try:
        if not producer or service.repo.file_hash(program) != producer:
            return None
        source = folder / "export/session.pcapng"
        found = shown(service, source, export["sha256"], row, producer)
    except OSError:
        return None
    except Problem as error:
        if error.code == "import_cancelled":
            raise
        return None  # Nothing else of a search depends on it.
    return dict(producer_sha256=producer, shown=found)
