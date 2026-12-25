"""The rows that a search keeps, without the evidence that they came from.

One native program reads the packets of a connection, makes the evidence in memory, and prints
the rows with the digests that the files of the evidence would have. So a row names exactly one
result, although nobody has written that. It is an index and no evidence: whoever opens a row
gets the evidence, made by the other programs and checked against the packets, and then
`Replay` compares both."""

from . import case_writer, job_store, opening, semantic_search
from .common import Problem, digest

SCHEMA = "pcap-evidence.transaction-rows.v1"


def make(service, job, stage, checkpoint):
    """The digest that the result of a job would have, and what a search keeps of it: the rows,
    what it says about lost bytes, services and who opened the connection, and the outline of
    the rows. Only the packets are written, into a directory that the caller removes."""
    inputs = job["inputs"]
    with service.exported(job, stage, checkpoint) as made:
        base = {k: made.data["entry"][k] for k in ("capture_point", "epoch", "revision")}
        base |= {k: inputs[k] for k in ("session", "part") if k in inputs}
        native = service.workspace.native
        found = case_writer.rows(native, made.folder, job["key"], *made.with_maps, base)
        checkpoint("output")
        manifest = job_store.foretold(stage, job, found["files"])
        if (found["schema"], found["key"], found["manifest_sha256"]) != (
            SCHEMA,
            job["key"],
            manifest["export_manifest_sha256"],
        ):
            raise Problem("identity_mismatch", "rows", "check_installation")
        # Without findings the quality view reads the result itself, and says what is wrong.
        findings = found["findings"]
        if findings is not None:
            row = None
            if "part" not in inputs:
                row = semantic_search.sessions(made.data)[inputs["session"]]
            findings["opening"] = opening.examine(service, made.snapshot, stage, made.manifest, row)
    return digest(manifest), (found["projection"], findings, found["outline"])
