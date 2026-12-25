"""Trusted worker for a pre-provisioned shared workspace. No public listener."""

import os
import sys
import threading
from contextlib import ExitStack
from pathlib import Path

from scripts import demo
from tools.desktop.investigation.common import Problem, canonical, checked
from tools.desktop.shared.application import inventory, open_reader
from tools.desktop.shared.objects import client
from tools.desktop.shared.profile import ROOT, Profile, check_bundle
from tools.desktop.shared.state import State, migrate
from tools.desktop.storage import ownership
from tools.desktop.workspace import REQUEST_LIMIT, Workspace
from tools.research.contract import decode_json


def project(source, binary, state):
    """Build both required views beside each retained snapshot, reusing verified ones."""
    native = Workspace(source, source, binary)
    for provider in ("postgres", "duckdb"):
        ws = Workspace(source, source, binary, shared=state, session_provider=provider)
        for pin in native.repo.load()["snapshots"]:
            ws.call("publish-sessions", dict(snapshot=pin))
    return native


def validate(generations, scratch, binary, key):
    """Reopen both physical projections, including the full ordered identity audit."""
    for provider in ("postgres", "duckdb"):
        with open_reader(generations, scratch, binary, sessions=provider, shadow=key) as reader:
            for pin in reader.snapshots:
                reader.call("search-sessions", dict(snapshot=pin, limit=1))


def execute(args, stack):
    check_bundle()
    profile = Profile.load(args.profile)
    dsn = os.environ["PCAP_POSTGRES_DSN"]
    state = State(dsn, os.environ["PCAP_WORKSPACE"], os.environ["PCAP_ACTOR"])
    if args.action == "initialize":
        result = migrate(dsn)
        state.bootstrap(args.name)
        return result
    if profile.evidence == "s3":
        api = client(os.environ.get("PCAP_S3_ENDPOINT"))
        stack.callback(api.close)
        objects = (api, os.environ["PCAP_S3_BUCKET"])
    else:
        objects = Path(os.environ["PCAP_OBJECT_ROOT"])
    gens = profile.resolve(dsn, objects, state.workspace, state.actor)
    if args.action == "status":
        return gens.status()
    if args.action == "retention":
        return gens.retention()
    if args.action == "stage":
        state.authorize("editor")
        with ownership(args.source) as owner:
            native = project(args.source, args.bin, state)
            native.recover(owner)
            doc = inventory(native)
            cursor = (
                args.cursor
                if args.retry_of is not None
                else gens.register(doc, args.cursor, parent=args.expected)
            )
            key = gens.begin(doc, cursor, args.expected, retry_of=args.retry_of)
            sealed = gens.copy(key, native.repo.path, native.native.flag, batch=args.batch)
            return dict(generation=key, source_revision=cursor, sealed=sealed)
    if args.action == "read":
        if (args.operation == "case-export") != (args.output is not None):
            raise Problem("invalid_request", "output", "supply_case_destination")
        request = decode_json(args.request.encode(), REQUEST_LIMIT)
        with open_reader(
            gens,
            args.scratch,
            args.bin,
            sessions=profile.sessions,
            revision=args.revision,
            shadow=args.shadow,
        ) as reader:
            return dict(
                revision=reader.pin.revision,
                evidence=profile.evidence,
                sessions=profile.sessions,
                result=reader.export(request, args.output)
                if args.output
                else reader.call(args.operation, request),
            )
    key = checked(args.generation)
    if args.action == "abandon":
        gens.abandon(key)
        return gens.status()
    passes = 2 if args.action == "validate" else 3
    gens.store.preflight(passes * len(gens.pin(stage=key).objects))
    validate(gens, args.scratch, args.bin, key)
    if args.action == "validate":
        return dict(verified=key)
    revision = gens.activate(
        key, args.expected, threading.Event(), rollback=args.action == "rollback"
    )
    return dict(revision=revision, generation=key)


def main():
    parser = demo.common_parser(__doc__)
    parser.add_argument("--profile", type=Path, default=ROOT / "shared.toml")
    parser.add_argument("--scratch", type=Path, required=True)
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("initialize").add_argument("name")
    sub.add_parser("status")
    sub.add_parser("retention")
    stage = sub.add_parser("stage")
    stage.add_argument("source", type=Path)
    stage.add_argument("--cursor", type=int, required=True)
    stage.add_argument("--expected", type=int, required=True)
    stage.add_argument("--batch", type=int, default=64)
    stage.add_argument("--retry-of")
    for action in ("activate", "rollback", "validate", "abandon"):
        command = sub.add_parser(action)
        command.add_argument("generation")
        if action in ("activate", "rollback"):
            command.add_argument("--expected", type=int, required=True)
    read = sub.add_parser("read")
    read.add_argument("operation")
    read.add_argument("request", nargs="?", default="{}")
    read.add_argument("--output", type=Path)
    selector = read.add_mutually_exclusive_group()
    selector.add_argument("--revision", type=int)
    selector.add_argument("--shadow")
    args = parser.parse_args()
    try:
        demo.preflight(args.bin, args.scratch, args.external_bytes)
        with ExitStack() as stack:
            print(canonical(execute(args, stack)).decode())
        return 0
    except Problem as error:
        failure = error.as_dict()
    except Exception as error:
        failure = dict(error=type(error).__name__, action="check_binding")
    print(canonical(failure).decode(), file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
