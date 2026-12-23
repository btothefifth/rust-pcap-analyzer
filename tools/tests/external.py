"""Rows in the shapes stock Zeek and Arkime write, for tests which state every value themselves.

The columns and their order follow Zeek 7.0's conn and modbus scripts and Arkime 7's session list.
"""

import json
import re
from decimal import Decimal

from tools.desktop.investigation.common import canonical
from tools.schemas import Validator
from tools.tests import ROOT
from tools.tests.captures import CLIENT, SECOND, SERVER, START, Site

CONN_TYPES = dict(
    ts="time",
    uid="string",
    proto="enum",
    duration="interval",
    orig_bytes="count",
    orig_pkts="count",
    resp_pkts="count",
    vlan="int",
    inner_vlan="int",
    tunnel_parents="set[string]",
    tid="count",
    unit="count",
)


def seconds(milliseconds):
    """A time after START as Zeek prints it: a double without trailing zeros."""
    whole, _, digits = f"{Decimal(START + round(milliseconds * 1_000_000)) / SECOND:f}".partition(
        "."
    )
    return f"{whole}.{digits.rstrip('0') or '0'}"


def _tuple(port, client=CLIENT, server=SERVER, service=502):
    return {"id.orig_h": client, "id.orig_p": port, "id.resp_h": server, "id.resp_p": service}


def conn(uid, port, start, duration=None, packets=(5, 3), *, proto="tcp", ends=None, **extra):
    """One conn.log row. `duration` is in seconds, spelled as Zeek spelled it."""
    row = dict(ts=seconds(start), uid=uid, **_tuple(port, **(ends or {})), proto=proto)
    if duration is not None:
        row["duration"] = duration
    counts = dict(orig_pkts=packets[0], orig_ip_bytes=300, resp_pkts=packets[1], resp_ip_bytes=200)
    return dict(
        row,
        conn_state="SF",
        local_orig=True,
        local_resp=True,
        missed_bytes=0,
        history="ShADadFf",
        **counts,
        **extra,
    )


def modbus(uid, port, time, tid, func, kind="REQ", *, unit=1, exception=None, **ends):
    row = dict(ts=seconds(time), uid=uid, **_tuple(port, **ends))
    row.update(tid=tid, unit=unit, func=func, pdu_type=kind)
    return dict(row, exception=exception) if exception else row


def json_log(rows):
    """Zeek's JSON lines. Times are JSON numbers with exactly the digits given."""
    lines = []
    for row in rows:
        line = json.dumps(row, separators=(",", ":"))
        lines.append(re.sub(r'"(ts|duration)":"([-+.e0-9]+)"', r'"\1":\2', line))
    return "".join(line + "\n" for line in lines).encode()


def table_log(path, rows):
    """Zeek's default tab-separated format."""
    names = list(dict.fromkeys(name for row in rows for name in row))
    types = [CONN_TYPES.get(name, "port" if name.endswith("_p") else "string") for name in names]
    head = [
        "#separator \\x09",
        "#set_separator\t,",
        "#empty_field\t(empty)",
        "#unset_field\t-",
        f"#path\t{path}",
        "#open\t2023-11-14-22-13-20",
        "\t".join(["#fields", *names]),
        "\t".join(["#types", *types]),
    ]
    body = ["\t".join(_cell(row.get(name)) for name in names) for row in rows]
    return "".join(line + "\n" for line in [*head, *body, "#close\t2023-11-14-22-13-21"]).encode()


def _cell(value):
    if value is None:
        return "-"
    if isinstance(value, bool):
        return "T" if value else "F"
    if isinstance(value, list):
        return ",".join(map(str, value)) or "(empty)"
    return str(value).replace("\t", "\\x09")


def session(identity, port, first, last, packets=(5, 3), *, vlans=None, ends=None, **extra):
    """One Arkime session document. Times are whole milliseconds after START."""
    ends = dict(dict(client=CLIENT, server=SERVER, service=502), **(ends or {}))
    network = dict(packets=sum(packets), bytes=900)
    if vlans is not None:
        network["vlan"] = {"id": vlans, "id-cnt": len(vlans)}
    base = START // 1_000_000
    return dict(
        dict(node="sensor", ipProtocol=6),
        id=identity,
        firstPacket=base + first,
        lastPacket=base + last,
        source=dict(ip=ends["client"], port=port, packets=packets[0], bytes=500),
        destination=dict(ip=ends["server"], port=ends["service"], packets=packets[1], bytes=400),
        network=network,
        **extra,
    )


def answer(*documents, total=None):
    """Arkime's reply to /api/sessions. `total` is how many documents matched its query."""
    count = len(documents) if total is None else total
    body = dict(data=list(documents), map={}, graph={}, recordsTotal=count, recordsFiltered=count)
    return json.dumps(body).encode()


def flat(document, prefix=""):
    """The same document as Arkime writes it with flatten=1."""
    result = {}
    for name, value in document.items():
        if isinstance(value, dict):
            result.update(flat(value, prefix + name + "."))
        else:
            result[prefix + name] = value
    return result


def documented(case):
    """The workspace of the guides, over the rotated Modbus capture."""
    site = Site(case, {})
    for path in (ROOT / "fixtures/rotated/modbus").iterdir():
        (site.sources / path.name).write_bytes(path.read_bytes())
    site.call("import", dict(path="chain.json"))
    site.pin = site.call("refresh", {})["snapshot"]
    return site


def validate(case, document):
    """Check a document against the schema it names."""
    name = document["schema"].removeprefix("pcap-evidence.") + ".schema.json"
    schema = json.loads((ROOT / "docs/schemas" / name).read_bytes())
    case.assertEqual(Validator(schema).errors(document), [])


def stable(document):
    """The document as bytes, with every digest numbered in order of appearance.

    Some digests depend on the workspace path and on the native build.
    """
    seen = {}
    text = re.sub(
        r"\b[0-9a-f]{64}\b",
        lambda m: seen.setdefault(m[0], f"{len(seen) + 1:064x}"),
        canonical(document).decode(),
    )
    return text.encode()
