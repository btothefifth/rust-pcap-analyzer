"""Saved Arkime API v7 session rows. No network or path resolution."""

from ipaddress import ip_address


def _get(item, name):
    prefix, dot, tail = name.partition(".")
    nested = item.get(prefix)
    value = item.get(name)
    if dot and isinstance(nested, dict) and tail in nested:
        if name in item and value != nested[tail]:
            raise ValueError("conflicting Arkime fields")
        value = nested[tail]
    if isinstance(value, list) and len(value) == 1:
        return value[0]
    return value


def records(data):
    """Normalize only the fields needed to find a session. Preserve other columns."""
    rows = data["data"] if isinstance(data, dict) else data
    if not isinstance(rows, list):
        raise ValueError("expected an array of sessions")
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("expected a session object")
        item = dict(row)
        for key in (
            "id",
            "node",
            "source.ip",
            "source.port",
            "destination.ip",
            "destination.port",
            "ipProtocol",
            "firstPacket",
            "lastPacket",
            "network.community_id",
            "network.packets",
            "network.bytes",
        ):
            value = _get(row, key)
            if value is not None:
                item[key] = value
        if not isinstance(item.get("id"), str) or not item["id"]:
            raise ValueError("missing Arkime ID")
        for side in ("source", "destination"):
            addr = item[side + ".ip"]
            if not isinstance(addr, str) or "%" in addr:
                raise ValueError("expected IP address")
            item[side + ".ip"] = str(ip_address(addr))
        for name, maximum in (
            ("source.port", 65535),
            ("destination.port", 65535),
            ("ipProtocol", 255),
            ("firstPacket", 2**63 - 1),
            ("lastPacket", 2**63 - 1),
        ):
            n = item[name]
            if isinstance(n, str) and n.isascii() and n.isdecimal():
                n = int(n)
            if type(n) is not int or not 0 <= n <= maximum:
                raise ValueError("invalid Arkime integer")
            item[name] = n
        if item["firstPacket"] > item["lastPacket"]:
            raise ValueError("invalid Arkime interval")
        yield item
