"""The ports where the devices of a network listen, if they are not the usual ones."""

from .common import Problem

USUAL = dict(dnp3=[20000], iec104=[2404], modbus=[502])
MOST = 128  # The programs take no more, all protocols together.


def checked(given):
    """The ports of every protocol, or None if they are the usual ones. A protocol that is not
    named keeps its own."""
    try:
        if given.keys() - USUAL.keys():
            raise ValueError
        ports = {name: sorted(set(given.get(name, own))) for name, own in USUAL.items()}
        every = [port for own in ports.values() for port in own]
        known = all(type(port) is int and 0 < port <= 65535 for port in every)
        # The programs take no port for two protocols.
        if not known or not all(ports.values()) or not len(set(every)) == len(every) <= MOST:
            raise ValueError
    except (AttributeError, TypeError, ValueError):
        raise Problem("invalid_request", "ports", "check_request") from None
    return None if ports == USUAL else ports


def joined(ports, more):
    """With the ports that a recorder names as well."""
    ports = {name: sorted({*own, *more.get(name, [])}) for name, own in ports.items()}
    every = [port for own in ports.values() for port in own]
    if len(set(every)) < len(every):
        # Two recorders, or a person and a recorder, do not agree.
        raise Problem("port_of_two_protocols", "recorder", "correct_ports")
    if len(every) > MOST:
        raise Problem("too_many_ports", "recorder", "correct_ports", limit=MOST)
    return ports


def of(owner):
    """Those of an analysis, a capture under a snapshot, or a session in one."""
    return owner.get("ports") or USUAL


def sound(analysis):
    """Whether somebody else's analysis names its ports as these programs do."""
    if "ports" not in analysis:
        return True
    try:
        return analysis["ports"] is not None and checked(analysis["ports"]) == analysis["ports"]
    except Problem:
        return False


def member(ports):
    """The member of a document, which leaves out the usual ones."""
    return dict(ports=ports) if ports else {}


def without(row):
    """A session as its capture says it."""
    return {name: value for name, value in row.items() if name != "ports"}


def options(ports):
    """The options of the programs."""
    return [
        word
        for name, own in (ports or {}).items()
        for word in (f"--{name}-port", ",".join(map(str, own)))
    ]
