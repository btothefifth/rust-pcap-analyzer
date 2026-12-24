"""Compare the packets of one Arkime PCAP with a verified local export of the same sessions."""

from collections import Counter
from fractions import Fraction
from hashlib import sha256
from io import BytesIO

from tools.evidence.containers import Reader

PACKETS = 65536
SHOWN = 20


class Refused(ValueError):
    """The file cannot be compared. The message is the reason."""


def _clock(p):
    if p.ticks is None:
        raise Refused("packet_without_time")
    rate = 2 ** (p.resolution & 127) if p.resolution & 128 else 10**p.resolution
    return Fraction(p.ticks, rate) + p.offset, Fraction(1, rate)


def packets(raw):
    """Content digest, original length, time in seconds and tick of every packet."""
    rows = []
    try:
        for p in Reader(BytesIO(raw)).packets():
            if len(rows) == PACKETS:
                raise Refused("too_many_packets")
            rows.append((sha256(p.data).hexdigest(), p.original_length, *_clock(p)))
    except Refused:
        raise
    except ValueError as error:
        raise Refused("not_a_capture") from error
    if not rows:
        raise Refused("no_packets")
    return rows


def compare(local, external):
    """Both sides as multisets, at the coarser of their two clocks.

    `contained` means that every Arkime packet is here and more are. That is what the PCAP of one
    segment of a split session looks like.
    """
    tick = max(p[3] for side in (local, external) for p in side)
    ours, theirs = (
        Counter((digest, size, time // tick) for digest, size, time, _ in side)
        for side in (local, external)
    )
    result = dict(
        local_packets=len(local),
        arkime_packets=len(external),
        clock_seconds=str(tick),
        unequal=[
            dict(
                packet_sha256=key[0],
                original_length=key[1],
                timestamp_ns=str(int(key[2] * tick * 10**9)),
                local=ours[key],
                arkime=theirs[key],
            )
            for key in sorted(ours.keys() | theirs.keys(), key=lambda k: (k[2], k))
            if ours[key] != theirs[key]
        ][:SHOWN],
    )
    there, here = (theirs - ours).total(), (ours - theirs).total()
    differences = [dict(field="unmatched_packets", external=there, local=here)]
    if there:
        status = "different"
    elif here:
        status = "contained"
    elif {p[:3] for p in local} != {p[:3] for p in external}:
        status = "matched_after_normalization"
    else:
        status = "matched"
    return dict(
        result, status=status, reason=None, differences=differences if there or here else []
    )
