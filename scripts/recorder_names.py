"""Whether the digests and numbers that the program makes name what they stand for.

Nobody outside of the program can say what such a name has to be. But the book says what it stands
for: one message, one point or one pair. So two of these may not have the same name, and none of
them may have two."""

import hashlib
import json
import re

_DIGEST = re.compile("[0-9a-f]{64}")
# How many rows are remembered to find a name that is used twice, in about 100 MB.
REMEMBERED = 1_000_000


class Once:
    """Finds what comes twice. If there is too much for the memory, only a part of the names is
    remembered, and `share` says how large it is. It follows from the name whether it is in it."""

    def __init__(self, most=REMEMBERED):
        self.most, self.limit, self.known = most, 2**64, set()

    @property
    def share(self):
        return self.limit / 2**64

    def again(self, name):
        number = int.from_bytes(hashlib.sha256(name.encode()).digest()[:8], "big")
        if number >= self.limit:
            return False
        if number in self.known:
            return True
        self.known.add(number)
        while len(self.known) > self.most:
            self.limit //= 2
            self.known = {each for each in self.known if each < self.limit}
        return False


def _whole(told):
    """The message that a row speaks of. A row of an exchange is that of the request."""
    whole = told.request if "client" in told.row else None
    return (whole or told.message).number


def _pair(told):
    numbers = {told.message.number, *([told.partner.number] if told.partner else ())}
    return min(numbers)


def _request(told):
    return told.request and told.request.number


def _span(told):
    """A request that reads and writes has the first register of both."""
    return told.request and (told.request.number, told.row["operation"])


def _point(told):
    return told.message.number, told.ordinal


# By the member: what kind of name it is, and what it stands for.
NAMES = dict(
    message=("message", _whole),
    function_reference=("function", _whole),
    request_reference=("half", _request),
    response_reference=("half", lambda told: told.reply and told.reply.number),
    station_reference=("station", _whole),
    unit_reference=("unit", _whole),
    start_reference=("start", _span),
    reference=("point", _point),
    value_reference=("value", _point),
    transaction=("transaction", _pair),
    bundle_sha256=("bundle", _pair),
    pairing_reference=("pairing", _pair),
)
_OF_PAIR = "transaction", "bundle_sha256", "pairing_reference"
_NUMBERS = "flow", "transaction"
# Names that each analysis gives anew.
_WITHIN = "message", "transaction"


def _formed(name, value):
    if name in _NUMBERS:
        return type(value) is int and value >= 0
    if name == "message":
        return isinstance(value, dict)
    return isinstance(value, str) and bool(_DIGEST.fullmatch(value))


def _there(row, name):
    """Whether a name has to be there. Some are only there if something else is."""
    if name in ("request_reference", "response_reference"):
        return row[name.replace("reference", "time_ns")] is not None
    if name in ("address_reference", "start_reference"):
        known = row["address" if name == "address_reference" else "starting_address"]
        # A request in another part has no digest in this one.
        return known is not None and row["address_basis"] != "earlier_request"
    return True


class Names:
    """The names in the rows of one piece."""

    def __init__(self):
        self.names, self.owners = {}, {}

    def _of(self, kind, name, owner):
        """Whether a name stands for nothing else."""
        return self.owners.setdefault((kind, name), owner) == owner

    def _one(self, kind, name, owner):
        """Whether it does, and its owner has no other one."""
        return self._of(kind, name, owner) and self.names.setdefault((kind, owner), name) == name

    def wrong(self, told):
        """The members of a row whose name is not there or has another form, or stands for
        something else as well."""
        row = told.row
        key, part = row["analysis_key"], json.dumps(row.get("part"), sort_keys=True)
        if not self._one("analysis", key, (row["session"], part)):
            yield "analysis_key"
        for name in ("id", "flow", "address_reference", *NAMES):
            if name not in row:
                continue
            value, there = row[name], _there(row, name)
            if not there or not _formed(name, value):
                if there or value is not None:
                    yield name
            elif name == "flow":
                # An analysis is of one session, and that is one flow.
                if self.names.setdefault(("flow", key), value) != value:
                    yield name
            elif name == "address_reference":
                # The first register has the same one as the whole request.
                request = _request(told)
                if request is not None and not self._of("address", value, request):
                    yield name
            elif name in NAMES and not self._stands(name, value, told):
                yield name

    def _stands(self, name, value, told):
        kind, of = NAMES[name]
        owner, key = of(told), told.row["analysis_key"]
        if kind == "half" and "protocol" in told.row:
            # In these rows it is the function of the message. In those of Modbus it is the number
            # that a request and its reply have in common.
            kind = "function"
        if name in _WITHIN:
            value = key, json.dumps(value, sort_keys=True)
        if name in _OF_PAIR and told.message.ambiguous:
            # Nobody knows which ones are a pair. All rows of one message say the same of it.
            alone = "unclear " + kind, told.message.number
            return self.names.setdefault(alone, value) == value
        return owner is None or self._one(kind, value, owner)
