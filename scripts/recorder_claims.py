"""What the rows of a workspace may claim of a pair, held against what was sent.

The words are those of docs/adr/0008-connections-and-claims.md. Two words are never taken for one
another. Where the book allows more than one statement, the reason stands beside it."""

from typing import NamedTuple

from scripts.recorder_rows import asking, relation

VERDICTS = (
    # From here on nothing is wrong.
    *("right", "uncertain", "ambiguous", "lost_on_purpose"),
    *("uncertain_without_a_reason", "wrong_quality", "wrong_time", "wrong_value"),
    *("wrong_partner", "falsely_certain", "missing", "duplicated", "unexpected"),
)
RANK = {name: n for n, name in enumerate(VERDICTS)}
FAULTS = VERDICTS[4:]

# The program proves a pair in two ways: its numbers are used once, or each earlier use has its
# reply. Which one it was says nothing about the pair, so the check takes either.
_PROVEN = {"matching_identifiers_not_causality", "matched_by_order"}
_POSSIBLE = {"candidate_unverified_boundary", "matched_by_order_unverified_boundary"}
_NO_REPLY, _NO_REQUEST = {"response_not_observed"}, {"request_not_observed"}


class Form(NamedTuple):
    """What stands beside a word."""

    association: str
    status: str
    # None if the reason explains the doubt. Then it is one of `_doubts`.
    reasons: set | None


_SURE = Form("verified", "paired", _PROVEN)
_MAYBE = Form("candidate", "paired", _POSSIBLE)
FORMS = dict(
    answered=_SURE,
    rejected=_SURE,
    exception=_SURE,
    candidate=_MAYBE,
    ambiguous=Form("ambiguous", "ambiguous", {"identifier_reuse"}),
    unanswered=Form("none", "unpaired", _NO_REPLY),
    open=Form("none", "unpaired", _NO_REPLY),
    answered_later=Form("none", "unpaired", _NO_REPLY),
    asked_earlier=Form("none", "unpaired", _NO_REQUEST),
    no_request=Form("none", "unpaired", _NO_REQUEST),
    unresolved=Form("none", "unpaired", None),
)
_REPORTED = {"no_request_required"}
# What is said of a message that asks for nothing, by the protocol and the function of DNP3, or the
# cause of IEC 104: the word, the reason, and what the row says of the reply.
_CONFIRMED = "fragment_confirmation_observed_pairing_not_implemented"
_SUPPRESSED = "captured_function_explicitly_suppresses_response"
ALONE = {
    ("dnp3", 0): ("no_response_expected", _CONFIRMED, "accepted"),
    ("dnp3", 6): ("no_response_expected", _SUPPRESSED, None),
    ("dnp3", 130): ("reported", "no_request_required", None),
    ("iec104", 1): ("reported", "no_request_required", None),
    ("iec104", 3): ("reported", "no_request_required", None),
    ("iec104", 10): ("reported", "activation_termination_not_correlated", None),
    ("iec104", 20): ("reported", "interrogation_reply_not_correlated", None),
}


def _doubts(asks):
    """Why a program does not know the other half of a message."""
    half = "response" if asks else "request"
    found = {"transport_discontinuity", "application_fragments_missing", "message_incomplete"}
    # Half of a message whose other packets are lost is one that nobody can read.
    places = "transport_loss", "unreadable_message", "another_flow"
    return found | {f"{half}_not_observed"} | {f"{half}_may_lie_in_{place}" for place in places}


class Lost(NamedTuple):
    """The files that never came on purpose, and the times that they cover, in one order."""

    files: tuple = ()
    periods: tuple = ()

    def between(self, begin, end):
        """Whether something can be missing in this time."""
        return any(first <= end and begin < last for first, last in self.periods)

    def before(self, connection, time):
        """Whether something can be missing of a connection until this time."""
        return self.between(connection.opened, time)

    def whole(self, message):
        return not any(file in self.files for file, _ in message.packets)

    def gone(self, message):
        return all(file in self.files for file, _ in message.packets)


def lost(rows):
    """What a list of files says about those that are missing on purpose."""
    begin, periods, files = 0, [], []
    for row in rows:
        if row["fault"] == "missing":
            files.append(row["file"])
            periods.append((begin, row["until_ns"]))
        begin = row["until_ns"]
    return Lost(tuple(files), tuple(periods))


class Pair(NamedTuple):
    """One message and what the book knows around it."""

    message: object
    connection: object
    lost: Lost
    # Whether the row is about a point that the station refused.
    refused: bool = False
    # What the row of the other half says, if there is one.
    other: dict | None = None
    # The number of the other half's first packet in the session of the row.
    position: int | None = None

    @property
    def partner(self):
        return self.message.partner

    @property
    def there(self):
        return self.partner is not None and self.lost.whole(self.partner)

    @property
    def missing(self):
        """The lost files that can have a reply which comes after this message. Once both sides have
        ended the connection, none comes any more."""
        begin, end = self.message.packets[-1][0], self.connection.ended
        return [n for n in self.lost.files if begin <= n and (end is None or n <= end)]

    @property
    def repeated(self):
        """Whether a request can be a copy of one that has its reply in a lost file. It can, unless
        the other side was seen between that file and the request: what it sent then says how
        far it had got, and that was not so far."""
        opened, heard = self.connection.opened, self.message.heard
        ends = [e for _, e in self.lost.periods if opened < e <= self.message.time]
        return bool(ends) and (heard is None or heard < max(ends))

    @property
    def silence(self):
        """Whether the packets prove that no reply is in the lost files. They do if the other side
        is seen again, and the numbers of its bytes went on, because it sent none in between."""
        side, files = 1 - self.message.side, self.connection.files
        if not (missing := self.missing):
            return True
        quiet = not any(n in files and files[n].sizes[side] for n in missing)
        after = files.keys() - {*self.lost.files}
        return quiet and any(n > missing[-1] and files[n].counts[side] for n in after)


def named(message, row):
    """When the other half was sent that the row names, or None if it names none."""
    time = row["response_time_ns" if asking(message) else "request_time_ns"]
    return None if time is None else int(time)


def _sure(row):
    sure = row["association"] == "verified" and row["framing"] == "verified"
    return sure and row["outcome"] != "candidate"


def _meaning(message, row):
    """The word of the row. A reply that refuses keeps its own word whatever it belongs to, and
    then `association` says how sure the pair is."""
    word = row["outcome"]
    if word in ("rejected", "exception") and not asking(message):
        if row["association"] == "candidate":
            return "candidate"
        if row["association"] == "ambiguous":
            return "ambiguous"
        if row["association"] == "none":
            return "unresolved"
    return word


PAIRS = "answered", "rejected", "exception", "candidate"


def judge(pair, row):
    """The verdict of what a row says of the pair, and the member that makes it a fault."""
    verdict = _judge(pair, row, _meaning(pair.message, row))
    if verdict in FAULTS:
        return verdict, "outcome"
    if row["framing"] not in ("verified", "candidate"):
        return "wrong_value", "framing"
    if field := _inconsistent(pair, row):
        return "wrong_value", field
    return verdict, None


def _judge(pair, row, word):
    message, partner = pair.message, pair.partner
    latest = max(message.time, partner.time if partner else message.time)
    behind = pair.lost.before(pair.connection, latest)
    doubt = "uncertain" if behind else "uncertain_without_a_reason"
    sure, time = _sure(row), named(message, row)
    if row["framing"] != "verified" and not (behind and message.protocol != "dnp3"):
        # A DNP3 frame has a checksum, so nobody needs to have seen the ones before it.
        return "uncertain_without_a_reason"
    if message.ambiguous:
        if word == "ambiguous" or word == "candidate" and time in message.ambiguous:
            # The program can see that one of them is the more likely one.
            return "ambiguous"
        if word != "unresolved":
            return "falsely_certain"
        # The other messages of its group can be missing, also after it.
        return "uncertain" if pair.missing else doubt
    if partner is None and not message.asks:
        return _alone(message, row, word, sure)
    if partner is None:
        return _silent(pair, row, word, sure)
    if not pair.there:
        return "uncertain" if word == "unresolved" else _wrong(word, sure)
    if word in PAIRS:
        if time != partner.time:
            return "falsely_certain" if sure else "wrong_partner"
        return "right" if sure else doubt
    if word in ("answered_later", "asked_earlier"):
        return _apart(pair, row, word, doubt)
    if word == "unresolved":
        # Even after a loss both halves are there, and nothing is missing between them. The least
        # that a row has to say then is that they can belong together.
        halves = sorted((message.time, partner.time))
        return "uncertain" if pair.lost.between(*halves) else "uncertain_without_a_reason"
    if word == "ambiguous":
        return "uncertain_without_a_reason"
    return "falsely_certain"


def _wrong(word, sure):
    """A statement about a message that has no other half in the files."""
    if word in ("unresolved", "ambiguous"):
        return "uncertain_without_a_reason"
    if word in PAIRS and not sure:
        return "wrong_partner"
    return "falsely_certain"


def _alone(message, row, word, sure):
    """It needs no other half, and no loss changes that."""
    if word != ALONE[message.protocol, message.head["function"]][0]:
        return "wrong_value" if word in ("reported", "no_response_expected") else _wrong(word, sure)
    return "right" if row["framing"] == "verified" else "uncertain"


def _silent(pair, row, word, sure):
    """Nobody answered, as the book says. Whether the program can know that follows from which
    files are lost and who sent something in them and after them. A loss is a reason for doubt
    also where the packets prove more, because no rule says that it has to find that proof."""
    if word == "unresolved":
        doubt = pair.missing or pair.repeated
        return "uncertain" if doubt else "uncertain_without_a_reason"
    if word not in ("unanswered", "open") or not pair.silence:
        return _wrong(word, sure)
    if word != ("open" if pair.connection.ended is None else "unanswered"):
        return "wrong_value"
    return "right" if row["framing"] == "verified" else "uncertain"


def _apart(pair, row, word, doubt):
    """The other half was decoded apart, and has a row of its own that has to know this one."""
    part, other = row.get("part"), pair.other
    if part is None or word != ("answered_later" if pair.message.asks else "asked_earlier"):
        return "falsely_certain"
    if int(part["first"]) <= pair.position <= int(part["last"]):
        return "falsely_certain"
    mine = "request_time_ns" if asking(pair.message) else "response_time_ns"
    knows = other and _sure(other) and other[mine] == str(pair.message.time)
    return "right" if knows else doubt


def _refusal(row):
    return "rejected" if relation(row) == "points" else "exception"


def _reply(pair, row):
    """What the row has to say of the reply, if it names one or is one."""
    if asking(pair.message) and named(pair.message, row) is None:
        return None
    reply = pair.partner if asking(pair.message) else pair.message
    refused = pair.refused or bool(reply and reply.refuses)
    return _refusal(row) if refused else "accepted"


def _inconsistent(pair, row):
    """The member that does not fit the others."""
    message, word = pair.message, _meaning(pair.message, row)
    reply = _reply(pair, row)
    if message.partner is None and not message.asks:
        _, reason, reply = ALONE[message.protocol, message.head["function"]]
        form = Form("none", "unpaired", {reason})
    else:
        form = FORMS[word]
    # A row of an exchange is that of the request, whichever of the two it is looked up for.
    of_reply = not asking(message) and row.get("role") != "request"
    refused = reply == _refusal(row)
    certain = form is _SURE
    outcome = "answered" if certain else word
    if row["outcome"] != (_refusal(row) if refused and (certain or of_reply) else outcome):
        return "outcome"
    if row["association"] != form.association:
        return "association"
    if row["pairing_status"] != form.status:
        return "pairing_status"
    reason = row["pairing_reason"]
    if reason not in (_doubts(asking(message)) if form.reasons is None else form.reasons):
        return "pairing_reason"
    if row["reply"] != reply:
        return "reply"
    if form.status != "paired" and named(message, row) is not None:
        return "response_time_ns" if asking(message) else "request_time_ns"
    return None
