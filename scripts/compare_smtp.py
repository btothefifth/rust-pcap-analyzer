"""Small, offline, synthetic greeting and reply metadata only."""

from scripts.product_fixtures import conversation_packets
from scripts.wire_comparison import Profile


def smtp():
    return conversation_packets(
        [
            (False, b"220 relay.invalid ESMTP\r\n"),
            (True, b"EHLO client.invalid\r\n"),
            (False, b"250-relay.invalid\r\n250 SIZE 1024\r\n"),
        ],
        25,
        close=False,
    )


def smtp_fields(data):
    fields = data["fields"]
    if "command" in fields:
        return {"smtp.req.command": fields["command"]}
    return {"smtp.response.code": int(fields["reply_code"])}


CASES = {"smtp": Profile(smtp, smtp_fields, [4, 5, 6], 3)}
