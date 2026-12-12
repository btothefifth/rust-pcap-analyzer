"""Cleartext command and control metadata from small synthetic conversations."""

from scripts.product_fixtures import conversation_packets
from scripts.wire_comparison import Profile


def exchange(port, request, reply):
    return conversation_packets([(True, request), (False, reply)], port, False)


def ftp(data):
    f = data["fields"]
    if "reply_code" in f:
        return {"ftp.response.code": int(f["reply_code"])}
    return {"ftp.request.command": f["command"]}


def pop(data):
    f = data["fields"]
    if "response" in f:
        return {"pop.response.indicator": f["response"]}
    return {"pop.request.command": f["command"]}


def imap(data):
    verb = data["fields"]["verb"]
    name = "imap.response.status" if verb == "OK" else "imap.request.command"
    return {name: verb}


def telnet_packets():
    return conversation_packets(
        [
            (False, bytes.fromhex("ff fd 1f")),
            (True, bytes.fromhex("ff fb 1f")),
            (True, bytes.fromhex("fffa1f 0050 0018 fff0")),
            (True, bytes.fromhex("fffa1f 00ffff 00ffff fff0")),
        ],
        23,
        False,
    )


def telnet(data):
    f = data["fields"]
    commands = [int(f["iac_command"])]
    result = {"telnet.cmd": commands, "telnet.subcmd": int(f["option"])}
    if "iac_end" in f:
        commands.append(int(f["iac_end"]))
        result["telnet.naws_subopt.width"] = int(f["window_width"])
        result["telnet.naws_subopt.height"] = int(f["window_height"])
    return result


def pptp_packets():
    return exchange(
        1723,
        bytes.fromhex("0010 0001 1a2b3c4d 0005 0000 1234abcd"),
        bytes.fromhex("0014 0001 1a2b3c4d 0006 0000 1234abcd 0100 0000"),
    )


def pptp(data):
    f = data["fields"]
    result = {
        "pptp.length": int(f["message_length"]),
        "pptp.type": int(f["message_type"]),
        "pptp.control_message_type": int(f["control_type"]),
        "pptp.magic_cookie": int(f["magic_cookie"]),
        "pptp.identifier": int(f["echo_identifier"]),
    }
    if "result_code" in f:
        result["pptp.echo_result"] = int(f["result_code"])
        result["pptp.error"] = int(f["error_code"])
    return result


CASES = {
    "ftp": Profile(lambda: exchange(21, b"SYST\r\n", b"215 system\r\n"), ftp, [4, 5], 2),
    "pop3": Profile(lambda: exchange(110, b"STAT\r\n", b"+OK 3 99\r\n"), pop, [4, 5], 2),
    "imap": Profile(lambda: exchange(143, b"A1 NOOP\r\n", b"A1 OK done\r\n"), imap, [4, 5], 2),
    "telnet": Profile(telnet_packets, telnet, [4, 5, 6, 7], 12),
    "pptp": Profile(pptp_packets, pptp, [4, 5], 12),
}
