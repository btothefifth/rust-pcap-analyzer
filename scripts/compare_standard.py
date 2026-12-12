from scripts.fixture_builder import dnp3_frame
from scripts.product_fixtures import conversation_packets, packet
from scripts.wire_comparison import Profile


def dns():
    question = bytes.fromhex("01 61 00 0001 0001")
    query = bytes.fromhex("1234 0100 0001 0000 0000 0000") + question
    reply = (
        bytes.fromhex("1234 8180 0001 0002 0000 0000")
        + question
        + bytes.fromhex(
            "c00c 0005 0001 0000001e 0004 0162 c00c c01f 0001 0001 0000003c 0004 c0000207"
        )
    )
    return [packet(query, "udp", dst_port=53), packet(reply, "udp", dst_port=53, reverse=True)]


def http():
    return conversation_packets(
        [
            (True, b"GET /index HTTP/1.1\r\nHost: example.test\r\n\r\n"),
            (False, b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 3\r\n\r\nabc"),
        ],
        80,
        False,
    )


def tls():
    extensions = (
        bytes.fromhex("0000 0011 000f 00 000c")
        + b"example.test"
        + bytes.fromhex(
            "0010 0005 0003 02 6832 002b 0005 04 0304 0303 "
            "000a 0006 0004 001d 0017 000d 0006 0004 0403 0804"
        )
    )
    body = (
        bytes.fromhex("0303")
        + bytes(range(32))
        + bytes.fromhex("00 0004 1301 c02f 0100")
        + len(extensions).to_bytes(2, "big")
        + extensions
    )
    handshake = b"\1" + len(body).to_bytes(3, "big") + body
    return conversation_packets(
        [(True, b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake)], 443, False
    )


def modbus():
    return conversation_packets(
        [
            (True, bytes.fromhex("0141 0000 0006 01 03 0023 0002")),
            (False, bytes.fromhex("0141 0000 0007 01 03 04 1234 5678")),
        ],
        502,
        False,
    )


def iec104():
    return conversation_packets(
        [(True, bytes.fromhex("680407000000")), (False, bytes.fromhex("68040b000000"))], 2404, False
    )


def dnp3():
    msg = dnp3_frame(bytes.fromhex("c0c001"), source=2, destination=1, control=0xC4)
    return conversation_packets([(True, msg)], 20000, False)


def dns_fields(d):
    (question,) = d["questions"]
    fields = {
        "dns.id": d["id"],
        "dns.flags.response": str(d["response"]),
        "dns.count.queries": d["qdcount"],
        "dns.count.answers": d["ancount"],
        "dns.qry.name": question["name"],
        "dns.qry.type": question["type"],
    }
    if d["response"]:
        cname, address = d["records"]
        fields.update(
            {
                "dns.resp.ttl": [r["ttl"] for r in d["records"]],
                "dns.cname": cname["value"]["name"],
                "dns.a": address["value"]["address"],
            }
        )
    return fields


def http_fields(d):
    start = d["start_line"]
    headers = {h["name"]: h["value"]["text"] for h in d["headers"]}
    if d["response"]:
        return {
            "http.response.code": int(start["status"]),
            "http.content_length": int(headers["content-length"]),
        }
    return {
        "http.request.method": start["method"],
        "http.request.uri": start["target"],
        "http.host": headers["host"],
        "http.request.version": start["version"],
    }


def tls_fields(d):
    if "record_type" in d:
        return None
    (host,) = d["sni"]
    (protocol,) = d["alpn"]
    return {
        "tls.handshake.version": d["legacy_version"],
        "tls.handshake.ciphersuite": d["cipher_suites"],
        "tls.handshake.extensions_server_name": host["text"],
        "tls.handshake.extensions_alpn_str": protocol["text"],
        "tls.handshake.extensions.supported_version": d["supported_versions"],
        "tls.handshake.extensions_supported_group": d["supported_groups"],
        "tls.handshake.sig_hash_alg": d["signature_algorithms"],
    }


def modbus_fields(d):
    row = {
        "mbtcp.trans_id": int(d["transaction_id"]),
        "mbtcp.unit_id": int(d["unit"]),
        "modbus.func_code": int(d["function"]),
    }
    (interpretation,) = d["semantic_subset"]["interpretations"]
    fields = [f for r in interpretation["records"] for f in r["fields"]]
    if d["role"] == "request":
        values = {f["name"]: int(f["value"]) for f in fields}
        row["modbus.reference_num"] = values["starting_address_zero_based"]
        row["modbus.word_cnt"] = values["quantity"]
    else:
        row["modbus.regval_uint16"] = [
            int(f["value"]) for f in fields if f["name"] == "register_u16"
        ]
    return row


def dnp_fields(d):
    if d["layer"] != "link":
        return None
    return {"dnp3.src": d["source"], "dnp3.dst": d["destination"], "dnp3.ctl": d["control"]}


def iec_fields(d):
    return {
        "iec60870_104.utype": d["u_function"] >> 2,
        "iec60870_104.type": {"I": 0, "S": 1, "U": 3}[d["format"]],
    }


CASES = {
    "dns": Profile(dns, dns_fields, [1, 2], 15),
    "http1": Profile(http, http_fields, [4, 5], 6),
    "tls": Profile(tls, tls_fields, [4], 7),
    "modbus": Profile(modbus, modbus_fields, [4, 5], 9),
    "dnp3": Profile(dnp3, dnp_fields, [4], 3),
    "iec104": Profile(iec104, iec_fields, [4, 5], 4),
}
