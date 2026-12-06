"""The tshark comparator's own conversions, without tshark or captures."""

import collections
import unittest

from tools.compare_tshark import (
    TSHARK_FIELDS,
    addressing,
    depth_field_map,
    epoch_ns,
    parse_fields,
    their_addressing,
    their_opcua_chunks,
    their_s7,
    walk_cip_services,
)


def row(**fields: list[str]) -> dict[str, list[str]]:
    return {field: fields.get(field.replace(".", "_"), []) for field in TSHARK_FIELDS}


V4 = {"ip_src": ["192.0.2.1"], "ip_dst": ["192.0.2.2"]}


class CompareTsharkTests(unittest.TestCase):
    def test_epoch_timestamps_keep_their_sign(self):
        self.assertEqual(epoch_ns("1700000000.000000001"), 1_700_000_000_000_000_001)
        self.assertEqual(epoch_ns("-1.250000000"), -1_250_000_000)
        self.assertEqual(epoch_ns("-0.5"), -500_000_000)

    def test_pcapng_custom_blocks_are_not_numbered_as_packets(self):
        def line(**fields: str) -> str:
            return "\t".join(fields.get(f.replace(".", "_"), "") for f in TSHARK_FIELDS)

        text = "\n".join(
            [
                line(frame_number="1", frame_len="48", frame_cb_pen="32622"),
                line(frame_number="2", frame_len="56", frame_time_epoch="1.5"),
                line(frame_number="3", frame_len="60"),
            ]
        )
        frames = parse_fields(text)
        self.assertEqual(sorted(frames), [1, 2])
        self.assertEqual(frames[1]["frame.len"], ["56"])
        self.assertEqual(frames[2]["frame.time_epoch"], [])

    def test_endpoint_presence_and_transport_are_compared(self):
        packet = {
            "source": {"address": "192.0.2.1", "port": 41000},
            "destination": {"address": "192.0.2.2", "port": 20000},
            "transport": "tcp",
        }
        tcp = row(
            frame_protocols=["eth:ethertype:ip:tcp"],
            tcp_srcport=["41000"],
            tcp_dstport=["20000"],
            **V4,
        )
        udp = row(
            frame_protocols=["eth:ethertype:ip:udp"],
            udp_srcport=["41000"],
            udp_dstport=["20000"],
            **V4,
        )
        self.assertEqual(addressing(packet), their_addressing(tcp))
        self.assertNotEqual(addressing(packet), their_addressing(udp))
        self.assertIsNone(addressing({}))
        self.assertNotEqual(addressing({}), their_addressing(tcp))
        self.assertIsNone(their_addressing(row()))
        # IP without TCP or UDP has no endpoints here, as in the snapshot.
        self.assertIsNone(their_addressing(row(frame_protocols=["eth:ethertype:ip:ospf"], **V4)))

    def test_tunnels_compare_the_innermost_segment(self):
        mixed = row(
            frame_protocols=["eth:ethertype:ip:gre:ipv6:tcp"],
            ip_src=["10.0.0.1"],
            ip_dst=["10.0.0.2"],
            ipv6_src=["2001:db8::1"],
            ipv6_dst=["2001:db8::2"],
            tcp_srcport=["179"],
            tcp_dstport=["40000"],
        )
        self.assertEqual(their_addressing(mixed), ("2001:db8::1", "2001:db8::2", 179, 40000, "tcp"))
        nested = row(
            frame_protocols=["eth:ethertype:ip:gre:eth:ethertype:ip:tcp"],
            ip_src=["10.0.0.1", "192.0.2.1"],
            ip_dst=["10.0.0.2", "192.0.2.2"],
            tcp_srcport=["41000"],
            tcp_dstport=["502"],
        )
        self.assertEqual(their_addressing(nested), ("192.0.2.1", "192.0.2.2", 41000, 502, "tcp"))
        # Two UDP layers: the ports are the occurrence of the layer after the IP.
        esp = row(
            frame_protocols=["eth:ethertype:ip:udp:esp:udp"],
            udp_srcport=["4500", "53000"],
            udp_dstport=["4500", "53"],
            **V4,
        )
        self.assertEqual(their_addressing(esp), ("192.0.2.1", "192.0.2.2", 4500, 4500, "udp"))
        teredo = row(
            frame_protocols=["eth:ethertype:ip:udp:teredo:ipv6:icmpv6"],
            ipv6_src=["2001:db8::1"],
            ipv6_dst=["2001:db8::2"],
            udp_srcport=["55000"],
            udp_dstport=["3544"],
            **V4,
        )
        self.assertIsNone(their_addressing(teredo))
        vxlan_arp = row(
            frame_protocols=["eth:ethertype:ip:udp:vxlan:eth:ethertype:arp"],
            udp_srcport=["55000"],
            udp_dstport=["4789"],
            **V4,
        )
        self.assertIsNone(their_addressing(vxlan_arp))
        geneve_arp = row(
            frame_protocols=["eth:ethertype:ip:udp:geneve:arp"],
            udp_srcport=["55000"],
            udp_dstport=["6081"],
            **V4,
        )
        self.assertIsNone(their_addressing(geneve_arp))

    def test_an_icmp_error_does_not_take_the_quoted_flow(self):
        quoted = row(
            frame_protocols=["eth:ethertype:ip:icmp:ip:udp"],
            ip_src=["203.0.113.1", "192.0.2.10"],
            ip_dst=["192.0.2.10", "198.51.100.53"],
            udp_srcport=["53000"],
            udp_dstport=["53"],
        )
        self.assertIsNone(their_addressing(quoted))

    def test_an_sflow_sample_does_not_replace_the_exporter(self):
        sampled = row(
            frame_protocols=["eth:ethertype:ip:udp:sflow:ip:tcp"],
            ip_src=["10.0.0.1", "192.0.2.1"],
            ip_dst=["10.0.0.2", "192.0.2.2"],
            udp_srcport=["55000"],
            udp_dstport=["6343"],
            tcp_srcport=["41000"],
            tcp_dstport=["443"],
        )
        self.assertEqual(their_addressing(sampled), ("10.0.0.1", "10.0.0.2", 55000, 6343, "udp"))

    def test_walk_cip_services_handles_connected_msp_and_unconnected_send(self):
        out: collections.Counter = collections.Counter()
        walk_cip_services(
            {
                "connected_sequence": 1,
                "message": {
                    "service": 0x0A,
                    "response": False,
                    "services": [
                        {"service": 0x0E, "response": False},
                        {
                            "service": 0x52,
                            "response": False,
                            "unconnected_send": {
                                "embedded_message": {"service": 0x55, "response": False}
                            },
                        },
                    ],
                },
            },
            24,
            out,
        )
        walk_cip_services({"service": 0x54, "response": True}, 25, out)
        self.assertEqual(
            out,
            collections.Counter(
                {(24, 0x0A): 1, (24, 0x0E): 1, (24, 0x52): 1, (24, 0x55): 1, (25, 0xD4): 1}
            ),
        )

    def test_s7_functions_are_not_joined_to_headers_by_position(self):
        # A plain ACK (ROSCTR 2, no parameter) followed by a Job with function 0x04.
        frame = row(
            s7comm_header_rosctr=["2", "1"],
            s7comm_header_pduref=["5", "6"],
            s7comm_param_func=["0x04"],
        )
        self.assertEqual(their_s7(frame), ([(2, 5), (1, 6)], [4]))

    def test_their_opcua_chunks_collapses_duplicate_abort_fields(self):
        abort_row = row(
            opcua_transport_type=["MSG", "MSG", " "],
            opcua_transport_chunk=["A", "A"],
            opcua_transport_scid=["3510954351", "3510954351"],
        )
        self.assertEqual(their_opcua_chunks(abort_row), [("MSG", "A", 3510954351)])
        mixed_row = row(
            opcua_transport_type=["HEL", "OPN"],
            opcua_transport_chunk=["F", "F"],
            opcua_transport_scid=["0"],
        )
        self.assertEqual(their_opcua_chunks(mixed_row), [("HEL", "F", None), ("OPN", "F", 0)])

    def test_depth_field_map_ignores_errors(self):
        self.assertEqual(depth_field_map(None), {})
        self.assertEqual(depth_field_map({"status": "rejected"}), {})
        self.assertEqual(
            depth_field_map({"fields": [{"name": "rosctr", "value": "1"}]}),
            {"rosctr": "1"},
        )


if __name__ == "__main__":
    unittest.main()
