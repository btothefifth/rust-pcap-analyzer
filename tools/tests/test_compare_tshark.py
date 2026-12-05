"""The tshark comparator's own conversions, without tshark or captures."""

import unittest

from tools.compare_tshark import TSHARK_FIELDS, addressing, epoch_ns, their_addressing


def row(**fields: list[str]) -> dict[str, list[str]]:
    return {field: fields.get(field.replace(".", "_"), []) for field in TSHARK_FIELDS}


V4 = {"ip_src": ["192.0.2.1"], "ip_dst": ["192.0.2.2"]}


class CompareTsharkTests(unittest.TestCase):
    def test_epoch_timestamps_keep_their_sign(self):
        self.assertEqual(epoch_ns("1700000000.000000001"), 1_700_000_000_000_000_001)
        self.assertEqual(epoch_ns("-1.250000000"), -1_250_000_000)
        self.assertEqual(epoch_ns("-0.5"), -500_000_000)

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


if __name__ == "__main__":
    unittest.main()
