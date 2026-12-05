"""The tshark comparator's own conversions, without tshark or captures."""

import unittest

from tools.compare_tshark import TSHARK_FIELDS, addressing, epoch_ns, their_addressing


def row(**fields: list[str]) -> dict[str, list[str]]:
    return {field: fields.get(field.replace(".", "_"), []) for field in TSHARK_FIELDS}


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
            ip_src=["192.0.2.1"], ip_dst=["192.0.2.2"], tcp_srcport=["41000"], tcp_dstport=["20000"]
        )
        udp = row(
            ip_src=["192.0.2.1"], ip_dst=["192.0.2.2"], udp_srcport=["41000"], udp_dstport=["20000"]
        )
        self.assertEqual(addressing(packet), their_addressing(tcp))
        self.assertNotEqual(addressing(packet), their_addressing(udp))
        self.assertIsNone(addressing({}))
        self.assertNotEqual(addressing({}), their_addressing(tcp))
        self.assertIsNone(their_addressing(row()))

    def test_tunnels_compare_the_innermost_addresses(self):
        tunnel = row(ip_src=["10.0.0.1", "192.0.2.1"], ip_dst=["10.0.0.2", "192.0.2.2"])
        self.assertEqual(their_addressing(tunnel), ("192.0.2.1", "192.0.2.2", None, None, None))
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
        teredo = row(
            frame_protocols=["eth:ethertype:ip:udp:teredo:ipv6:icmpv6"],
            ip_src=["192.0.2.1"],
            ip_dst=["192.0.2.2"],
            ipv6_src=["2001:db8::1"],
            ipv6_dst=["2001:db8::2"],
            udp_srcport=["55000"],
            udp_dstport=["3544"],
        )
        self.assertEqual(their_addressing(teredo), ("2001:db8::1", "2001:db8::2", None, None, None))


if __name__ == "__main__":
    unittest.main()
