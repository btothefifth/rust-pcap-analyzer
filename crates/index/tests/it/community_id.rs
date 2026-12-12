//! Community ID v1 against the published specification's vectors.
use pcap_evidence_index::community_id::{community_id, Ports};
use std::net::IpAddr;

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

#[test]
fn every_published_vector_matches() {
    let t = |s, d, sp, dp| (ip(s), ip(d), 6, Ports::Transport(sp, dp));
    let icmp = |s, d, kind, code| (ip(s), ip(d), 1, Ports::Icmp { kind, code });
    let icmp6 = |s, d, kind, code| (ip(s), ip(d), 58, Ports::Icmp { kind, code });
    let cases = [
        (
            0,
            t("128.232.110.120", "66.35.250.204", 34855, 80),
            "1:LQU9qZlK+B5F3KDmev6m5PMibrg=",
        ),
        (
            1,
            t("128.232.110.120", "66.35.250.204", 34855, 80),
            "1:3V71V58M3Ksw/yuFALMcW0LAHvc=",
        ),
        (
            0,
            t("10.0.0.1", "10.0.0.2", 10, 11569),
            "1:SXBGMX1lBOwhhoDrZynfROxnhnM=",
        ),
        (
            0,
            t("1.2.3.4", "5.6.7.8", 1122, 3344),
            "1:wCb3OG7yAFWelaUydu0D+125CLM=",
        ),
        (
            0,
            (
                ip("192.168.1.52"),
                ip("8.8.8.8"),
                17,
                Ports::Transport(54585, 53),
            ),
            "1:d/FP5EW3wiY1vCndhwleRRKHowQ=",
        ),
        (
            1,
            (
                ip("192.168.1.52"),
                ip("8.8.8.8"),
                17,
                Ports::Transport(54585, 53),
            ),
            "1:Q9We8WO3piVF8yEQBNJF4uiSVrI=",
        ),
        (
            0,
            icmp("192.168.0.89", "192.168.0.1", 8, 0),
            "1:X0snYXpgwiv9TZtqg64sgzUn6Dk=",
        ),
        (
            0,
            icmp("192.168.0.1", "192.168.0.89", 0, 8),
            "1:X0snYXpgwiv9TZtqg64sgzUn6Dk=",
        ),
        (
            1,
            icmp("192.168.0.89", "192.168.0.1", 8, 0),
            "1:03g6IloqVBdcZlPyX8r0hgoE7kA=",
        ),
        (
            0,
            icmp("10.0.0.1", "10.0.0.2", 11, 0),
            "1:YHxtAirCG//0OzkcVAukqKQN9xM=",
        ),
        (
            0,
            t(
                "2001:470:e5bf:dead:4957:2174:e82c:4887",
                "2607:f8b0:400c:c03::1a",
                63943,
                25,
            ),
            "1:/qFaeAR+gFe1KYjMzVDsMv+wgU4=",
        ),
        (
            1,
            t(
                "2001:470:e5bf:dead:4957:2174:e82c:4887",
                "2607:f8b0:400c:c03::1a",
                63943,
                25,
            ),
            "1:eJYTW6AOzFLlSUoESovMjnu7rMw=",
        ),
        (
            0,
            icmp6(
                "fe80::200:86ff:fe05:80da",
                "fe80::260:97ff:fe07:69ea",
                135,
                0,
            ),
            "1:dGHyGvjMfljg6Bppwm3bg0LO8TY=",
        ),
        (
            0,
            icmp6(
                "3ffe:501:1800:2345::2",
                "3ffe:507:0:1:200:86ff:fe05:80da",
                3,
                0,
            ),
            "1:2ObVBgIn28oZvibYZhZMBgh7WdQ=",
        ),
        (
            0,
            (
                ip("192.168.170.8"),
                ip("192.168.170.56"),
                132,
                Ports::Transport(7, 7),
            ),
            "1:MP2EtRCAUIZvTw6MxJHLV7N7JDs=",
        ),
        (
            0,
            (
                ip("192.168.170.8"),
                ip("192.168.170.56"),
                132,
                Ports::Transport(7, 80),
            ),
            "1:jQgCxbku+pNGw8WPbEc/TS/uTpQ=",
        ),
        (
            0,
            (ip("10.1.12.1"), ip("10.1.12.2"), 46, Ports::None),
            "1:KHlLkgoJW7ifUTyTSgyVfkFHzKw=",
        ),
        (
            0,
            (ip("10.1.24.4"), ip("10.1.12.1"), 46, Ports::None),
            "1:/nQI4Rh/TtY3mf0R2gJFBkVlgS4=",
        ),
        (
            1,
            (ip("10.1.24.4"), ip("10.1.12.1"), 46, Ports::None),
            "1:BK3BVW3U2eemuwVQVN3zd/GULno=",
        ),
    ];
    for (seed, (source, destination, protocol, ports), expected) in cases {
        assert_eq!(
            community_id(seed, source, destination, protocol, ports),
            expected,
            "{source} -> {destination} protocol {protocol} seed {seed}"
        );
        // Every two-way flow hashes the same from either end.
        if let Ports::Transport(sp, dp) = ports {
            assert_eq!(
                community_id(
                    seed,
                    destination,
                    source,
                    protocol,
                    Ports::Transport(dp, sp)
                ),
                expected
            );
        }
    }
}
