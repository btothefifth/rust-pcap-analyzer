//! What a capture shows of a reply that it does not have: a packet without data, or a message whose
//! length goes on over others, can say that there was one. The whole and its parts say the same.
use crate::parts::{answer, request, Link, Run};
use pcap_evidence_testkit::{dnp3::link_frame, modbus::adu};
use std::collections::BTreeMap;

const FIN: u8 = 0x11;
const RST: u8 = 4;
const ACK: u8 = 0x10;

/// What became of each request, by the number of the packet that has it, which is also its time.
type Outcomes = BTreeMap<u64, String>;

fn outcomes(run: &Run, size: Option<u64>) -> Outcomes {
    let parts = size.map_or(vec![None], |size| {
        let parts = run.parts(size, 1 << 20);
        assert!(parts.len() > 1);
        parts.into_iter().map(Some).collect()
    });
    let mut found = Outcomes::new();
    for part in parts {
        let [_, rows] = run.rows(part);
        let projection = rows.at("projection");
        let points = projection.array_at("points").iter();
        for row in points.chain(projection.array_at("exchanges")) {
            if row.str_at("role") == "request" {
                // A part whose neighbor has the reply has other words for it.
                let outcome = match row.str_at("outcome") {
                    "answered_later" => "answered",
                    "ambiguous" => "unresolved",
                    outcome => outcome,
                };
                let outcome = outcome.to_owned();
                found.insert(row.dec_at("request_time_ns"), outcome);
            }
        }
    }
    found
}

/// What became of the `N` requests of `ask`, which come after quiet polls. `tell` is what the
/// capture has after them and so many polls more.
fn asked<const N: usize>(
    port: u16,
    poll: impl Fn(&mut Link, u16),
    ask: impl Fn(&mut Link),
    more: u16,
    tell: impl Fn(&mut Link),
) -> [String; N] {
    let mut link = Link::to(port);
    (0..12).for_each(|n| poll(&mut link, n));
    ask(&mut link);
    (12..12 + more).for_each(|n| poll(&mut link, n));
    tell(&mut link);
    let run = Run::new(&link.source.bytes());
    let of = |size| -> [String; N] {
        let all = outcomes(&run, size).into_values();
        let found: Vec<_> = all.skip(12).take(N).collect();
        found.try_into().unwrap()
    };
    let whole = of(None);
    assert_eq!(of(Some(9)), whole, "{more} more, in parts");
    whole
}

/// The same at once and long after the requests, where another part has the end.
fn modbus<const N: usize>(ask: impl Fn(&mut Link), tell: impl Fn(&mut Link)) -> [String; N] {
    let of = |more| asked(502, |link, n| link.poll(n, n), &ask, more, &tell);
    let found = of(0);
    assert_eq!(of(25), found);
    found
}

/// The device answers with 13 bytes, which the capture lacks, and says so in a packet without
/// data. The client says nothing more.
#[test]
fn an_empty_packet_after_a_missing_reply_shows_it() {
    type End = fn(&mut Link);
    let ends: [(&str, End, &str, &str); 9] = [
        ("nothing", |_| {}, "open", "unresolved"),
        (
            "a FIN",
            |link| link.packet(1, FIN, &[]),
            "open",
            "unresolved",
        ),
        (
            "a reset",
            |link| link.packet(1, RST, &[]),
            "unanswered",
            "unresolved",
        ),
        (
            "a reset with ACK",
            |link| link.packet(1, RST | ACK, &[]),
            "unanswered",
            "unresolved",
        ),
        (
            "a FIN and its ACK",
            |link| {
                link.packet(1, FIN, &[]);
                link.sequence[1] += 1;
                link.packet(0, FIN, &[]);
                link.sequence[0] += 1;
                link.packet(1, ACK, &[]);
            },
            "unanswered",
            "unresolved",
        ),
        // It asks whether the client is still there, or whether it has room again.
        (
            "a number before the end",
            |link| {
                link.sequence[1] -= 1;
                link.packet(1, ACK, &[]);
                link.sequence[1] += 1;
            },
            "open",
            "unresolved",
        ),
        (
            "a byte before the end",
            |link| {
                link.sequence[1] -= 1;
                link.packet(1, ACK, &[0]);
                link.sequence[1] += 1;
            },
            "open",
            "unresolved",
        ),
        // A receiver can ignore them, and nobody follows the connection after them.
        (
            "an old reset",
            |link| {
                link.sequence[1] -= 5;
                link.packet(1, RST, &[]);
            },
            "unresolved",
            "unresolved",
        ),
        (
            "a reset with zero",
            |link| {
                link.sequence[1] = 0;
                link.packet(1, RST, &[]);
            },
            "unresolved",
            "unresolved",
        ),
    ];
    for (name, end, silent, lost) in ends {
        for (gone, expected) in [(0, silent), (13, lost)] {
            let ask = |link: &mut Link| {
                link.send(0, &request(900, 900), &[], &[]);
                link.packet(1, ACK, &[]);
            };
            let [found] = modbus(ask, |link| {
                if gone > 0 {
                    link.sequence[1] += gone;
                    link.packet(1, ACK, &[]);
                }
                end(link);
            });
            assert_eq!(found, expected, "{name}, {gone} bytes lost");
        }
    }
}

/// The client is the one that shows it, when it closes the connection or breaks it off.
#[test]
fn the_last_packet_of_a_client_shows_a_missing_reply() {
    for (name, flags, silent) in [("FIN", FIN, "open"), ("reset", RST | ACK, "unanswered")] {
        for (gone, expected) in [(0, silent), (13, "unresolved")] {
            let ask = |link: &mut Link| link.send(0, &request(900, 900), &[], &[]);
            let [found] = modbus(ask, |link| {
                link.sequence[1] += gone;
                link.packet(0, flags, &[]);
            });
            assert_eq!(found, expected, "{name}, {gone} bytes lost");
        }
    }
}

/// A Modbus message whose length says so many bytes more.
fn longer(mut bytes: Vec<u8>, by: usize) -> Vec<u8> {
    bytes[5] += by as u8;
    bytes
}

/// The reply to one request has a wrong length, so the reply to the next one lies in it.
#[test]
fn a_reply_with_a_wrong_length_hides_the_next_one() {
    let next = answer(71, 71);
    let ask = |link: &mut Link| {
        link.send(0, &request(70, 70), &[], &[]);
        link.send(0, &request(71, 71), &[], &[]);
    };
    // It ends where the next one does, or somewhere in it, or after all that there is.
    for by in [next.len(), 9, 90] {
        let found = modbus(ask, |link| {
            link.send(
                1,
                &[longer(answer(70, 70), by), next.clone()].concat(),
                &[],
                &[],
            );
        });
        assert_eq!(found, ["unresolved", "unresolved"], "{by}");
    }
    // The two come in packets of their own.
    let found = modbus(ask, |link| {
        link.send(1, &longer(answer(70, 70), next.len()), &[], &[]);
        link.send(1, &next, &[], &[]);
    });
    assert_eq!(found, ["unresolved", "unresolved"]);
    // Nothing is wrong with these, and the second one never comes.
    let found = modbus(ask, |link| {
        link.send(1, &answer(70, 70), &[], &[]);
    });
    assert_eq!(found, ["answered", "open"]);
}

/// The message with the wrong length goes on over several exchanges. The first of its packets says
/// nothing of what the last one had got.
#[test]
fn what_lies_in_a_long_message_is_not_known() {
    let polls = |link: &mut Link, of: std::ops::Range<u16>| {
        for n in of {
            link.send(0, &request(n, n), &[], &[]);
            link.send(1, &answer(n, n), &[], &[]);
        }
    };
    // The reply to 70 covers those to 71 and 72, and 73 comes after it.
    let mut link = Link::new();
    link.send(0, &request(70, 70), &[], &[]);
    link.send(1, &longer(answer(70, 70), 26), &[], &[]);
    polls(&mut link, 71..73);
    link.send(0, &request(73, 73), &[], &[]);
    let found = outcomes(&Run::new(&link.source.bytes()), None).into_values();
    let unknown = "unresolved";
    assert_eq!(
        found.collect::<Vec<_>>(),
        [unknown, unknown, unknown, "open"]
    );
    // The request 70 covers 71, so the reply to that seems to have none.
    let mut link = Link::new();
    link.send(0, &longer(request(70, 70), 12), &[], &[]);
    link.send(1, &answer(70, 70), &[], &[]);
    polls(&mut link, 71..72);
    let [_, rows] = Run::new(&link.source.bytes()).rows(None);
    let rows = rows.at("projection").array_at("exchanges").iter();
    let replies = rows.filter(|row| row.str_at("role") == "response");
    let last = replies.last().unwrap();
    assert_eq!(last.str_at("outcome"), unknown);
}

/// Nothing in a part can be read after a damaged request, and its neighbor reads on. Then the reply to
/// a request that only the neighbor knows does not belong to an older one with the same number.
#[test]
fn a_reply_after_a_damaged_request_stands_in_one_part() {
    let mut link = Link::new();
    for n in 0..40 {
        let mut bytes = request(n % 3, n);
        bytes[2] = u8::from(n == 14);
        link.send(0, &bytes, &[], &[]);
        link.send(1, &answer(n % 3, n), &[], &[]);
    }
    let run = Run::new(&link.source.bytes());
    for size in 15..25 {
        let mut replies = Vec::new();
        for part in run.parts(size, 1 << 20) {
            let [_, rows] = run.rows(Some(part));
            let rows = rows.at("projection").array_at("exchanges").iter();
            let times = rows.map(|row| row.at("response_time_ns").clone());
            replies.extend(times.filter_map(|time| time.as_dec()));
        }
        replies.sort_unstable();
        let all = replies.len();
        replies.dedup();
        assert_eq!(replies.len(), all, "in parts of {size}");
        assert_eq!(all, 40, "in parts of {size}");
    }
}

/// Nobody can say what the length of an unknown function should be. Only whole messages in it do.
#[test]
fn an_unknown_function_hides_only_whole_messages() {
    let next = answer(71, 71);
    for (rest, second) in [(vec![7; 20], "open"), (next, "unresolved")] {
        let ask = |link: &mut Link| {
            link.send(0, &adu(70, 1, &[0x65, 1, 2]), &[], &[]);
            link.send(0, &request(71, 71), &[], &[]);
        };
        let [_, found] = modbus(ask, |link| {
            link.send(1, &adu(70, 1, &[&[0x65, 9][..], &rest].concat()), &[], &[]);
        });
        assert_eq!(found, second);
    }
}

/// An exception without its code is a reply, but nobody knows what it says.
#[test]
fn a_reply_that_nobody_can_read_is_not_called_accepted() {
    let mut link = Link::new();
    link.poll(1, 1);
    link.send(0, &request(2, 2), &[], &[]);
    link.send(1, &adu(2, 1, &[0x83]), &[], &[]);
    let [_, rows] = Run::new(&link.source.bytes()).rows(None);
    let rows = rows.at("projection").array_at("exchanges").iter();
    let replies = rows.filter(|row| row.str_at("role") == "response");
    let mut replies = replies.map(|row| ["outcome", "reply"].map(|key| row.str_at(key)));
    assert_eq!(replies.next(), Some(["unresolved", "unclear"]));
}

/// The same for DNP3, whose check sums show a wrong length.
#[test]
fn a_dnp3_frame_with_a_wrong_length_hides_the_next_one() {
    let read =
        |station: u16, n: u8| link_frame(0xc4, station, 1, &[0xc0, 0xc0 | (n % 16), 1, 60, 2, 6]);
    let value = |station: u16, n: u8, more: usize| {
        let user = [0xc0, 0xc0 | (n % 16), 129, 0, 0, 30, 2, 0, 0, 0, 1, 7, 0];
        let whole = link_frame(0x44, 1, station, &user);
        let header = link_frame(0x44, 1, station, &[&user[..], &vec![0; more]].concat());
        [&header[..10], &whole[10..]].concat()
    };
    for (more, expected) in [
        (0, ["answered", "answered"]),
        (25, ["unresolved", "unresolved"]),
    ] {
        let found = asked(
            20000,
            |link, n| {
                link.send(0, &read(10, n as u8), &[], &[]);
                link.send(1, &value(10, n as u8, 0), &[], &[]);
                link.packet(0, ACK, &[]);
            },
            |link| {
                link.send(0, &read(10, 12), &[], &[]);
                link.send(0, &read(11, 12), &[], &[]);
            },
            0,
            |link| {
                let both = [value(10, 12, more), value(11, 12, 0)].concat();
                link.send(1, &both, &[], &[]);
            },
        );
        assert_eq!(found, expected, "{more}");
    }
}

/// The same for IEC 104. The type of a message says how long it is.
#[test]
fn an_iec_104_message_with_a_wrong_length_hides_the_next_one() {
    let numbered = |n: u16| (2 * n).to_le_bytes();
    let command = |link: &Link, side: usize, object: u8, more: u8| {
        let count = |side: usize| {
            let from = [101, 501][side];
            numbered(((link.sequence[side] - from) / 16) as u16)
        };
        let start = [&[0x68, 14 + more][..], &count(side), &count(1 - side)].concat();
        let cause = [6, 7][side];
        [&start[..], &[45, 1, cause, 0, 9, 0, object, 0, 0, 1]].concat()
    };
    for (more, expected) in [
        (0, ["answered", "answered"]),
        (16, ["unresolved", "unresolved"]),
    ] {
        let found = asked(
            2404,
            |link, _| {
                for side in [0, 1] {
                    let bytes = command(link, side, 5, 0);
                    link.send(side, &bytes, &[], &[]);
                }
                link.packet(0, ACK, &[]);
            },
            |link| {
                for object in [5, 6] {
                    let bytes = command(link, 0, object, 0);
                    link.send(0, &bytes, &[], &[]);
                }
            },
            0,
            |link| {
                for (object, more) in [(5, more), (6, 0)] {
                    let bytes = command(link, 1, object, more);
                    link.send(1, &bytes, &[], &[]);
                }
            },
        );
        assert_eq!(found, expected, "{more}");
    }
}
