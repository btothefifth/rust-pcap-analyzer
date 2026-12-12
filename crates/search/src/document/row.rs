use super::{Session, SessionKey};
use crate::{bad, name};
use pcap_evidence_core::{hex, json::Json, sealed, Result};
use pcap_evidence_index::receipt::Receipt;

type Times = (Option<i128>, Option<i128>);

pub(super) struct Row {
    pub(super) identity: String,
    pub(super) member: u32,
    key: Option<SessionKey>,
    birth: u32,
    end: String,
    frames: u64,
    packets: u64,
    payload: u64,
    times: Times,
    midstream: bool,
    tcp_closed: Option<bool>,
}

fn timestamp(r: &Receipt<'_>, field: &str) -> Result<Option<i128>> {
    match r.raw(field)? {
        "null" => Ok(None),
        _ => r
            .string(field)?
            .parse()
            .map(Some)
            .map_err(|_| bad("projection_timestamp")),
    }
}

fn number(r: &Receipt<'_>, field: &str) -> Result<u64> {
    r.string(field)?
        .parse()
        .map_err(|_| bad("projection_count"))
}

fn counter(r: &Receipt<'_>, field: &str) -> Result<u64> {
    number(r, &format!("{field}.initiator"))?
        .checked_add(number(r, &format!("{field}.responder"))?)
        .ok_or_else(|| bad("projection_count"))
}

fn member(r: &Receipt<'_>, field: &str) -> Result<u32> {
    r.raw(field)?
        .parse()
        .ok()
        .filter(|&n| n > 0)
        .ok_or_else(|| bad("projection_member"))
}

impl Row {
    pub(super) fn parse(line: &str) -> Result<Self> {
        Self::read(Receipt::parse(line)?)
    }

    fn read(r: Receipt<'_>) -> Result<Self> {
        let identity = r.string("identity")?;
        if !hex::is_digest(&identity) {
            return Err(bad("projection_identity"));
        }
        let (member, birth) = match r.string("schema")?.as_str() {
            "pcap-evidence.session-record.v1" => (0, 0),
            "pcap-evidence.session-segment.v1" => {
                (member(&r, "member")?, member(&r, "birth_member")?)
            }
            "pcap-evidence.session-closure.v1" if r.string("coverage")? == "chain_gap" => {
                return Ok(Self {
                    identity,
                    member: member(&r, "member")?,
                    key: None,
                    birth: 0,
                    end: "chain_gap".into(),
                    frames: 0,
                    packets: 0,
                    payload: 0,
                    times: (None, None),
                    midstream: false,
                    tcp_closed: None,
                });
            }
            _ => return Err(bad("projection_schema")),
        };
        let end = r.string("end.reason")?;
        match end.as_str() {
            "ledger_cut" | "idle_time" | "idle_frames" => {}
            "member_end" | "chain_boundary" if member != 0 => {}
            "capture_end" if member == 0 => {}
            _ => return Err(bad("projection_end")),
        }
        let times = (
            timestamp(&r, "first_timestamp_ns")?,
            timestamp(&r, "last_timestamp_ns")?,
        );
        let frames = number(&r, "frames.count")?;
        let packets = counter(&r, "packets")?;
        if times.0.is_some() != times.1.is_some()
            || times.0 > times.1
            || birth > member
            || frames > packets
            || packets == 0
            || (birth == member && frames != packets)
        {
            return Err(bad("projection_segment"));
        }
        let tcp_closed = if r.raw("tcp")? == "null" {
            None
        } else {
            Some(
                r.raw("tcp.closed")?
                    .parse()
                    .map_err(|_| bad("projection_tcp"))?,
            )
        };
        Ok(Self {
            identity,
            member,
            birth,
            end,
            frames,
            packets,
            payload: counter(&r, "payload_bytes")?,
            times,
            midstream: tcp_closed.is_some() && r.raw("tcp.midstream")? == "true",
            tcp_closed,
            key: Some(SessionKey::parse(r)?),
        })
    }

    pub(super) fn gap(&self) -> bool {
        self.end == "chain_gap"
    }

    pub(super) fn id(&self) -> String {
        name(&sealed::digest(&[
            b"pcap-evidence.search-document.v1\0",
            self.identity.as_bytes(),
            &self.member.to_le_bytes(),
        ]))
    }

    fn header(&self, supplied: Option<Times>) -> Result<String> {
        let local = if self.member == self.birth {
            if supplied.is_some_and(|t| t != self.times) {
                return Err(bad("projection_times"));
            }
            self.times
        } else {
            supplied.unwrap_or_default()
        };
        match (local, self.times) {
            ((None, None), _) => {}
            ((Some(a), Some(b)), (Some(first), Some(last)))
                if self.frames > 0 && first <= a && a <= b && b <= last => {}
            _ => return Err(bad("projection_times")),
        }
        let mut text = Json::object([
            ("document_revision", 1u32.into()),
            ("identity", self.identity.as_str().into()),
            ("member", self.member.into()),
            ("open", (self.end == "member_end").into()),
            ("frame_count", Json::int(self.frames)),
            ("member_first_timestamp_ns", Json::opt_int(local.0)),
            ("member_last_timestamp_ns", Json::opt_int(local.1)),
            ("member_first_timestamp", date(local.0)),
            ("member_last_timestamp", date(local.1)),
            ("first_timestamp", date(self.times.0)),
            ("last_timestamp", date(self.times.1)),
        ])
        .encode();
        // This is the complete object accepted by Receipt::parse above.
        text.pop();
        text.push_str(",\"session\":");
        Ok(text)
    }

    pub(super) fn document(&self, line: &str, supplied: Option<Times>) -> Result<String> {
        let mut text = self.header(supplied)?;
        text.push_str(line);
        text.push('}');
        Ok(text)
    }

    pub(super) fn from_document(text: &str) -> Result<Self> {
        let d = Receipt::parse(text)?;
        let line = d.raw("session")?;
        let times = (
            timestamp(&d, "member_first_timestamp_ns")?,
            timestamp(&d, "member_last_timestamp_ns")?,
        );
        let row = Self::read(d.into_object("session")?)?;
        let header = row.header(Some(times))?;
        if text.strip_prefix(&header).and_then(|s| s.strip_suffix('}')) != Some(line) {
            return Err(bad("projection_document"));
        }
        Ok(row)
    }
}

pub(super) fn summarize_group(rows: &[Row]) -> Result<Session> {
    let first = &rows[0];
    let mut summary = Session {
        identity: first.identity.clone(),
        key: first.key.clone().ok_or_else(|| bad("projection_closure"))?,
        members: Vec::new(),
        open: true,
        frame_count: 0,
        payload_bytes: 0,
        first_timestamp_ns: None,
        last_timestamp_ns: None,
        end_reason: String::new(),
        midstream: first.midstream,
        tcp_closed: first.tcp_closed,
    };
    for row in rows {
        if !summary.open {
            return Err(bad("projection_closure"));
        }
        summary.open = row.end == "member_end";
        summary.end_reason.clone_from(&row.end);
        if row.gap() {
            continue;
        }
        // Only frames.count is local. The latest counters and times already
        // include all prior members, even on a zero-frame terminal segment.
        if row.key != first.key
            || row.birth != first.member
            || summary.frame_count.checked_add(row.frames) != Some(row.packets)
            || summary.payload_bytes > row.payload
        {
            return Err(bad("projection_history"));
        }
        if row.frames > 0 {
            summary.members.push(row.member);
        }
        summary.frame_count = row.packets;
        summary.payload_bytes = row.payload;
        (summary.first_timestamp_ns, summary.last_timestamp_ns) = row.times;
        summary.tcp_closed = row.tcp_closed;
    }
    Ok(summary)
}

/// The date_nanos field spans 1970 through April 2262. Keep the exact
/// signed decimal in the original row even outside that range. Never hand
/// integer nanoseconds to a date parser whose default unit is milliseconds.
fn date(timestamp: Option<i128>) -> Json {
    let Some(ns) = timestamp.filter(|&t| (0..=i128::from(i64::MAX)).contains(&t)) else {
        return Json::Null;
    };
    let seconds = ns / 1_000_000_000;
    let mut days = seconds / 86_400;
    let leap = |y| y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let mut year = 1970;
    while days >= 365 + i128::from(leap(year)) {
        days -= 365 + i128::from(leap(year));
        year += 1;
    }
    let mut month = 1;
    for n in [
        31,
        28 + i128::from(leap(year)),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ] {
        if days < n {
            break;
        }
        days -= n;
        month += 1;
    }
    Json::string(format!(
        "{year}-{month:02}-{:02}T{:02}:{:02}:{:02}.{:09}Z",
        days + 1,
        seconds / 3600 % 24,
        seconds / 60 % 60,
        seconds % 60,
        ns % 1_000_000_000
    ))
}

#[test]
fn nanosecond_dates_preserve_leap_days_and_both_limits() {
    assert_eq!(
        date(Some(0)),
        Json::string("1970-01-01T00:00:00.000000000Z")
    );
    assert_eq!(
        date(Some(951_782_400_000_000_123)),
        Json::string("2000-02-29T00:00:00.000000123Z")
    );
    assert_eq!(
        date(Some(i128::from(i64::MAX))),
        Json::string("2262-04-11T23:47:16.854775807Z")
    );
    for value in [None, Some(-1), Some(i128::from(i64::MAX) + 1)] {
        assert_eq!(date(value), Json::Null);
    }
}
