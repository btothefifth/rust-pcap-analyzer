use crate::{
    bad,
    codec::{Decoder, Encoder},
    Error, Result,
};
use pcap_evidence_core::{
    sha256,
    tcp::ownership::Control,
    tunnel::{TunnelEndpoints, TunnelHop, TunnelPath},
    wire::Endpoint,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const MODULUS: i64 = 1i64 << 32;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EpochPolicy {
    StrictAlternatives,
    NearestFrontier,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Config {
    pub max_source_bytes: u64,
    pub max_disk_bytes: u64,
    pub max_records: u64,
    pub max_record_bytes: usize,
    pub hot_tuples: usize,
    pub max_generations: usize,
    pub max_witnesses: usize,
    pub max_epoch_candidates: usize,
    pub sequence_horizon: i64,
    pub epoch_policy: EpochPolicy,
    pub sort_entries: usize,
    pub merge_fan_in: usize,
    pub max_query_bytes: usize,
    pub max_query_intervals: usize,
    pub max_query_work: u64,
}
/// One gibibyte, the largest byte budget any history default grants (AD-9).
pub const GIB: u64 = 1024 * 1024 * 1024;
impl Default for Config {
    fn default() -> Self {
        Self {
            max_source_bytes: GIB,
            max_disk_bytes: GIB,
            max_records: 20_000_000_000,
            max_record_bytes: 2 * 1024 * 1024,
            hot_tuples: 64,
            max_generations: 128,
            max_witnesses: 2048,
            max_epoch_candidates: 16,
            sequence_horizon: 16 * 1024 * 1024,
            epoch_policy: EpochPolicy::StrictAlternatives,
            sort_entries: 32768,
            merge_fan_in: 16,
            max_query_bytes: 65536,
            max_query_intervals: 4096,
            max_query_work: 128 * 1024 * 1024,
        }
    }
}
impl Config {
    pub fn validate(&self) -> Result<()> {
        if usize::BITS < 64
            || self.max_source_bytes == 0
            || self.max_source_bytes > u64::MAX / 8
            || self.max_disk_bytes < 1024
            || self.max_records == 0
            || self.max_records > u64::MAX / 2
            || !(4096..=16 * 1024 * 1024).contains(&self.max_record_bytes)
            || !(1..=4096).contains(&self.hot_tuples)
            || !(1..=4096).contains(&self.max_generations)
            || !(1..=4096).contains(&self.max_witnesses)
            || !(1..=64).contains(&self.max_epoch_candidates)
            || !(1..(1i64 << 31)).contains(&self.sequence_horizon)
            || !(2..=1_000_000).contains(&self.sort_entries)
            || !(2..=64).contains(&self.merge_fan_in)
            || !(1..=1024 * 1024).contains(&self.max_query_bytes)
            || !(1..=65536).contains(&self.max_query_intervals)
            || self.max_query_work == 0
        {
            return Err(bad("history_config", "invalid or excessive resource limit"));
        }
        Ok(())
    }
    fn encode(&self, e: &mut Encoder) {
        for n in [
            self.max_source_bytes,
            self.max_disk_bytes,
            self.max_records,
            self.max_record_bytes as u64,
            self.hot_tuples as u64,
            self.max_generations as u64,
            self.max_witnesses as u64,
            self.max_epoch_candidates as u64,
            self.sequence_horizon as u64,
            self.sort_entries as u64,
            self.merge_fan_in as u64,
            self.max_query_bytes as u64,
            self.max_query_intervals as u64,
            self.max_query_work,
        ] {
            e.u64(n);
        }
        e.u8(match self.epoch_policy {
            EpochPolicy::StrictAlternatives => 0,
            EpochPolicy::NearestFrontier => 1,
        });
    }
    fn decode(d: &mut Decoder<'_>) -> Result<Self> {
        let v: Vec<u64> = (0..14).map(|_| d.u64()).collect::<Result<_>>()?;
        let to_usize = |i: usize| usize::try_from(v[i]).map_err(|_| Error::limit("history_config"));
        let c = Self {
            max_source_bytes: v[0],
            max_disk_bytes: v[1],
            max_records: v[2],
            max_record_bytes: to_usize(3)?,
            hot_tuples: to_usize(4)?,
            max_generations: to_usize(5)?,
            max_witnesses: to_usize(6)?,
            max_epoch_candidates: to_usize(7)?,
            sequence_horizon: i64::try_from(v[8]).map_err(|_| Error::limit("sequence_horizon"))?,
            sort_entries: to_usize(9)?,
            merge_fan_in: to_usize(10)?,
            max_query_bytes: to_usize(11)?,
            max_query_intervals: to_usize(12)?,
            max_query_work: v[13],
            epoch_policy: match d.u8()? {
                0 => EpochPolicy::StrictAlternatives,
                1 => EpochPolicy::NearestFrontier,
                _ => return Err(bad("history_policy", "unknown epoch policy")),
            },
        };
        c.validate()?;
        Ok(c)
    }
}

/// How the capture container is read. Records beyond these limits end the
/// build, so they decide which bytes a history holds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CaptureLimits {
    pub max_block_bytes: usize,
    pub max_packet_bytes: usize,
    pub max_interfaces: usize,
    pub max_options: usize,
}
impl Default for CaptureLimits {
    fn default() -> Self {
        Self {
            max_block_bytes: 16 * 1024 * 1024,
            max_packet_bytes: 1024 * 1024,
            max_interfaces: 1024,
            max_options: 4096,
        }
    }
}

/// How packets are decoded and fragments reassembled: tunnel depth, scope
/// length and the fragment reassembly budgets, which decide which datagrams
/// reach the journal and which notices are written.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WalkLimits {
    pub max_tunnel_depth: usize,
    pub max_scope_hops: usize,
    /// Reassembly contexts (one per tunnel path); all are reset when one
    /// more is needed.
    pub fragment_contexts: usize,
    pub fragment_sets: usize,
    /// At most [`crate::notice::MAX_NOTICE_FRAMES`], so a fragment notice can
    /// always name every frame of a set.
    pub fragments_per_set: usize,
    pub fragment_bytes: usize,
    /// Frames after which an incomplete fragment set expires.
    pub fragment_lifetime: u64,
}
impl Default for WalkLimits {
    fn default() -> Self {
        Self {
            max_tunnel_depth: 4,
            max_scope_hops: MAX_TUNNELS,
            fragment_contexts: 16,
            fragment_sets: 32,
            fragments_per_set: 128,
            fragment_bytes: 1024 * 1024,
            fragment_lifetime: 100_000,
        }
    }
}

/// Every limit that decides the bytes of a history. The journal header
/// persists it, and verification and recovery replay with the stored profile.
/// Record layouts and their fixed bounds belong to the engine identity
/// ([`crate::journal::ENGINE`]), not to the profile.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ReplayProfile {
    pub config: Config,
    pub capture: CaptureLimits,
    pub walk: WalkLimits,
}
impl From<Config> for ReplayProfile {
    fn from(config: Config) -> Self {
        Self {
            config,
            ..Self::default()
        }
    }
}
impl ReplayProfile {
    pub fn validate(&self) -> Result<()> {
        self.config.validate()?;
        let (c, w) = (&self.capture, &self.walk);
        if !(28..=GIB as usize).contains(&c.max_block_bytes)
            || !(1..=c.max_block_bytes).contains(&c.max_packet_bytes)
            || !(1..=65536).contains(&c.max_interfaces)
            || !(1..=1_000_000).contains(&c.max_options)
            || w.max_tunnel_depth > MAX_TUNNELS
            || !(1..=MAX_TUNNELS).contains(&w.max_scope_hops)
            || !(1..=4096).contains(&w.fragment_contexts)
            || !(1..=65536).contains(&w.fragment_sets)
            || !(1..=crate::notice::MAX_NOTICE_FRAMES).contains(&w.fragments_per_set)
            || !(1..=GIB as usize).contains(&w.fragment_bytes)
            || w.fragment_lifetime == 0
        {
            return Err(bad("history_profile", "invalid or excessive replay limit"));
        }
        Ok(())
    }
    /// Layout: the fourteen u64 configuration budgets in field order, the
    /// epoch policy (u8), then the capture and walk limits as u64 in field
    /// order.
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut e = Encoder::default();
        self.config.encode(&mut e);
        let (c, w) = (&self.capture, &self.walk);
        for n in [
            c.max_block_bytes,
            c.max_packet_bytes,
            c.max_interfaces,
            c.max_options,
            w.max_tunnel_depth,
            w.max_scope_hops,
            w.fragment_contexts,
            w.fragment_sets,
            w.fragments_per_set,
            w.fragment_bytes,
        ] {
            e.u64(n as u64);
        }
        e.u64(w.fragment_lifetime);
        Ok(e.0)
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(b);
        let config = Config::decode(&mut d)?;
        let v: Vec<usize> = (0..10)
            .map(|_| usize::try_from(d.u64()?).map_err(|_| Error::limit("history_profile")))
            .collect::<Result<_>>()?;
        let profile = Self {
            config,
            capture: CaptureLimits {
                max_block_bytes: v[0],
                max_packet_bytes: v[1],
                max_interfaces: v[2],
                max_options: v[3],
            },
            walk: WalkLimits {
                max_tunnel_depth: v[4],
                max_scope_hops: v[5],
                fragment_contexts: v[6],
                fragment_sets: v[7],
                fragments_per_set: v[8],
                fragment_bytes: v[9],
                fragment_lifetime: d.u64()?,
            },
        };
        d.finish()?;
        profile.validate()?;
        Ok(profile)
    }
    pub fn digest(&self) -> Result<[u8; 32]> {
        Ok(sha256::digest(&self.encode()?))
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceIdentity {
    pub sha256: [u8; 32],
    pub bytes: u64,
}
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Key {
    pub section: u32,
    pub interface: u32,
    /// Link-header interface identity, independent of the capture container ID.
    pub link_interface: Option<u32>,
    pub vlans: Vec<u16>,
    pub tunnels: TunnelPath,
    pub a: Endpoint,
    pub b: Endpoint,
}
/// The most VLAN tags and tunnel hops a key holds.
pub const MAX_VLANS: usize = 8;
pub const MAX_TUNNELS: usize = 16;
/// The most labels an MPLS hop holds.
pub const MAX_MPLS_LABELS: usize = 16;
fn address(e: &mut Encoder, a: IpAddr) {
    match a {
        IpAddr::V4(a) => {
            e.u8(4);
            e.0.extend_from_slice(&a.octets());
        }
        IpAddr::V6(a) => {
            e.u8(6);
            e.0.extend_from_slice(&a.octets());
        }
    }
}
fn endpoint(e: &mut Encoder, p: Endpoint) {
    address(e, p.address);
    e.u16(p.port);
}
fn read_endpoint(d: &mut Decoder<'_>) -> Result<Endpoint> {
    Ok(Endpoint {
        address: read_address(d)?,
        port: d.u16()?,
    })
}
/// Hop layout: kind u8 (1 wlan, 2 mpls, 3 gre, 4 vxlan, 5 geneve), then
/// wlan: bssid[6]; mpls: u8 count, u32 labels; gre: option u32 key, outer;
/// vxlan and geneve: u32 vni, outer. Outer is the low then the high address.
fn tunnel_hop(e: &mut Encoder, hop: &TunnelHop) -> Result<()> {
    let outer = |e: &mut Encoder, o: &TunnelEndpoints| {
        address(e, o.low());
        address(e, o.high());
    };
    match hop {
        TunnelHop::Wlan { bssid } => {
            e.u8(1);
            e.0.extend_from_slice(bssid);
        }
        TunnelHop::Mpls { labels } => {
            if labels.len() > MAX_MPLS_LABELS {
                return Err(Error::limit("mpls_labels"));
            }
            e.u8(2);
            e.u8(labels.len() as u8);
            for label in labels {
                e.u32(*label);
            }
        }
        TunnelHop::Gre { key, outer: o } => {
            e.u8(3);
            e.option_u32(*key);
            outer(e, o);
        }
        TunnelHop::Vxlan { vni, outer: o } => {
            e.u8(4);
            e.u32(*vni);
            outer(e, o);
        }
        TunnelHop::Geneve { vni, outer: o } => {
            e.u8(5);
            e.u32(*vni);
            outer(e, o);
        }
    }
    Ok(())
}
fn read_tunnel_hop(d: &mut Decoder<'_>) -> Result<TunnelHop> {
    let outer = |d: &mut Decoder<'_>| -> Result<TunnelEndpoints> {
        let (low, high) = (read_address(d)?, read_address(d)?);
        if low > high {
            return Err(bad("history_tunnel", "noncanonical tunnel endpoints"));
        }
        Ok(TunnelEndpoints::canonical(low, high))
    };
    Ok(match d.u8()? {
        1 => {
            let mut bssid = [0; 6];
            bssid.copy_from_slice(d.take(6)?);
            TunnelHop::Wlan { bssid }
        }
        2 => {
            let n = usize::from(d.u8()?);
            if n > MAX_MPLS_LABELS {
                return Err(Error::limit("mpls_labels"));
            }
            TunnelHop::Mpls {
                labels: (0..n).map(|_| d.u32()).collect::<Result<_>>()?,
            }
        }
        3 => TunnelHop::Gre {
            key: d.option_u32()?,
            outer: outer(d)?,
        },
        4 => TunnelHop::Vxlan {
            vni: d.u32()?,
            outer: outer(d)?,
        },
        5 => TunnelHop::Geneve {
            vni: d.u32()?,
            outer: outer(d)?,
        },
        _ => return Err(bad("history_tunnel", "unknown tunnel hop")),
    })
}
fn read_address(d: &mut Decoder<'_>) -> Result<IpAddr> {
    Ok(match d.u8()? {
        4 => {
            let b = d.take(4)?;
            IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3]))
        }
        6 => {
            let mut b = [0; 16];
            b.copy_from_slice(d.take(16)?);
            IpAddr::V6(Ipv6Addr::from(b))
        }
        _ => return Err(bad("history_address", "unknown family")),
    })
}
impl Key {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.a > self.b
            || self.vlans.len() > MAX_VLANS
            || self.vlans.iter().any(|v| *v > 4095)
            || self.tunnels.len() > MAX_TUNNELS
        {
            return Err(bad(
                "history_tuple",
                "noncanonical or excessive tuple scope",
            ));
        }
        let mut e = Encoder::default();
        e.u32(self.section);
        e.u32(self.interface);
        e.u8(u8::from(self.link_interface.is_some()));
        if let Some(interface) = self.link_interface {
            e.u32(interface);
        }
        e.u8(self.vlans.len() as u8);
        for n in &self.vlans {
            e.u16(*n);
        }
        e.u8(self.tunnels.len() as u8);
        for hop in self.tunnels.hops() {
            tunnel_hop(&mut e, hop)?;
        }
        endpoint(&mut e, self.a);
        endpoint(&mut e, self.b);
        Ok(e.0)
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(b);
        let section = d.u32()?;
        let interface = d.u32()?;
        let link_interface = if d.boolean()? { Some(d.u32()?) } else { None };
        let n = d.u8()? as usize;
        if n > MAX_VLANS {
            return Err(Error::limit("vlans"));
        }
        let vlans = (0..n).map(|_| d.u16()).collect::<Result<_>>()?;
        let n = d.u8()? as usize;
        if n > MAX_TUNNELS {
            return Err(Error::limit("tunnels"));
        }
        let tunnels = TunnelPath::from_hops(
            (0..n)
                .map(|_| read_tunnel_hop(&mut d))
                .collect::<Result<_>>()?,
        );
        let a = read_endpoint(&mut d)?;
        let b = read_endpoint(&mut d)?;
        d.finish()?;
        let k = Self {
            section,
            interface,
            link_interface,
            vlans,
            tunnels,
            a,
            b,
        };
        k.encode()?;
        Ok(k)
    }
    pub fn digest(&self) -> Result<[u8; 32]> {
        Ok(sha256::digest(&self.encode()?))
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Witness {
    pub start: u32,
    pub end: u32,
    pub frame: u64,
    pub record_offset: u64,
    pub packet_start: u32,
    pub source_offset: u64,
}
impl Witness {
    pub fn encode(&self, e: &mut Encoder) {
        e.u32(self.start);
        e.u32(self.end);
        e.u64(self.frame);
        e.u64(self.record_offset);
        e.u32(self.packet_start);
        e.u64(self.source_offset);
    }
    pub fn decode(d: &mut Decoder<'_>) -> Result<Self> {
        Ok(Self {
            start: d.u32()?,
            end: d.u32()?,
            frame: d.u64()?,
            record_offset: d.u64()?,
            packet_start: d.u32()?,
            source_offset: d.u64()?,
        })
    }
}
/// One TCP observation. The header is parsed once, when the value is built
/// from raw bytes, and the parsed fields cannot be changed afterwards.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TcpInput {
    key: Key,
    frame: u64,
    when: Option<i128>,
    raw: Vec<u8>,
    witnesses: Vec<Witness>,
    control: Control,
    window: u16,
    timestamp_value: Option<u32>,
    header_bytes: usize,
}
impl TcpInput {
    pub fn new(
        key: Key,
        direction: u8,
        frame: u64,
        when: Option<i128>,
        raw: Vec<u8>,
        witnesses: Vec<Witness>,
        c: &Config,
    ) -> Result<Self> {
        c.validate()?;
        key.encode()?;
        if direction > 1
            || frame == 0
            || raw.len() < 20
            || raw.len() > 65535
            || witnesses.len() > c.max_witnesses
        {
            return Err(bad("tcp_input", "invalid input bounds"));
        }
        let header_bytes = usize::from(raw[12] >> 4) * 4;
        if !(20..=60).contains(&header_bytes) || header_bytes > raw.len() {
            return Err(bad("tcp_header", "invalid header length"));
        }
        let u16at = |n: usize| u16::from_be_bytes([raw[n], raw[n + 1]]);
        let u32at = |n: usize| u32::from_be_bytes([raw[n], raw[n + 1], raw[n + 2], raw[n + 3]]);
        let (src, dst) = if direction == 0 {
            (key.a, key.b)
        } else {
            (key.b, key.a)
        };
        if u16at(0) != src.port || u16at(2) != dst.port {
            return Err(bad("tcp_ports", "tuple disagrees with transport header"));
        }
        let mut cursor = 0u32;
        for w in &witnesses {
            if w.start != cursor
                || w.end <= w.start
                || w.end as usize > raw.len()
                || w.frame == 0
                || w.source_offset
                    .checked_add(u64::from(w.end - w.start))
                    .is_none()
                || w.packet_start.checked_add(w.end - w.start).is_none()
            {
                return Err(bad("tcp_witness", "invalid source-span layout"));
            }
            cursor = w.end;
        }
        if cursor as usize != raw.len() {
            return Err(bad("tcp_witness", "raw bytes lack complete witnesses"));
        }
        let mut at = 20;
        let mut timestamp_value = None;
        while at < header_bytes {
            let kind = raw[at];
            if kind == 0 {
                break;
            }
            if kind == 1 {
                at += 1;
                continue;
            }
            let n = usize::from(
                *raw.get(at + 1)
                    .ok_or_else(|| bad("tcp_option", "missing length"))?,
            );
            if n < 2 || at + n > header_bytes {
                return Err(bad("tcp_option", "invalid option extent"));
            }
            if kind == 8 {
                if n != 10 || timestamp_value.is_some() {
                    return Err(bad("tcp_timestamp", "invalid/duplicate timestamp option"));
                }
                timestamp_value = Some(u32at(at + 2));
            }
            at += n;
        }
        let control = Control {
            direction: usize::from(direction),
            sequence: u32at(4),
            acknowledgement: u32at(8),
            flags: raw[13],
        };
        let window = u16at(14);
        Ok(Self {
            key,
            frame,
            when,
            raw,
            witnesses,
            control,
            window,
            timestamp_value,
            header_bytes,
        })
    }
    pub fn key(&self) -> &Key {
        &self.key
    }
    pub fn direction(&self) -> u8 {
        self.control.direction as u8
    }
    pub fn frame(&self) -> u64 {
        self.frame
    }
    pub fn when(&self) -> Option<i128> {
        self.when
    }
    /// The TCP header and payload as captured.
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }
    pub fn witnesses(&self) -> &[Witness] {
        &self.witnesses
    }
    /// The header fields that decide generation ownership.
    pub fn control(&self) -> Control {
        self.control
    }
    pub fn sequence(&self) -> u32 {
        self.control.sequence
    }
    pub fn acknowledgement(&self) -> u32 {
        self.control.acknowledgement
    }
    pub fn window(&self) -> u16 {
        self.window
    }
    pub fn timestamp_value(&self) -> Option<u32> {
        self.timestamp_value
    }
    pub fn header_bytes(&self) -> usize {
        self.header_bytes
    }
    pub fn syn(&self) -> bool {
        self.control.syn()
    }
    pub fn fin(&self) -> bool {
        self.control.fin()
    }
    pub fn rst(&self) -> bool {
        self.control.rst()
    }
    pub fn ack(&self) -> bool {
        self.control.ack()
    }
    pub fn data_sequence(&self) -> u32 {
        self.control.data_sequence()
    }
    pub fn payload(&self) -> &[u8] {
        self.raw.get(self.header_bytes..).unwrap_or(&[])
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut e = Encoder::default();
        e.bytes(&self.key.encode()?)?;
        e.u8(self.direction());
        e.u64(self.frame);
        e.option_i128(self.when);
        e.bytes(&self.raw)?;
        e.u32(u32::try_from(self.witnesses.len()).map_err(|_| Error::limit("witnesses"))?);
        for w in &self.witnesses {
            w.encode(&mut e);
        }
        Ok(e.0)
    }
    pub fn decode(b: &[u8], c: &Config) -> Result<Self> {
        let mut d = Decoder::new(b);
        let key = Key::decode(d.bytes(10000)?)?;
        let direction = d.u8()?;
        let frame = d.u64()?;
        let when = d.option_i128()?;
        let raw = d.bytes(65535)?.to_vec();
        let n = d.u32()? as usize;
        if n > c.max_witnesses {
            return Err(Error::limit("witnesses"));
        }
        let witnesses = (0..n)
            .map(|_| Witness::decode(&mut d))
            .collect::<Result<_>>()?;
        d.finish()?;
        Self::new(key, direction, frame, when, raw, witnesses, c)
    }
}
