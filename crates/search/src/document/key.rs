//! The searchable key comes from the original session row. Capture point and
//! epoch belong to the manifest shared by every session in a catalog.
use crate::bad;
use pcap_evidence_core::{Error, Result};
use pcap_evidence_index::receipt::Receipt;
use std::{net::SocketAddr, str::FromStr};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionScope {
    pub section: u32,
    pub interface: u32,
    pub link_interface: Option<u32>,
    pub vlans: Vec<u16>,
    pub tunnel_path: Vec<String>,
}

fn unsigned<T: FromStr>(r: &Receipt<'_>, key: &str) -> Result<T> {
    r.raw(key)?.parse().map_err(|_| bad("projection_key"))
}

impl SessionScope {
    fn read(r: &Receipt<'_>) -> Result<Self> {
        if r.keys("")?.len() != 5 {
            return Err(bad("projection_scope"));
        }
        Ok(Self {
            section: unsigned(r, "section")?,
            interface: unsigned(r, "interface")?,
            link_interface: match r.raw("link_interface")? {
                "null" => None,
                _ => Some(unsigned(r, "link_interface")?),
            },
            vlans: (0..r.array_len("vlans")?)
                .map(|i| unsigned(r, &format!("vlans.{i}")))
                .collect::<Result<_>>()?,
            tunnel_path: (0..r.array_len("tunnel_path")?)
                .map(|i| r.string(&format!("tunnel_path.{i}")))
                .collect::<Result<_>>()?,
        })
    }
}

impl FromStr for SessionScope {
    type Err = Error;
    fn from_str(text: &str) -> Result<Self> {
        if text.len() > 65536 {
            return Err(Error::limit("scope_bytes"));
        }
        Self::read(&Receipt::declaration(text, 1024)?)
    }
}

/// Session identity also includes birth information. Separate generations can
/// have the same key. Endpoints are sorted for bidirectional comparison.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionKey {
    pub scope: SessionScope,
    pub endpoints: [SocketAddr; 2],
    pub transport: String,
}

impl SessionKey {
    pub(super) fn parse(r: &Receipt<'_>) -> Result<Self> {
        let endpoint = |role: &str| -> Result<SocketAddr> {
            let ip = r
                .string(&format!("{role}.address"))?
                .parse()
                .map_err(|_| bad("projection_endpoint"))?;
            Ok(SocketAddr::new(ip, unsigned(r, &format!("{role}.port"))?))
        };
        let mut endpoints = [endpoint("initiator")?, endpoint("responder")?];
        endpoints.sort_unstable();
        Ok(Self {
            scope: SessionScope::read(&Receipt::parse(r.raw("scope")?)?)?,
            endpoints,
            transport: r.string("transport")?,
        })
    }
}
