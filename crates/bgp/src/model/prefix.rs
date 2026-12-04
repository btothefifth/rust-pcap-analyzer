//! Route prefixes: the decoded wire form and the normalized reducer key.
use pcap_evidence_core::depth::bad;
use pcap_evidence_core::{json::Json, sha256, Result};
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Prefix {
    pub afi: u16,
    pub safi: u8,
    pub length: u8,
    pub address: Vec<u8>,
}
impl Prefix {
    pub fn ipv4(address: [u8; 4], length: u8) -> Result<Self> {
        if length > 32 {
            return Err(bad("bgp_prefix", 0, "IPv4 prefix longer than 32"));
        }
        Ok(Self {
            afi: 1,
            safi: 1,
            length,
            address: canonical(address.to_vec(), length),
        })
    }
    pub fn ipv6(address: [u8; 16], length: u8) -> Result<Self> {
        if length > 128 {
            return Err(bad("bgp_prefix", 0, "IPv6 prefix longer than 128"));
        }
        Ok(Self {
            afi: 2,
            safi: 1,
            length,
            address: canonical(address.to_vec(), length),
        })
    }
    /// The reducer key spelling of this decoded prefix: dotted or RFC 5952
    /// text for IPv4/IPv6, and the address digest for anything else.
    pub fn identity(&self) -> PrefixIdentity {
        let address = if self.afi == 1 && self.address.len() == 4 {
            Ipv4Addr::new(
                self.address[0],
                self.address[1],
                self.address[2],
                self.address[3],
            )
            .to_string()
        } else if self.afi == 2 && self.address.len() == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&self.address);
            Ipv6Addr::from(octets).to_string()
        } else {
            sha256::hex(&self.address)
        };
        PrefixIdentity {
            afi: self.afi,
            safi: self.safi,
            length: self.length,
            address,
        }
    }
    /// The rendered address string is moved, not copied, into the object:
    /// retained-byte accounting measures allocation capacity, so this must
    /// keep the capacity `to_string` produced.
    pub(crate) fn json(&self) -> Json {
        self.identity().into_json()
    }
}

pub(crate) fn canonical(mut address: Vec<u8>, length: u8) -> Vec<u8> {
    let full = usize::from(length / 8);
    let remainder = length % 8;
    if full < address.len() {
        if remainder != 0 {
            address[full] &= 0xff << (8 - remainder);
        }
        for byte in address.iter_mut().skip(full + usize::from(remainder != 0)) {
            *byte = 0;
        }
    }
    address
}

/// The exact normalized prefix key. Noncanonical IP addresses are rejected, not
/// silently masked. Other AFI/SAFI values survive as unsupported observations.
///
/// It is kept distinct from [`Prefix`]: its address is text, so its `Ord`
/// (and every `BTreeMap` keyed by it) orders by that text, and a journalled
/// unsupported-family address is an opaque string with no byte form.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct PrefixIdentity {
    pub afi: u16,
    pub safi: u8,
    pub length: u8,
    pub address: String,
}
impl PrefixIdentity {
    pub(crate) fn supported(&self) -> bool {
        matches!(self.afi, 1 | 2) && matches!(self.safi, 1 | 2)
    }
    /// The one `{afi, safi, length, address}` prefix object writer.
    pub(crate) fn json(&self) -> Json {
        self.clone().into_json()
    }
    pub(crate) fn into_json(self) -> Json {
        Json::object([
            ("afi", self.afi.into()),
            ("safi", self.safi.into()),
            ("length", self.length.into()),
            ("address", self.address.into()),
        ])
    }
}
