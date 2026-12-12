//! Length-delimited hello extensions. Keep the original order and opaque type
//! codes. Only the listed metadata is retained beyond the extension reader.
use super::{codes, vector16, vector8, HelloKind, TLS13};
use crate::{
    framing::{bad, over_bound},
    Reader, Result,
};
use std::{collections::BTreeSet, ops::Range};

const MAX_EXTENSIONS: usize = 256;
const MAX_ALPN_NAMES: usize = 256;
const MAX_SHARES: usize = 256;

#[derive(Debug)]
pub struct Extension {
    pub kind: u16,
    /// Includes the type and length. Offsets start at the hello body.
    pub body_range: Range<usize>,
}

#[derive(Debug, Default)]
pub struct Extensions<'a> {
    pub items: Vec<Extension>,
    pub sni: Option<&'a [u8]>,
    pub alpn: Vec<&'a [u8]>,
    pub supported_versions: Vec<u16>,
    pub supported_groups: Vec<u16>,
    pub ec_point_formats: &'a [u8],
    pub signature_algorithms: Vec<u16>,
    pub signature_algorithms_cert: Vec<u16>,
    pub key_share_groups: Vec<u16>,
}

impl<'a> Extensions<'a> {
    pub(super) fn read(r: &mut Reader<'a>, role: HelloKind) -> Result<Self> {
        let mut extensions = Self::default();
        let mut seen = BTreeSet::new();
        if !r.is_empty() {
            let total = r
                .be16()
                .map_err(|_| bad("tls_extensions", "missing extension length"))?;
            if usize::from(total) != r.remaining() {
                return Err(bad("tls_extensions", "vector length mismatch"));
            }
        }
        while !r.is_empty() {
            if seen.len() == MAX_EXTENSIONS {
                return Err(over_bound("tls_extensions", MAX_EXTENSIONS));
            }
            let start = r.position();
            let kind = r.be16().map_err(|_| bad("tls_extension", "missing type"))?;
            if !seen.insert(kind) {
                return Err(bad("tls_extension", "duplicate extension"));
            }
            let data = vector16(r, "tls_extension")?;
            if role == HelloKind::Client && kind == 41 && !r.is_empty() {
                return Err(bad("tls_extension", "pre_shared_key must be last"));
            }
            extensions.read_data(role, kind, data)?;
            extensions.items.push(Extension {
                kind,
                body_range: start..r.position(),
            });
        }
        extensions.check(role, &seen)?;
        Ok(extensions)
    }

    fn read_data(&mut self, role: HelloKind, kind: u16, data: &'a [u8]) -> Result<()> {
        let mut r = Reader::new(data);
        match (kind, role) {
            (0, HelloKind::Client) => {
                let mut list = Reader::new(vector16(&mut r, "tls_sni")?);
                if list.u8() != Ok(0) {
                    return Err(bad("tls_sni", "expected a host_name entry"));
                }
                let name = vector16(&mut list, "tls_sni_name")?;
                if name.is_empty() || !list.is_empty() {
                    return Err(bad("tls_sni", "empty or repeated host_name"));
                }
                self.sni = Some(name);
            }
            (0, HelloKind::Server) if data.is_empty() => {}
            (10, HelloKind::Client) => {
                self.supported_groups = codes(vector16(&mut r, "tls_groups")?, "tls_groups")?;
            }
            (11, HelloKind::Client | HelloKind::Server) => {
                self.ec_point_formats = vector8(&mut r, "tls_point_formats")?;
                if self.ec_point_formats.is_empty() {
                    return Err(bad("tls_point_formats", "empty point format list"));
                }
            }
            (13 | 50, HelloKind::Client) => {
                let list = codes(vector16(&mut r, "tls_signatures")?, "tls_signatures")?;
                if kind == 13 {
                    self.signature_algorithms = list;
                } else {
                    self.signature_algorithms_cert = list;
                }
            }
            (16, HelloKind::Client | HelloKind::Server) => {
                let mut list = Reader::new(vector16(&mut r, "tls_alpn")?);
                while !list.is_empty() {
                    if self.alpn.len() == MAX_ALPN_NAMES {
                        return Err(over_bound("tls_alpn", MAX_ALPN_NAMES));
                    }
                    let name = vector8(&mut list, "tls_alpn_name")?;
                    if name.is_empty() {
                        return Err(bad("tls_alpn", "empty protocol name"));
                    }
                    self.alpn.push(name);
                }
                if self.alpn.is_empty() || (role == HelloKind::Server && self.alpn.len() != 1) {
                    return Err(bad("tls_alpn", "invalid protocol name count"));
                }
            }
            (43, HelloKind::Client) => {
                self.supported_versions = codes(vector8(&mut r, "tls_versions")?, "tls_versions")?;
            }
            (43, _) => {
                if r.be16() != Ok(TLS13) {
                    return Err(bad("tls_versions", "unsupported server version extension"));
                }
                self.supported_versions.push(TLS13);
            }
            (44, HelloKind::Client | HelloKind::Retry) => {
                if vector16(&mut r, "tls_cookie")?.is_empty() {
                    return Err(bad("tls_cookie", "empty cookie"));
                }
            }
            (51, HelloKind::Client) => {
                let mut list = Reader::new(vector16(&mut r, "tls_key_share")?);
                let mut groups = BTreeSet::new();
                while !list.is_empty() {
                    if groups.len() == MAX_SHARES {
                        return Err(over_bound("tls_key_share", MAX_SHARES));
                    }
                    let group = share_group(&mut list)?;
                    if !groups.insert(group) {
                        return Err(bad("tls_key_share", "duplicate share group"));
                    }
                    self.key_share_groups.push(group);
                }
            }
            (51, HelloKind::Server) => self.key_share_groups.push(share_group(&mut r)?),
            (51, HelloKind::Retry) => {
                let group = r
                    .be16()
                    .map_err(|_| bad("tls_key_share", "missing retry group"))?;
                self.key_share_groups.push(group);
            }
            // The client PSK contents and all unsupported extension bodies
            // are deliberately skipped. Never serialize opaque hello bytes.
            (41, HelloKind::Client) => return Ok(()),
            (41, HelloKind::Server) if data.len() == 2 => return Ok(()),
            (0 | 10 | 11 | 13 | 16 | 41 | 44 | 50, _) => {
                return Err(bad("tls_extension", "invalid extension for this hello"));
            }
            _ => return Ok(()),
        }
        if !r.is_empty() {
            return Err(bad("tls_extension", "trailing extension data"));
        }
        Ok(())
    }

    fn check(&self, role: HelloKind, seen: &BTreeSet<u16>) -> Result<()> {
        if role == HelloKind::Client {
            // RFC 8446 §4.2.8 permits an empty client_shares vector.
            let mut supported = self.supported_groups.iter();
            for group in &self.key_share_groups {
                if !supported.any(|g| g == group) {
                    return Err(bad("tls_key_share", "shares outside supported group order"));
                }
            }
        } else if seen.contains(&43) {
            // TLS 1.3 server SNI and ALPN belong to EncryptedExtensions.
            if seen.iter().any(|&k| matches!(k, 0 | 11 | 16)) {
                return Err(bad("tls_extension", "unexpected TLS 1.3 server extension"));
            }
        } else if role == HelloKind::Retry || seen.contains(&51) || seen.contains(&41) {
            return Err(bad("tls_versions", "missing TLS 1.3 version selection"));
        }
        Ok(())
    }
}

fn share_group(r: &mut Reader<'_>) -> Result<u16> {
    let group = r
        .be16()
        .map_err(|_| bad("tls_key_share", "missing group"))?;
    if vector16(r, "tls_key_share")?.is_empty() {
        return Err(bad("tls_key_share", "empty key exchange"));
    }
    Ok(group)
}
