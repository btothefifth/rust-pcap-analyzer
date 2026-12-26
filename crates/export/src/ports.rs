//! The ports of the devices, for a network that does not use the usual ones. A port says which
//! protocol a connection has, and for Modbus nothing else says which end answers.
use crate::bad;
use pcap_evidence::{cli_options, engine::Config};
use pcap_evidence_core::{json::Json as J, Result};
use pcap_evidence_index::receipt::Receipt;
use pcap_evidence_protocols::{continuity::Wire, ProtocolId};

/// By their names, as the options and the manifest have them.
const PROTOCOLS: [ProtocolId; 3] = [ProtocolId::Dnp3, ProtocolId::Iec104, ProtocolId::Modbus];

/// The ports of each protocol, in ascending order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ports([Vec<u16>; 3]);

impl Default for Ports {
    /// The usual ones.
    fn default() -> Self {
        let usual = Config::default();
        Self(PROTOCOLS.map(|protocol| usual.ports(protocol).to_vec()))
    }
}

impl Ports {
    /// Take an option such as `--modbus-port 502,5020`. The first one replaces the usual ports.
    pub fn option(&mut self, flag: &str, value: &str, first: bool) -> Result<bool> {
        let name = flag
            .strip_prefix("--")
            .and_then(|f| f.strip_suffix("-port"));
        let Some(at) = PROTOCOLS.iter().position(|p| Some(p.as_str()) == name) else {
            return Ok(false);
        };
        cli_options::extend_ports(&mut self.0[at], value, first)?;
        self.0[at].sort_unstable();
        Ok(true)
    }

    pub fn is_usual(&self) -> bool {
        *self == Self::default()
    }

    /// How a decoder has to be set. It refuses a port of two protocols.
    pub fn config(&self) -> Result<Config> {
        if self.0.iter().any(|own| own.is_empty() || own.contains(&0)) {
            return Err(bad("protocol_ports"));
        }
        let [dnp3_ports, iec104_ports, modbus_ports] = self.0.clone();
        let config = Config {
            dnp3_ports,
            iec104_ports,
            modbus_ports,
            ..Config::default()
        };
        config.validate()?;
        Ok(config)
    }

    pub fn json(&self) -> J {
        let ports = |own: &Vec<u16>| J::array(own.iter().map(|port| u32::from(*port).into()));
        J::object(
            PROTOCOLS
                .iter()
                .zip(&self.0)
                .map(|(p, own)| (p.as_str(), ports(own))),
        )
    }

    /// What a manifest says in `ports`. Without that they are the usual ones.
    pub(crate) fn read(manifest: &Receipt<'_>) -> Result<Self> {
        let Ok(text) = manifest.raw("ports") else {
            return Ok(Self::default());
        };
        let mut ports = Self::default();
        for (protocol, own) in PROTOCOLS.iter().zip(&mut ports.0) {
            let path = format!("ports.{protocol}");
            let port = |i| {
                let text = manifest.raw(&format!("{path}.{i}"))?;
                text.parse().map_err(|_| bad("manifest_ports"))
            };
            *own = (0..manifest.array_len(&path)?)
                .map(port)
                .collect::<Result<_>>()?;
        }
        // One form for each choice, so that the same export has one digest.
        if ports.is_usual()
            || ports.json().encode() != text
            || !ports.0.iter().all(|own| own.is_sorted_by(|a, b| a < b))
        {
            return Err(bad("manifest_ports"));
        }
        ports.config()?;
        Ok(ports)
    }

    /// The protocol that only one of these ports has.
    pub(crate) fn wire(&self, ends: [u16; 2]) -> Option<Wire> {
        let mut wires = PROTOCOLS.iter().zip(&self.0).filter_map(|(protocol, own)| {
            match ends.map(|port| own.contains(&port)) {
                [true, false] => Some(Wire::on(*protocol, 0)),
                [false, true] => Some(Wire::on(*protocol, 1)),
                _ => None,
            }
        });
        wires.next().filter(|_| wires.next().is_none())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn given(options: &[(&str, &str, bool)]) -> Ports {
        let mut ports = Ports::default();
        for (flag, value, first) in options {
            assert!(ports.option(flag, value, *first).unwrap());
        }
        ports
    }

    fn read(member: &str) -> Result<Ports> {
        let manifest = format!("{{{member}\"schema\":\"x\"}}");
        Ports::read(&Receipt::parse(&manifest)?)
    }

    #[test]
    fn the_first_option_replaces_the_usual_ports_and_others_add() {
        let ports = given(&[
            ("--modbus-port", "5020,502", true),
            ("--modbus-port", "1502,502", false),
            ("--dnp3-port", "20100", true),
        ]);
        let text = r#"{"dnp3":[20100],"iec104":[2404],"modbus":[502,1502,5020]}"#;
        assert_eq!(ports.json().encode(), text);
        assert_eq!(read(&format!("\"ports\":{text},")).unwrap(), ports);
        assert_eq!(ports.config().unwrap().modbus_ports, [502, 1502, 5020]);
        assert!(!ports.is_usual());
        assert!(given(&[("--iec104-port", "2404", true)]).is_usual());
        for other in ["--http-port", "--port", "modbus-port"] {
            assert!(!Ports::default().option(other, "80", true).unwrap());
        }
        for wrong in ["", "65536", "-1", "x", "1,"] {
            let mut ports = Ports::default();
            assert!(ports.option("--modbus-port", wrong, true).is_err());
        }
        for wrong in ["0", "2404"] {
            let ports = given(&[("--modbus-port", wrong, true)]);
            assert!(ports.config().is_err(), "{wrong}");
        }
    }

    #[test]
    fn a_manifest_says_the_same_ports_in_one_way() {
        assert!(read("").unwrap().is_usual());
        let ports = |dnp3, iec104, modbus| {
            read(&format!(
                "\"ports\":{{\"dnp3\":[{dnp3}],\"iec104\":[{iec104}],\"modbus\":[{modbus}]}},"
            ))
        };
        assert!(ports("20000", "2404", "502,5020").is_ok());
        for modbus in [
            "502",
            "5020,502",
            "5020,5020",
            "05020",
            "0",
            "",
            "2404",
            "65536",
            "\"5020\"",
            " 5020",
        ] {
            assert!(ports("20000", "2404", modbus).is_err(), "{modbus}");
        }
        assert!(read("\"ports\":{\"modbus\":[5020]},").is_err());
        assert!(read("\"ports\":null,").is_err());
        for other in [
            "\"dnp3\":[20000],\"http\":[80],\"iec104\":[2404],\"modbus\":[502,5020]",
            "\"modbus\":[502,5020],\"iec104\":[2404],\"dnp3\":[20000]",
        ] {
            assert!(read(&format!("\"ports\":{{{other}}},")).is_err(), "{other}");
        }
    }

    #[test]
    fn one_end_has_to_be_that_of_a_device() {
        let ports = given(&[("--modbus-port", "5020,5021", true)]);
        let modbus = |answers| Some(Wire::on(ProtocolId::Modbus, answers));
        assert_eq!(ports.wire([5020, 40000]), modbus(0));
        assert_eq!(ports.wire([40000, 5021]), modbus(1));
        for ends in [[5020, 5021], [502, 40000], [5020, 2404]] {
            assert_eq!(ports.wire(ends), None, "{ends:?}");
        }
    }
}
