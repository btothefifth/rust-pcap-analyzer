//! One boundary for human-authored declarations and their sealed projections.
use super::*;
use crate::receipt::Receipt;
use pcap_evidence_core::{hex, json::Json};

const SCHEMA: &str = "pcap-evidence.capture-chain.v1";
/// A chain with lines. A reader that does not know them must not read it as if it had none.
const LINES_SCHEMA: &str = "pcap-evidence.capture-chain.v2";
// Root, header and arrays, then the maximum number of objects and their fields.
const MAX_VALUES: usize = 8
    + 4 * MAX_INTERFACES
    + 7 * (MAX_INTERFACES / 2)
    + MAX_STACKS
    + 9 * MAX_MEMBERS
    + 4 * MAX_MAPPINGS;
/// Pairs of VLAN stacks in all lines together, with their marks.
const MAX_STACKS: usize = 1 << 16;

impl Declaration {
    pub fn json(&self) -> Result<Json> {
        self.validate()?;
        let header = &self.header;
        let interfaces = header.interfaces.iter().map(|i| {
            Json::object([
                ("id", i.id.into()),
                ("link_type", i.link_type.into()),
                ("name", i.name.as_deref().map_or(Json::Null, Json::string)),
            ])
        });
        let mut members = Vec::with_capacity(self.members.len());
        for member in &self.members {
            let mappings = member.mappings.iter().map(|m| {
                Json::object([
                    ("section", m.section.into()),
                    ("interface", m.interface.into()),
                    ("logical", m.logical.into()),
                ])
            });
            members.push(Json::object([
                ("sequence", member.sequence.into()),
                ("object", member.object.json()),
                (
                    "expected_sha256",
                    member
                        .expected_sha256
                        .map_or(Json::Null, |v| hex::encode(&v).into()),
                ),
                ("mappings", Json::array(mappings)),
                ("sha256", hex::encode(&member.digest()?).into()),
            ]));
        }
        let mut fields = vec![
            ("capture_point", header.capture_point.as_str().into()),
            ("epoch", hex::encode(&header.epoch).into()),
            ("interfaces", Json::array(interfaces)),
        ];
        if !header.lines.is_empty() {
            fields.push(("lines", Json::array(header.lines.iter().map(line_json))));
        }
        fields.push(("sha256", hex::encode(&header.digest()?).into()));
        let schema = if header.lines.is_empty() {
            SCHEMA
        } else {
            LINES_SCHEMA
        };
        Ok(Json::object([
            ("schema", schema.into()),
            ("header", Json::object(fields)),
            ("members", Json::Array(members)),
        ]))
    }

    /// A caller may omit the computed header and member seals. Every supplied
    /// seal must match. All other fields are required, including nullable ones.
    pub fn from_json(text: &str) -> Result<Self> {
        if text.len() > MAX_DECLARATION_BYTES {
            return Err(Error::limit("chain_declaration_bytes"));
        }
        let document = Receipt::declaration(text, MAX_VALUES)
            .map_err(|_| bad("invalid or oversized declaration JSON"))?;
        let root = Field {
            document: &document,
            path: String::new(),
        };
        root.fields(&["schema", "header", "members"])?;
        let lines = match root.child("schema").text()?.as_str() {
            SCHEMA => false,
            LINES_SCHEMA => true,
            _ => return Err(bad("unknown declaration schema")),
        };
        let header = root.child("header").header(lines)?;
        let members = root
            .child("members")
            .array(MAX_MEMBERS, |field| field.member())?;
        let value = Self { header, members };
        value.validate()?;
        Ok(value)
    }
}

fn line_json(line: &Line) -> Json {
    let stack = |stack: &Vec<u16>| Json::array(stack.iter().copied().map(Json::from));
    Json::object([
        ("id", line.id.into()),
        ("sides", Json::array(line.sides.map(Json::from))),
        (
            "vlans",
            Json::array(
                line.vlans
                    .iter()
                    .map(|pair| Json::array(pair.iter().map(stack))),
            ),
        ),
        ("tolerance_ns", Json::int(line.tolerance_ns)),
    ])
}

struct Field<'a> {
    document: &'a Receipt<'a>,
    path: String,
}

impl Field<'_> {
    fn child(&self, key: &str) -> Self {
        let path = if self.path.is_empty() {
            key.to_owned()
        } else {
            format!("{}.{key}", self.path)
        };
        Self {
            document: self.document,
            path,
        }
    }

    fn fields(&self, allowed: &[&str]) -> Result<()> {
        let keys = self
            .document
            .keys(&self.path)
            .map_err(|_| bad("expected an object"))?;
        if keys.iter().any(|key| !allowed.contains(key)) {
            return Err(bad("unknown declaration field"));
        }
        Ok(())
    }

    fn raw(&self) -> Result<&str> {
        self.document
            .raw(&self.path)
            .map_err(|_| bad("missing declaration field"))
    }

    fn text(&self) -> Result<String> {
        self.document
            .string_bounded(&self.path, MAX_TEXT)
            .map_err(|_| bad("expected a bounded string"))
    }

    fn number(&self) -> Result<u32> {
        self.raw()?
            .parse()
            .map_err(|_| bad("expected unsigned 32-bit number"))
    }

    fn hash(&self) -> Result<[u8; 32]> {
        hex::decode_array(&self.text()?)
            .ok_or_else(|| bad("expected 64 lowercase hexadecimal digits"))
    }

    fn seal(&self, expected: [u8; 32]) -> Result<()> {
        if self.document.keys(&self.path)?.contains(&"sha256")
            && self.child("sha256").hash()? != expected
        {
            return Err(bad("declaration part seal mismatch"));
        }
        Ok(())
    }

    fn array<T>(&self, limit: usize, mut read: impl FnMut(Self) -> Result<T>) -> Result<Vec<T>> {
        let count = self
            .document
            .array_len(&self.path)
            .map_err(|_| bad("expected an array"))?;
        if count > limit {
            return Err(Error::limit("chain_declaration_array"));
        }
        (0..count)
            .map(|i| read(self.child(&i.to_string())))
            .collect()
    }

    fn pair<T>(&self, read: impl FnMut(Self) -> Result<T>) -> Result<[T; 2]> {
        let both = self.array(2, read)?;
        both.try_into()
            .map_err(|_| bad("expected one value for each side"))
    }

    fn line(&self) -> Result<Line> {
        self.fields(&["id", "sides", "vlans", "tolerance_ns"])?;
        let stack = |field: Self| {
            field.array(line::MAX_VLANS, |tag| {
                u16::try_from(tag.number()?).map_err(|_| bad("invalid VLAN stack"))
            })
        };
        Ok(Line {
            id: self.child("id").number()?,
            sides: self.child("sides").pair(|side| side.number())?,
            vlans: self
                .child("vlans")
                .array(line::MAX_PAIRS, |pair| pair.pair(stack))?,
            tolerance_ns: self
                .child("tolerance_ns")
                .text()?
                .parse()
                .map_err(|_| bad("expected a number of nanoseconds as text"))?,
        })
    }

    fn header(&self, lines: bool) -> Result<Header> {
        let known = ["capture_point", "epoch", "interfaces", "sha256", "lines"];
        self.fields(&known[..known.len() - usize::from(!lines)])?;
        let header = Header {
            capture_point: self.child("capture_point").text()?,
            epoch: self.child("epoch").hash()?,
            interfaces: self.child("interfaces").array(MAX_INTERFACES, |i| {
                i.fields(&["id", "link_type", "name"])?;
                let name = i.child("name");
                Ok(LogicalInterface {
                    id: i.child("id").number()?,
                    link_type: i.child("link_type").number()?,
                    name: (name.raw()? != "null").then(|| name.text()).transpose()?,
                })
            })?,
            lines: if lines {
                self.child("lines")
                    .array(MAX_INTERFACES / 2, |line| line.line())?
            } else {
                Vec::new()
            },
        };
        if lines == header.lines.is_empty() {
            return Err(bad("this declaration schema needs a line"));
        }
        self.seal(header.digest()?)?;
        Ok(header)
    }

    fn member(&self) -> Result<Member> {
        self.fields(&[
            "sequence",
            "object",
            "expected_sha256",
            "mappings",
            "sha256",
        ])?;
        let object = self.child("object");
        object.fields(&["store", "key", "version"])?;
        let expected = self.child("expected_sha256");
        let member = Member {
            sequence: self.child("sequence").number()?,
            object: ObjectIdentity {
                store: object.child("store").text()?,
                key: object.child("key").text()?,
                version: object.child("version").text()?,
            },
            expected_sha256: (expected.raw()? != "null")
                .then(|| expected.hash())
                .transpose()?,
            mappings: self.child("mappings").array(MAX_MAPPINGS, |m| {
                m.fields(&["section", "interface", "logical"])?;
                Ok(Mapping {
                    section: m.child("section").number()?,
                    interface: m.child("interface").number()?,
                    logical: m.child("logical").number()?,
                })
            })?,
        };
        self.seal(member.digest()?)?;
        Ok(member)
    }
}
