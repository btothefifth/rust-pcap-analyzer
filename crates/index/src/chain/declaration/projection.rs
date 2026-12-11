//! One boundary for human-authored declarations and their sealed projections.
use super::*;
use crate::receipt::Receipt;
use pcap_evidence_core::{hex, json::Json};

const SCHEMA: &str = "pcap-evidence.capture-chain.v1";
// Root, header and arrays, then the maximum number of objects and their fields.
const MAX_VALUES: usize = 8 + 4 * MAX_INTERFACES + 9 * MAX_MEMBERS + 4 * MAX_MAPPINGS;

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
        Ok(Json::object([
            ("schema", SCHEMA.into()),
            (
                "header",
                Json::object([
                    ("capture_point", header.capture_point.as_str().into()),
                    ("epoch", hex::encode(&header.epoch).into()),
                    ("interfaces", Json::array(interfaces)),
                    ("sha256", hex::encode(&header.digest()?).into()),
                ]),
            ),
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
        if root.child("schema").text()? != SCHEMA {
            return Err(bad("unknown declaration schema"));
        }
        let header = root.child("header").header()?;
        let members = root
            .child("members")
            .array(MAX_MEMBERS, |field| field.member())?;
        let value = Self { header, members };
        value.validate()?;
        Ok(value)
    }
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
        string(self.raw()?)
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

    fn header(&self) -> Result<Header> {
        self.fields(&["capture_point", "epoch", "interfaces", "sha256"])?;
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
        };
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

// The shared parser already checked JSON escape syntax. Decode values only
// after the declaration shape has selected a string field.
fn string(raw: &str) -> Result<String> {
    let token = raw
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .ok_or_else(|| bad("expected a string"))?;
    let mut chars = token.chars();
    let mut result = String::new();
    while let Some(c) = chars.next() {
        let decoded = if c == '\\' {
            match chars.next() {
                Some(c @ ('"' | '\\' | '/')) => c,
                Some('b') => '\u{8}',
                Some('f') => '\u{c}',
                Some('n') => '\n',
                Some('r') => '\r',
                Some('t') => '\t',
                Some('u') => unicode(&mut chars)?,
                _ => return Err(bad("invalid string escape")),
            }
        } else {
            c
        };
        result.push(decoded);
        if result.len() > MAX_TEXT {
            return Err(Error::limit("chain_declaration_text"));
        }
    }
    Ok(result)
}

fn unicode(chars: &mut std::str::Chars<'_>) -> Result<char> {
    fn unit(chars: &mut std::str::Chars<'_>) -> Result<u32> {
        (0..4).try_fold(0, |n, _| {
            let digit = chars
                .next()
                .and_then(|c| c.to_digit(16))
                .ok_or_else(|| bad("invalid Unicode escape"))?;
            Ok(n * 16 + digit)
        })
    }
    let high = unit(chars)?;
    if let Some(c) = char::from_u32(high) {
        return Ok(c);
    }
    if !(0xd800..=0xdbff).contains(&high) || chars.next() != Some('\\') || chars.next() != Some('u')
    {
        return Err(bad("unpaired surrogate"));
    }
    let low = unit(chars)?;
    if !(0xdc00..=0xdfff).contains(&low) {
        return Err(bad("invalid surrogate pair"));
    }
    char::from_u32(0x10000 + (high - 0xd800) * 1024 + low - 0xdc00)
        .ok_or_else(|| bad("invalid Unicode escape"))
}
