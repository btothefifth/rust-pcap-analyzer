use super::{Hello, HelloKind, HANDSHAKE_HEADER};
use crate::json::Json;
use pcap_evidence_core::hex;

fn text(bytes: &[u8]) -> Json {
    match std::str::from_utf8(bytes) {
        Ok(s) if !s.chars().any(char::is_control) => Json::object([("text", s.into())]),
        _ => Json::object([("hex", hex::encode(bytes).into())]),
    }
}

fn numbers<T: Copy + Into<Json>>(values: &[T]) -> Json {
    Json::array(values.iter().copied().map(Into::into))
}

fn span(start: usize, end: usize) -> Json {
    Json::object([("start", Json::int(start)), ("end", Json::int(end))])
}

impl Hello<'_> {
    /// Body-relative coordinates for callers that passed a bare hello body.
    pub fn json(&self) -> Json {
        self.project(0)
    }

    /// Coordinates into the stream event's reconstructed handshake, which
    /// includes the handshake type and 24-bit length but no record headers.
    pub fn handshake_json(&self) -> Json {
        self.project(HANDSHAKE_HEADER)
    }

    fn project(&self, base: usize) -> Json {
        let ext = &self.extensions;
        let mut fields = vec![
            ("handshake", self.kind.as_str().into()),
            ("legacy_version", self.legacy_version.into()),
        ];
        let suite_at = base + 35 + usize::from(self.session_id_length);
        let alpn = Json::array(ext.alpn.iter().map(|name| text(name)));
        if let Some(selected) = self.selected_version() {
            let version_source = if ext.supported_versions.is_empty() {
                "legacy_version"
            } else {
                "supported_versions"
            };
            fields.extend([
                ("selected_version", selected.into()),
                ("selected_version_source", version_source.into()),
                ("cipher_suite", self.suites[0].into()),
                ("cipher_suite_range", span(suite_at, suite_at + 2)),
                ("compression_method", self.compression[0].into()),
                (
                    "server_name_acknowledged",
                    if selected >= 0x0304 || self.kind == HelloKind::Retry {
                        Json::Null
                    } else {
                        ext.items.iter().any(|e| e.kind == 0).into()
                    },
                ),
                ("alpn", alpn),
                (
                    if self.kind == HelloKind::Retry {
                        "requested_group"
                    } else {
                        "selected_group"
                    },
                    Json::opt_int(ext.key_share_groups.first()),
                ),
            ]);
        } else {
            let start = suite_at + 2;
            fields.extend([
                ("cipher_suites", numbers(&self.suites)),
                ("sni", Json::array(ext.sni.into_iter().map(text))),
                ("alpn", alpn),
                ("supported_versions", numbers(&ext.supported_versions)),
                ("supported_groups", numbers(&ext.supported_groups)),
                ("signature_algorithms", numbers(&ext.signature_algorithms)),
                (
                    "signature_algorithms_cert",
                    numbers(&ext.signature_algorithms_cert),
                ),
                ("key_share_groups", numbers(&ext.key_share_groups)),
                ("compression_methods", numbers(self.compression)),
                (
                    "cipher_suites_range",
                    span(start, start + 2 * self.suites.len()),
                ),
            ]);
        }
        fields.extend([
            (
                "extension_types",
                Json::array(ext.items.iter().map(|e| e.kind.into())),
            ),
            (
                "extensions",
                Json::array(ext.items.iter().map(|e| {
                    let [high, low] = e.kind.to_be_bytes();
                    Json::object([
                        ("type", e.kind.into()),
                        ("grease", (high == low && low & 15 == 10).into()),
                        (
                            "wire_range",
                            span(base + e.body_range.start, base + e.body_range.end),
                        ),
                    ])
                })),
            ),
            ("ec_point_formats", numbers(ext.ec_point_formats)),
            ("session_id_length", self.session_id_length.into()),
            ("legacy_version_range", span(base, base + 2)),
            ("decrypted", false.into()),
        ]);
        Json::Object(fields)
    }
}
