//! Output metadata only. No body slices, extension values or trailer values.
use super::{Body, Header, Message, StartLine};
use crate::{json::Json, sha256};
use std::ops::Range;

fn span(r: Range<usize>) -> Json {
    Json::object([("start", Json::int(r.start)), ("end", Json::int(r.end))])
}

fn text(b: &[u8]) -> Json {
    match std::str::from_utf8(b) {
        Ok(s) if !s.chars().any(char::is_control) => Json::object([("text", s.into())]),
        _ => Json::object([("hex", sha256::hex(b).into())]),
    }
}

impl StartLine<'_> {
    fn json(self) -> Json {
        match self {
            Self::Status { version, status } => Json::object([
                ("version", version.into()),
                ("status", status.to_string().into()),
            ]),
            Self::Request {
                method,
                target,
                version,
            } => {
                // Keep the previous path projection, but omit URI credentials,
                // query parameters, fragments and semicolon path parameters.
                let safe = if target.contains('@') {
                    "[redacted]"
                } else {
                    target.split(['?', '#', ';']).next().unwrap_or_default()
                };
                Json::object([
                    ("method", method.into()),
                    ("target", safe.into()),
                    ("version", version.into()),
                    ("target_redacted", (safe != target).into()),
                ])
            }
        }
    }
}

impl Header<'_> {
    fn fields(&self, scope: &'static str) -> Vec<(&'static str, Json)> {
        vec![
            ("response", self.response().into()),
            ("start_line", self.start.json()),
            (
                "headers",
                Json::array(self.selected.iter().map(|field| {
                    Json::object([
                        ("name", field.name.clone().into()),
                        ("value", text(field.value)),
                        ("wire_range", span(field.range.clone())),
                    ])
                })),
            ),
            ("framing_ambiguous", self.ambiguous.into()),
            ("body_decoded", false.into()),
            ("scope", scope.into()),
            ("start_line_range", span(0..self.line_end)),
            ("header_range", span(0..self.size)),
        ]
    }
    pub fn json(&self) -> Json {
        Json::Object(self.fields("first_header_in_contiguous_analysis_window"))
    }
}

impl Message<'_> {
    pub fn json(&self) -> Json {
        let complete = self.issue().is_none();
        let mut fields = self.header.fields(if complete {
            "framed_message"
        } else {
            "header_only"
        });
        let (kind, octets) = match self.body {
            Body::None => ("none", Some(0)),
            Body::Fixed(n) => ("content_length", Some(n)),
            Body::Chunked(c) => {
                let trailers = self.header.size + c.trailers_start;
                fields.extend([
                    ("chunk_count", Json::int(c.count)),
                    ("trailer_count", Json::int(c.trailer_count)),
                    ("trailer_range", span(trailers..self.wire_size())),
                ]);
                ("chunked", Some(c.data_size))
            }
            Body::Ambiguous => ("ambiguous", None),
            Body::MissingMethod => ("method_unknown", None),
            Body::CloseDelimited => ("close_delimited", None),
            Body::Incomplete => ("incomplete", None),
        };
        fields.extend([
            ("body_framing", kind.into()),
            ("body_octets", Json::opt_int(octets)),
            (
                "body_wire_range",
                if complete {
                    span(self.header.size..self.wire_size())
                } else {
                    Json::Null
                },
            ),
            ("terminal", self.terminal().into()),
        ]);
        Json::Object(fields)
    }
}
