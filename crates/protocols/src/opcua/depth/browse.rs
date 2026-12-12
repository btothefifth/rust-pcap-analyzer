//! OPC 10000-4 §§5.9.2, 7.6 and 7.29. Each reference is local to its
//! own ordered BrowseResult. No BrowseNext or address-space reconstruction.
use super::{names, Binary, Json, Report, Result};

impl Binary<'_> {
    pub(super) fn browse_request(&mut self, report: &mut Report) -> Result<()> {
        let start = self.at;
        let view = self.node_id(false, true)?.0;
        let timestamp = self.i64()?;
        let version = self.u32()?;
        report.add(
            "view",
            Json::object([
                ("node", view),
                ("timestamp_100ns_since_1601", timestamp.to_string().into()),
                ("version", version.into()),
            ]),
            start..self.at,
            "browse_view_description",
        )?;
        let max = self.u32()?;
        report.u(
            "requested_max_references_per_node",
            u64::from(max),
            self.at - 4..self.at,
        )?;
        let count = self.count("ua_browse_nodes")?;
        report.i("nodes_count", i64::from(count), self.at - 4..self.at)?;
        for i in 0..count {
            let start = self.at;
            let node = self.node_id(false, true)?.0;
            let direction = self.u32()?;
            let kind = self.node_id(false, true)?.0;
            let subtypes = self.u8()? != 0;
            let classes = self.u32()?;
            let result = self.u32()?;
            report.add(
                format!("browse[{i}]"),
                Json::object([
                    ("node", node),
                    ("direction", direction.into()),
                    (
                        "direction_name",
                        match direction {
                            0 => "Forward".into(),
                            1 => "Inverse".into(),
                            2 => "Both".into(),
                            3 => "Invalid".into(),
                            _ => Json::Null,
                        },
                    ),
                    ("reference_type", kind),
                    ("include_subtypes", subtypes.into()),
                    ("node_class_mask", classes.into()),
                    ("result_mask", result.into()),
                ]),
                start..self.at,
                "browse_description",
            )?;
        }
        Ok(())
    }

    pub(super) fn browse_response(&mut self, report: &mut Report) -> Result<()> {
        let count = self.count("ua_browse_results")?;
        report.i("results_count", i64::from(count), self.at - 4..self.at)?;
        for i in 0..count {
            let start = self.at;
            let code = self.u32()?;
            // Do not retain the opaque continuation point or a derivative
            // that could be used to correlate it across sessions.
            let more = self.bytestring()?.is_some_and(|value| !value.is_empty());
            let references = self.count("ua_browse_references")?;
            report.add(
                format!("result[{i}]"),
                Json::object([
                    ("status", code.into()),
                    ("status_severity", names::severity(code).into()),
                    (
                        "status_name",
                        names::status(code).map_or(Json::Null, Json::from),
                    ),
                    ("continuation_point_present", more.into()),
                    ("references_count", references.to_string().into()),
                ]),
                start..self.at,
                "browse_result_header",
            )?;
            for j in 0..references {
                let start = self.at;
                let kind = self.node_id(false, true)?.0;
                let forward = self.u8()? != 0;
                let node = self.node_id(true, true)?.0;
                let browse_name = self.qname(true)?;
                let display = self.localized(true)?;
                let class = self.u32()?;
                let definition = self.node_id(true, true)?.0;
                report.add(
                    format!("result[{i}].reference[{j}]"),
                    Json::object([
                        ("reference_type", kind),
                        ("is_forward", forward.into()),
                        ("node", node),
                        ("browse_name", browse_name),
                        ("display_name", display),
                        ("node_class", class.into()),
                        ("type_definition", definition),
                    ]),
                    start..self.at,
                    "browse_reference_description",
                )?;
            }
        }
        self.diagnostics(report)
    }
}
