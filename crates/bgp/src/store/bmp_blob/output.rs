//! Exact output preflight and borrowed streaming; convenience JSON trees are separate.
use super::BmpReplayArchive;
use crate::render::store::rib::project_rib;
use crate::store::mrt_blob::output::Projection;
use pcap_evidence_core::depth::bad;
use pcap_evidence_core::{Error, Result};
use std::io::Write;
#[derive(Clone, Copy)]
enum OutputKind<'a> {
    Archive,
    Session(&'a str),
    Export,
    Rib(Option<&'a str>),
}

impl BmpReplayArchive {
    fn project_export(&self, out: &mut Projection<'_>) -> Result<()> {
        out.value(self.export_header())?;
        out.raw("\n")?;
        for record in &self.batch.records {
            self.project_export_record(record, out)?;
            out.raw("\n")?;
        }
        for event in &self.bmp_events {
            out.value_ref(event.json())?;
            out.raw("\n")?;
        }
        for (index, observation) in self.state.observations().iter().enumerate() {
            self.project_observation(index, observation, true, out)?;
            out.raw("\n")?;
        }
        self.project_rib_export(out)?;
        out.raw("\n")
    }
    pub fn encoded_len_bounded(&self, maximum: usize) -> Result<usize> {
        let mut out = Projection::new(None, maximum);
        self.project(&mut out)?;
        Ok(out.used())
    }
    fn encode_projection(
        &self,
        maximum: usize,
        session: Option<&str>,
        export: bool,
    ) -> Result<String> {
        let project = |out: &mut Projection<'_>| match (session, export) {
            (Some(session), _) => self.project_session(session, out),
            (_, true) => self.project_export(out),
            _ => self.project(out),
        };
        let mut measure = Projection::new(None, maximum);
        project(&mut measure)?;
        let expected = measure.used();
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(expected)
            .map_err(|_| Error::limit("bmp_output_allocation"))?;
        let mut out = Projection::new(Some(&mut bytes), expected);
        project(&mut out)?;
        if out.used() != expected {
            return Err(bad("bmp_output", 0, "projection size changed"));
        }
        String::from_utf8(bytes).map_err(|_| bad("bmp_output", 0, "JSON projection is not UTF-8"))
    }
    pub fn encode_json(&self, maximum: usize) -> Result<String> {
        self.encode_projection(maximum, None, false)
    }
    pub fn encode_session_query_bounded(&self, session: &str, maximum: usize) -> Result<String> {
        self.encode_projection(maximum, Some(session), false)
    }
    pub fn export_ndjson(&self, maximum: usize) -> Result<String> {
        self.encode_projection(maximum, None, true)
    }
    fn write_projection(
        &self,
        writer: &mut dyn Write,
        maximum: usize,
        kind: OutputKind<'_>,
        newline: bool,
    ) -> Result<usize> {
        let project = |out: &mut Projection<'_>| -> Result<()> {
            match kind {
                OutputKind::Rib(session) => project_rib(&self.bmp_rib, session, out)?,
                OutputKind::Session(session) => self.project_session(session, out)?,
                OutputKind::Export => self.project_export(out)?,
                OutputKind::Archive => self.project(out)?,
            }
            if newline {
                out.raw("\n")?;
            }
            Ok(())
        };
        let mut measure = Projection::new(None, maximum);
        project(&mut measure)?;
        let expected = measure.used();
        let mut out = Projection::new(Some(writer), expected);
        project(&mut out)?;
        if out.used() != expected {
            return Err(bad("bmp_output", 0, "projection size changed"));
        }
        Ok(out.used())
    }
    pub fn write_json(&self, writer: &mut impl Write, maximum: usize) -> Result<()> {
        self.write_projection(writer, maximum, OutputKind::Archive, false)
            .map(|_| ())
    }
    pub fn write_bounded_line(&self, writer: &mut dyn Write, maximum: usize) -> Result<usize> {
        self.write_projection(writer, maximum, OutputKind::Archive, true)
    }
    pub fn write_session_query_bounded_line(
        &self,
        session: &str,
        writer: &mut dyn Write,
        maximum: usize,
    ) -> Result<usize> {
        self.write_projection(writer, maximum, OutputKind::Session(session), true)
    }
    pub fn write_bmp_rib_bounded_line(
        &self,
        session: Option<&str>,
        writer: &mut dyn Write,
        maximum: usize,
    ) -> Result<usize> {
        self.write_projection(writer, maximum, OutputKind::Rib(session), true)
    }
    pub fn write_export_ndjson(&self, writer: &mut dyn Write, maximum: usize) -> Result<()> {
        self.write_projection(writer, maximum, OutputKind::Export, false)
            .map(|_| ())
    }
}
