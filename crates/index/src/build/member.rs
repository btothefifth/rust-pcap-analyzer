//! A member shares the ordinary packet walk, frame partition and external
//! sorts. Only logical interface mapping, birth coordinates and the final
//! disposition of the ledger differ from an isolated capture.
use super::*;
use crate::chain::{
    bad,
    declaration::{Header, Member},
    Digest,
};
pub(crate) const SEGMENT_SCHEMA: &str = "pcap-evidence.session-segment.v1";

#[derive(Clone, Copy)]
pub(super) struct Birth {
    pub member: u32,
    pub frame: u64,
    pub source: Digest,
}

pub(super) struct Origins {
    pub object: crate::ObjectIdentity,
    pub epoch: Digest,
    pub member: u32,
    pub base: u64,
    pub prior: BTreeMap<u64, Birth>,
}

impl Origins {
    pub(super) fn birth(&self, global: u64, source: Digest) -> Result<Birth> {
        if global <= self.base {
            self.prior
                .get(&global)
                .copied()
                .ok_or_else(|| bad("checkpoint_birth"))
        } else {
            Ok(Birth {
                member: self.member,
                frame: global - self.base,
                source,
            })
        }
    }
}

pub(crate) struct Carry {
    pub(super) ledger: Ledger,
    pub(super) births: BTreeMap<u64, Birth>,
    pub(crate) through: u64,
    pub(crate) last_ns: Option<i128>,
    /// The same for each side of the declared lines.
    pub(super) sides: BTreeMap<u32, i128>,
}

impl Carry {
    pub(crate) fn forgotten(&self) -> u64 {
        self.ledger.forgotten_predecessors
    }
    pub(crate) fn new(config: &IndexConfig) -> Self {
        Self {
            ledger: Ledger::new(config),
            births: BTreeMap::new(),
            through: 0,
            last_ns: None,
            sides: BTreeMap::new(),
        }
    }

    pub(super) fn update_births(&mut self, identity: &Identity) -> Result<()> {
        let origins = identity.chain.as_ref().ok_or_else(|| bad("chain_origin"))?;
        self.births = self
            .ledger
            .live_births()
            .into_iter()
            .map(|id| Ok((id, origins.birth(id, identity.source)?)))
            .collect::<Result<_>>()?;
        Ok(())
    }

    pub(crate) fn encode(&self, e: &mut IndexEncoder) -> Result<()> {
        e.u64(self.through);
        e.option_i128(self.last_ns);
        e.u64(self.births.len() as u64);
        for (&id, birth) in &self.births {
            e.u64(id);
            e.u32(birth.member);
            e.u64(birth.frame);
            e.hash(&birth.source);
        }
        self.ledger.encode_state(e)
    }

    pub(crate) fn decode(
        d: &mut Decoder<'_, IndexCodec>,
        config: &IndexConfig,
        member: u32,
    ) -> Result<Self> {
        let through = d.u64()?;
        let last_ns = d.option_i128()?;
        let count = d.u64()?;
        if count > config.max_sessions.saturating_mul(3) as u64 {
            return Err(bad("checkpoint_births"));
        }
        let mut births = BTreeMap::new();
        for _ in 0..count {
            let id = d.u64()?;
            let b = Birth {
                member: d.u32()?,
                frame: d.u64()?,
                source: d.hash()?,
            };
            if b.member == 0
                || b.member > member
                || b.frame == 0
                || b.frame > id
                || id > through
                || births.insert(id, b).is_some()
            {
                return Err(bad("checkpoint_birth"));
            }
        }
        let ledger = Ledger::decode_state(d, config, through)?;
        if ledger.live_births().into_iter().ne(births.keys().copied()) {
            return Err(bad("checkpoint_births"));
        }
        Ok(Self {
            ledger,
            births,
            through,
            last_ns,
            sides: BTreeMap::new(),
        })
    }

    /// What a chain with lines keeps besides.
    pub(crate) fn encode_sides(&self, e: &mut IndexEncoder) {
        e.u32(self.sides.len() as u32);
        for (side, last) in &self.sides {
            e.u32(*side);
            e.option_i128(Some(*last));
        }
    }

    pub(crate) fn decode_sides(
        &mut self,
        d: &mut Decoder<'_, IndexCodec>,
        header: &Header,
    ) -> Result<()> {
        for _ in 0..d.u32()? {
            let (side, last) = (d.u32()?, d.option_i128()?);
            let known = header.line(side).is_some();
            let last = last
                .filter(|_| known)
                .ok_or_else(|| bad("checkpoint_sides"))?;
            if self.sides.insert(side, last).is_some() {
                return Err(bad("checkpoint_sides"));
            }
        }
        Ok(())
    }
}

pub(crate) struct Rotation<'a> {
    pub header: &'a Header,
    pub member: &'a Member,
    pub state: Carry,
    pub run: Digest,
    pub used: u64,
    pub clock_boundary: bool,
}

impl Rotation<'_> {
    pub(super) fn take_state(&mut self, config: &IndexConfig) -> Carry {
        let mut state = std::mem::replace(&mut self.state, Carry::new(config));
        state.ledger.set_lines(&self.header.lines);
        state.ledger.mark_rotation(state.last_ns);
        state
    }
}

/// Scratch files are private until an immutable directory is published.
pub(crate) struct Stage {
    work: Work,
    pub(crate) dir: PathBuf,
}

impl Stage {
    pub(crate) fn new(root: &Path) -> Result<Self> {
        create_durable(&root.join("work"))?;
        let work = Work::create(root)?;
        Ok(Self {
            dir: work.path.join("out"),
            work,
        })
    }

    pub(crate) fn index(
        &self,
        config: &IndexConfig,
        source: &Path,
        r: &mut Rotation<'_>,
    ) -> Result<(u64, Digest)> {
        if fs::metadata(source)?.len() > config.max_source_bytes {
            return Err(Error::limit("source_bytes"));
        }
        refuse_compressed(source)?;
        let (_, bytes, digest) = pass(
            source,
            &self.work.path,
            config,
            &mut |_| Ok(()),
            Some(r),
            DiskBudget::new(config.max_work_bytes),
        )?;
        if r.member.expected_sha256.is_some_and(|h| h != digest) {
            return Err(Error::new(
                ErrorCode::SourceMismatch,
                r.member.sequence as u64,
                "member_sha256",
                "member differs from its declaration",
            ));
        }
        Ok((bytes, digest))
    }

    pub(crate) fn bind(
        &self,
        root: &Path,
        config: &IndexConfig,
        bytes: u64,
        digest: &Digest,
    ) -> Result<()> {
        for folder in ["versions", "runs", "chain-versions"] {
            create_durable(&root.join(folder))?;
        }
        bind_version(
            root,
            &self.work.path,
            config,
            bytes,
            digest,
            &mut |_| Ok(()),
        )?;
        // Keep an independent name for a version claimed by a chain. Single
        // capture publication can then detect a lost binding in constant time.
        let file = chain_binding(root, config)?;
        match fs::hard_link(binding_path(root, config)?, &file) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                if publish::read_bounded(&file, 40)? != binding_bytes(bytes, digest) {
                    return Err(version_mismatch());
                }
            }
            Err(e) => return Err(e.into()),
        }
        publish::sync_directory(&root.join("chain-versions"))?;
        Ok(())
    }

    pub(crate) fn gap(&self, config: &IndexConfig, r: &mut Rotation<'_>) -> Result<()> {
        let c = &mut r.state;
        c.ledger.set_lines(&r.header.lines);
        c.ledger.mark_rotation(c.last_ns);
        c.ledger.boundary()?;
        let budget = DiskBudget::new(config.max_work_bytes);
        let mut closures = Charged::create(&self.dir.join(SESSIONS), &budget)?;
        let id = Identity {
            capture_point: config.capture_point_bytes()?,
            source: [0; 32],
            chain: Some(Origins {
                object: config.object.clone(),
                epoch: r.header.epoch,
                member: r.member.sequence,
                base: c.through,
                prior: std::mem::take(&mut c.births),
            }),
        };
        for session in c.ledger.take_ended() {
            let digest = id.of(
                session.birth_frame,
                &scope_key(session.protocol, &session.key)?,
            )?;
            let row = Json::object([
                ("schema", "pcap-evidence.session-closure.v1".into()),
                ("identity", hex::encode(&digest).into()),
                ("member", r.member.sequence.into()),
                ("coverage", "chain_gap".into()),
            ]);
            closures.write_all(row.encode().as_bytes())?;
            closures.write_all(b"\n")?;
        }
        closures.finish()?;
        c.last_ns = None;
        c.sides.clear();
        c.update_births(&id)?;
        r.used = budget.used();
        Ok(())
    }
}

pub(crate) fn hash(path: &Path) -> Result<Digest> {
    Ok(digest_output(path)?.sha256)
}
