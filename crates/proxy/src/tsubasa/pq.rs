use std::collections::{HashMap, HashSet};
use std::io;

use ml_kem::ml_kem_768::DecapsulationKey;
use rand::RngExt;

use super::crypto::{
    HS_MAX, HS_PAD_TO, HYBRID_KEM_CIPHER_SIZE, OVERHEAD, Session, mlkem_decapsulate, mlkem_generate,
};
use super::fec::{RepairRow, encode_repair, rebuild, repair_seed};
use super::frame::{
    KEM_CIPHER_REPAIR, KEM_CIPHER_SOURCE, KEM_HAVE, KEM_HDR, KEM_KEY_REPAIR, KEM_KEY_SOURCE,
    TYPE_NONE, build_kem, parse_kem,
};
use crate::util::invalid_data;

const PQ_FRAME: usize = HS_PAD_TO - OVERHEAD;
const PQ_FRAME_MAX: usize = HS_MAX - OVERHEAD;
const PQ_SYMBOL: usize = PQ_FRAME - KEM_HDR - 2;
const PQ_EXTRA: usize = 8;

fn pq_pad() -> usize {
    rand::rng().random_range(PQ_FRAME..=PQ_FRAME_MAX)
}

pub(crate) struct PqExchange {
    dk: DecapsulationKey,
    ek: Vec<u8>,
    key_frames: Vec<Vec<u8>>,
    key_n: usize,
    key_next: usize,
    ct_n: usize,
    ct_got: HashMap<usize, Vec<u8>>,
    ct_repairs: Vec<(u32, Vec<u8>)>,
    ct_seeds: HashSet<u32>,
    try_count: u8,
}

impl PqExchange {
    pub(crate) fn new() -> Self {
        let (dk, ek) = mlkem_generate();
        let key_n = ek.len().div_ceil(PQ_SYMBOL);
        let mut padded = Vec::with_capacity(key_n * PQ_SYMBOL);
        padded.extend_from_slice(&ek);
        padded.resize(key_n * PQ_SYMBOL, 0);
        let sources: Vec<&[u8]> = padded
            .as_chunks::<PQ_SYMBOL>()
            .0
            .iter()
            .map(<[u8; PQ_SYMBOL]>::as_slice)
            .collect();
        let mut key_frames = Vec::with_capacity(2 * key_n + PQ_EXTRA);
        for (idx, src) in sources.iter().enumerate() {
            key_frames.push(build_kem(
                KEM_KEY_SOURCE,
                key_n as u8,
                idx as u8,
                0,
                src,
                pq_pad(),
            ));
        }
        let sym_e = PQ_SYMBOL + 2;
        for r in 0..(key_n + PQ_EXTRA) {
            let seed = repair_seed(0, r);
            let coded = encode_repair(&sources, sym_e, seed, false);
            key_frames.push(build_kem(
                KEM_KEY_REPAIR,
                key_n as u8,
                0,
                seed,
                &coded,
                pq_pad(),
            ));
        }
        let ct_n = HYBRID_KEM_CIPHER_SIZE.div_ceil(PQ_SYMBOL);
        Self {
            dk,
            ek,
            key_frames,
            key_n,
            key_next: 0,
            ct_n,
            ct_got: HashMap::new(),
            ct_repairs: Vec::new(),
            ct_seeds: HashSet::new(),
            try_count: 0,
        }
    }

    fn take_sealed(&mut self, session: &Session, count: usize) -> io::Result<Vec<Vec<u8>>> {
        let pad_extra = OVERHEAD.saturating_sub(session.overhead());
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let Some(base) = self.key_frames.get(self.key_next % self.key_frames.len()) else {
                break;
            };
            let mut frame = base.clone();
            self.key_next += 1;
            if pad_extra > 0 {
                frame.resize(frame.len() + pad_extra, 0);
            }
            let (sealed, _) = session.seal(&frame, true)?;
            out.push(sealed);
        }
        Ok(out)
    }

    pub(crate) fn initial_flight(&mut self, session: &Session) -> io::Result<Vec<Vec<u8>>> {
        let count = 2 * self.key_n + rand::rng().random_range(0..=(PQ_EXTRA / 2));
        self.take_sealed(session, count)
    }

    pub(crate) fn tick(&mut self, session: &Session) -> io::Result<Vec<Vec<u8>>> {
        let held = (self.ct_got.len() + self.ct_seeds.len()).min(self.ct_n.saturating_sub(1));
        let mut out = if held == 0 {
            self.take_sealed(session, self.key_n.div_ceil(2))?
        } else {
            Vec::new()
        };
        self.try_count = self.try_count.wrapping_add(1);
        let pad_extra = OVERHEAD.saturating_sub(session.overhead());
        let mut have = build_kem(
            KEM_HAVE,
            held as u8,
            self.try_count,
            0,
            &[],
            pq_pad() + pad_extra,
        );
        if pad_extra > 0 && have.len() < PQ_FRAME + pad_extra {
            have.resize(PQ_FRAME + pad_extra, 0);
        }
        let (sealed, _) = session.seal(&have, true)?;
        out.push(sealed);
        Ok(out)
    }

    pub(crate) fn on_kem_body(
        &mut self,
        session: &Session,
        body: &[u8],
    ) -> io::Result<Option<Vec<u8>>> {
        let kf = parse_kem(body)?;
        if usize::from(kf.n) != self.ct_n {
            return Ok(None);
        }
        match kf.kind {
            KEM_CIPHER_SOURCE => {
                let idx = usize::from(kf.idx);
                if kf.data.len() == PQ_SYMBOL && idx < self.ct_n {
                    self.ct_got.entry(idx).or_insert_with(|| kf.data.to_vec());
                }
            }
            KEM_CIPHER_REPAIR => {
                if kf.data.len() == PQ_SYMBOL + 2 && self.ct_seeds.insert(kf.seed) {
                    self.ct_repairs.push((kf.seed, kf.data.to_vec()));
                }
            }
            _ => return Ok(None),
        }
        if self.ct_got.len() < self.ct_n && self.ct_got.len() + self.ct_repairs.len() >= self.ct_n {
            let have: Vec<Option<&[u8]>> = (0..self.ct_n)
                .map(|i| self.ct_got.get(&i).map(Vec::as_slice))
                .collect();
            let rows: Vec<RepairRow<'_>> = self
                .ct_repairs
                .iter()
                .map(|(seed, coded)| RepairRow {
                    seed: *seed,
                    coded: coded.as_slice(),
                    mixed: false,
                })
                .collect();
            if let Some(recovered) = rebuild(&have, &rows, PQ_SYMBOL + 2) {
                for (idx, sym) in recovered {
                    if sym.len() == PQ_SYMBOL {
                        self.ct_got.insert(idx, sym);
                    }
                }
            }
        }
        if self.ct_got.len() < self.ct_n {
            return Ok(None);
        }
        let mut ct = Vec::with_capacity(self.ct_n * PQ_SYMBOL);
        for i in 0..self.ct_n {
            let piece = self
                .ct_got
                .get(&i)
                .ok_or_else(|| invalid_data("tsubasa missing kem ct piece"))?;
            ct.extend_from_slice(piece);
        }
        ct.truncate(HYBRID_KEM_CIPHER_SIZE);
        let shared = mlkem_decapsulate(&self.dk, &ct)?;
        let mut transcript = Vec::with_capacity(self.ek.len() + ct.len());
        transcript.extend_from_slice(&self.ek);
        transcript.extend_from_slice(&ct);
        session.upgrade(&shared, &transcript, false)?;
        let (confirm, _) = session.seal(&[TYPE_NONE], false)?;
        Ok(Some(confirm))
    }
}
