use std::collections::{BTreeMap, HashSet, VecDeque};

use super::fec::{RepairRow, encode_repair, rebuild, repair_seed, symbol_size};
use super::stream_wire::{HeldStripe, STRIPE_MAX, Tally};

pub(crate) const SEND_STRIPE_MAX: usize = 64;
const MAX_STRIPE_SPAN: u64 = 4 * (STRIPE_MAX as u64);
const MAX_RECV_SETS: usize = 512;

pub(crate) struct RecvStripe {
    pub(crate) span: u64,
    pub(crate) k: usize,
    pub(crate) e: usize,
    pub(crate) uncut: bool,
    pub(crate) whole: bool,
    pub(crate) packets: BTreeMap<usize, Vec<u8>>,
    pub(crate) repairs: Vec<(u32, Vec<u8>)>,
    pub(crate) seen_seeds: HashSet<u32>,
}

impl RecvStripe {
    fn new(_first: u64, _brief: bool) -> Self {
        Self {
            span: 0,
            k: 0,
            e: 0,
            uncut: false,
            whole: false,
            packets: BTreeMap::new(),
            repairs: Vec::new(),
            seen_seeds: HashSet::new(),
        }
    }

    fn try_solve(&mut self) -> Option<Vec<Vec<u8>>> {
        if self.k == 0 || self.whole {
            return None;
        }
        if self.packets.len() >= self.k {
            self.whole = true;
            self.packets.clear();
            self.repairs.clear();
            return Some(Vec::new());
        }
        let cut = if self.uncut { 1 } else { 2 };
        let missing = self.k - self.packets.len();
        if self.repairs.len() < cut * missing {
            return None;
        }
        let mut symbols: Vec<Option<&[u8]>> = vec![None; cut * self.k];
        for (&idx, pkt) in &self.packets {
            if idx >= self.k {
                continue;
            }
            if self.uncut {
                if let Some(slot) = symbols.get_mut(idx) {
                    *slot = Some(pkt.as_slice());
                }
            } else if let Some((lo, hi)) = pkt.split_at_checked(pkt.len().div_ceil(2)) {
                if let Some(slot) = symbols.get_mut(2 * idx) {
                    *slot = Some(lo);
                }
                if let Some(slot) = symbols.get_mut(2 * idx + 1) {
                    *slot = Some(hi);
                }
            }
        }
        let rows: Vec<RepairRow<'_>> = self
            .repairs
            .iter()
            .map(|(seed, coded)| RepairRow {
                seed: *seed,
                coded: coded.as_slice(),
                mixed: true,
            })
            .collect();
        let recovered = rebuild(&symbols, &rows, self.e)?;
        let mut rebuilt = Vec::with_capacity(missing);
        if self.uncut {
            for (_, pkt) in recovered {
                rebuilt.push(pkt);
            }
        } else {
            let mut halves: BTreeMap<usize, Vec<u8>> = recovered.into_iter().collect();
            for idx in 0..self.k {
                if let Some(first_half) = halves.remove(&(2 * idx)) {
                    let mut full = first_half;
                    if let Some(second_half) = halves.remove(&(2 * idx + 1)) {
                        full.extend_from_slice(&second_half);
                    }
                    rebuilt.push(full);
                }
            }
        }
        self.whole = true;
        self.packets.clear();
        self.repairs.clear();
        Some(rebuilt)
    }
}

pub(crate) struct RecvTracker {
    pub(crate) watermark: u64,
    pub(crate) next: u64,
    pub(crate) largest: u64,
    pub(crate) settled: u64,
    seen: HashSet<u64>,
    sets: BTreeMap<u64, RecvStripe>,
}

impl RecvTracker {
    pub(crate) fn new() -> Self {
        Self {
            watermark: 1,
            next: 1,
            largest: 0,
            settled: 1,
            seen: HashSet::new(),
            sets: BTreeMap::new(),
        }
    }

    pub(crate) fn advance_watermark(&mut self, w: u64) {
        if w <= self.watermark {
            return;
        }
        self.watermark = w;
        if self.next < w {
            self.next = w;
            self.advance_next();
        }
        self.seen.retain(|&pn| pn >= self.next);
        self.sets.retain(|&first, _| first >= w);
    }

    pub(crate) fn mark_received(&mut self, pn: u64) -> bool {
        if pn == 0 {
            return false;
        }
        if pn < self.next || !self.seen.insert(pn) {
            return false;
        }
        if pn > self.largest {
            self.largest = pn;
        }
        self.advance_next();
        if self.next > self.settled {
            self.settled = self.next;
        }
        true
    }

    fn advance_next(&mut self) {
        while self.seen.remove(&self.next) {
            self.next += 1;
        }
        self.sets.retain(|&first, set| {
            first >= self.next || (!set.whole && first + set.span >= self.next)
        });
    }

    pub(crate) fn settle_all(&mut self) {
        if self.largest >= self.settled {
            self.settled = self.largest + 1;
        }
    }

    pub(crate) fn add_member(
        &mut self,
        first: u64,
        index: usize,
        brief: bool,
        own_part: &[u8],
    ) -> Vec<Vec<u8>> {
        if first == 0 || first < self.watermark || index >= STRIPE_MAX {
            return Vec::new();
        }
        if self.sets.len() >= MAX_RECV_SETS && !self.sets.contains_key(&first) {
            return Vec::new();
        }
        let set = self
            .sets
            .entry(first)
            .or_insert_with(|| RecvStripe::new(first, brief));
        if set.whole {
            return Vec::new();
        }
        set.packets
            .entry(index)
            .or_insert_with(|| own_part.to_vec());
        set.try_solve().unwrap_or_default()
    }

    #[allow(clippy::too_many_arguments, reason = "repair frame fields")]
    pub(crate) fn add_repair(
        &mut self,
        first: u64,
        span: u64,
        k: usize,
        seed: u32,
        brief: bool,
        uncut: bool,
        coded: &[u8],
    ) -> Vec<Vec<u8>> {
        if first == 0
            || first < self.watermark
            || k == 0
            || k > STRIPE_MAX
            || span >= MAX_STRIPE_SPAN
            || (k as u64) > span + 1
            || coded.is_empty()
        {
            return Vec::new();
        }
        if first < self.next && !self.sets.contains_key(&first) {
            return Vec::new();
        }
        if self.sets.len() >= MAX_RECV_SETS && !self.sets.contains_key(&first) {
            return Vec::new();
        }
        let set = self
            .sets
            .entry(first)
            .or_insert_with(|| RecvStripe::new(first, brief));
        if set.whole {
            return Vec::new();
        }
        if set.uncut && !uncut && !brief {
            set.k = 0;
            set.repairs.clear();
            set.seen_seeds.clear();
        }
        if set.k == 0 {
            set.span = span;
            set.k = k;
            set.e = coded.len();
            set.uncut = uncut;
        }
        if set.span != span
            || set.k != k
            || set.e != coded.len()
            || set.uncut != uncut
            || set.repairs.len() >= 2 * k + 8
        {
            return Vec::new();
        }
        if !set.seen_seeds.insert(seed) {
            return Vec::new();
        }
        set.repairs.push((seed, coded.to_vec()));
        set.try_solve().unwrap_or_default()
    }

    pub(crate) fn build_tally(&self) -> Option<Tally> {
        if self.largest == 0 {
            return None;
        }
        let mut stripes = Vec::new();
        let mut more = false;
        for (&first, set) in &self.sets {
            if first == 0 || first > self.largest {
                continue;
            }
            if stripes.len() >= 32 {
                more = true;
                break;
            }
            stripes.push(HeldStripe {
                first,
                whole: set.whole,
                packets: set.packets.len(),
                repairs: set.repairs.len(),
            });
        }
        Some(Tally {
            largest: self.largest,
            settled: self.settled.clamp(1, self.largest + 1),
            next: self.next.clamp(1, self.largest + 1),
            stripes,
            more,
        })
    }
}

pub(crate) struct OutRepair {
    pub(crate) first: u64,
    pub(crate) span: u64,
    pub(crate) k: usize,
    pub(crate) seed: u32,
    pub(crate) coded: Vec<u8>,
}

pub(crate) struct SendStripe {
    pub(crate) first: u64,
    pub(crate) last: u64,
    pub(crate) packets: Vec<Vec<u8>>,
    pub(crate) closed: bool,
    pub(crate) done: bool,
    pub(crate) next_r: usize,
    pub(crate) repairs_sent: usize,
}

impl SendStripe {
    fn new(first: u64) -> Self {
        Self {
            first,
            last: first,
            packets: Vec::new(),
            closed: false,
            done: false,
            next_r: 0,
            repairs_sent: 0,
        }
    }

    fn make_repairs(&mut self, count: usize) -> Vec<OutRepair> {
        let k = self.packets.len();
        if k == 0 || count == 0 {
            return Vec::new();
        }
        let mut halves: Vec<&[u8]> = Vec::with_capacity(2 * k);
        for pkt in &self.packets {
            if let Some((lo, hi)) = pkt.split_at_checked(pkt.len().div_ceil(2)) {
                halves.push(lo);
                halves.push(hi);
            }
        }
        let e = symbol_size(&halves);
        let span = self.last.saturating_sub(self.first);
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let seed = repair_seed(0, self.next_r);
            self.next_r += 1;
            self.repairs_sent += 1;
            let coded = encode_repair(&halves, e, seed, true);
            out.push(OutRepair {
                first: self.first,
                span,
                k,
                seed,
                coded,
            });
        }
        out
    }
}

pub(crate) struct SendTracker {
    stripes: VecDeque<SendStripe>,
    pub(crate) watermark: u64,
}

impl SendTracker {
    pub(crate) fn new() -> Self {
        Self {
            stripes: VecDeque::new(),
            watermark: 1,
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.stripes.is_empty()
    }

    pub(crate) fn next_member(&mut self, pn: u64) -> (u64, usize) {
        let need_new = match self.stripes.back() {
            Some(s) if !s.closed && s.packets.len() < SEND_STRIPE_MAX => {
                pn.saturating_sub(s.first) >= MAX_STRIPE_SPAN
            }
            _ => true,
        };
        if need_new {
            if let Some(prev) = self.stripes.back_mut() {
                prev.closed = true;
            }
            self.stripes.push_back(SendStripe::new(pn));
        }
        self.stripes
            .back()
            .map_or((pn, 0), |s| (s.first, s.packets.len()))
    }

    pub(crate) fn record_packet(&mut self, pn: u64, own_part: Vec<u8>) {
        if let Some(s) = self.stripes.back_mut() {
            s.last = pn;
            s.packets.push(own_part);
            if s.packets.len() >= SEND_STRIPE_MAX {
                s.closed = true;
            }
        }
    }

    pub(crate) fn close_open(&mut self) {
        if let Some(s) = self.stripes.back_mut() {
            s.closed = true;
        }
    }

    pub(crate) fn on_tally(&mut self, tally: &Tally, next_pn: u64) -> (bool, Vec<OutRepair>) {
        let mut progressed = false;
        let mut repairs = Vec::new();
        for s in &mut self.stripes {
            if s.done {
                continue;
            }
            if s.last < tally.next {
                s.done = true;
                progressed = true;
                continue;
            }
            let reported = tally.stripes.iter().find(|h| h.first == s.first);
            if let Some(h) = reported {
                if h.whole {
                    s.done = true;
                    progressed = true;
                    continue;
                }
                if s.closed && tally.settled > s.last {
                    let missing = s.packets.len().saturating_sub(h.packets);
                    let need_total = 2 * missing;
                    if need_total > h.repairs && s.repairs_sent < need_total + 4 {
                        let send = (need_total - h.repairs).min(8);
                        repairs.extend(s.make_repairs(send));
                    }
                }
            } else if s.closed
                && !tally.more
                && tally.settled > s.last
                && s.repairs_sent < 2 * s.packets.len() + 4
            {
                let send = (2 * s.packets.len()).min(4);
                repairs.extend(s.make_repairs(send));
            }
        }
        while self.stripes.front().is_some_and(|s| s.done) {
            self.stripes.pop_front();
        }
        let new_wm = self.stripes.front().map_or(next_pn.max(1), |s| s.first);
        if new_wm > self.watermark {
            self.watermark = new_wm;
            progressed = true;
        }
        (progressed, repairs)
    }

    pub(crate) fn pto_repairs(&mut self) -> Vec<OutRepair> {
        self.close_open();
        let Some(oldest) = self.stripes.front_mut() else {
            return Vec::new();
        };
        if oldest.done || oldest.packets.is_empty() {
            return Vec::new();
        }
        oldest.make_repairs(2)
    }
}
