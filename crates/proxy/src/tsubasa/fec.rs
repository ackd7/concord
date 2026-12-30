use std::sync::OnceLock;

pub(crate) const SYM_LEN_HDR: usize = 2;
pub(crate) const MAX_GEN_K: usize = 1024;

struct GfTables {
    exp: [u8; 512],
    log: [u8; 256],
    mul: [[u8; 256]; 256],
}

fn gf() -> &'static GfTables {
    static TABLES: OnceLock<GfTables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let mut exp = [0u8; 512];
        let mut log = [0u8; 256];
        let mut x = 1u16;
        for (i, slot) in exp.iter_mut().take(255).enumerate() {
            *slot = x as u8;
            if let Some(ls) = log.get_mut(x as usize) {
                *ls = i as u8;
            }
            x <<= 1;
            if (x & 0x100) != 0 {
                x ^= 0x11D;
            }
        }
        for i in 255..512 {
            if let Some(&v) = exp.get(i - 255)
                && let Some(slot) = exp.get_mut(i)
            {
                *slot = v;
            }
        }
        let mut mul = [[0u8; 256]; 256];
        for (c, row) in mul.iter_mut().enumerate().skip(1) {
            let lc = log.get(c).copied().unwrap_or(0);
            for (v, cell) in row.iter_mut().enumerate().skip(1) {
                let lv = log.get(v).copied().unwrap_or(0);
                *cell = exp
                    .get(usize::from(lc) + usize::from(lv))
                    .copied()
                    .unwrap_or(0);
            }
        }
        GfTables { exp, log, mul }
    })
}

fn ginv(a: u8) -> u8 {
    let t = gf();
    let la = t.log.get(usize::from(a)).copied().unwrap_or(0);
    t.exp.get(255 - usize::from(la)).copied().unwrap_or(0)
}

fn add_mul(dst: &mut [u8], src: &[u8], c: u8) {
    if c == 0 {
        return;
    }
    let Some(row) = gf().mul.get(usize::from(c)) else {
        return;
    };
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d ^= row.get(usize::from(s)).copied().unwrap_or(0);
    }
}

fn scale(v: &mut [u8], c: u8) {
    if c == 1 {
        return;
    }
    if c == 0 {
        v.fill(0);
        return;
    }
    let Some(row) = gf().mul.get(usize::from(c)) else {
        return;
    };
    for b in v.iter_mut() {
        *b = row.get(usize::from(*b)).copied().unwrap_or(0);
    }
}

pub(crate) fn repair_seed(generation: u32, r: usize) -> u32 {
    let mut z = (u64::from(generation) << 32) | u64::from(r as u32);
    z = (z ^ (z >> 33)).wrapping_mul(0xff51_afd7_ed55_8ccd);
    z = (z ^ (z >> 33)).wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    z ^= z >> 33;
    z as u32
}

pub(crate) fn fill_coeffs(dst: &mut [u8], seed: u32, mixed: bool) {
    if mixed {
        fill_coeffs_mixed(dst, seed);
        return;
    }
    let mut s = (u64::from(seed) << 1) | 1;
    for b in dst.iter_mut() {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        let c = s as u8;
        *b = if c == 0 { 1 } else { c };
    }
}

fn fill_coeffs_mixed(dst: &mut [u8], seed: u32) {
    let mut x = u64::from(seed).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    for chunk in dst.chunks_mut(8) {
        x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        for (slot, &b) in chunk.iter_mut().zip(z.to_le_bytes().iter()) {
            *slot = if b == 0 { 1 } else { b };
        }
    }
}

pub(crate) fn symbol_size(sources: &[&[u8]]) -> usize {
    sources
        .iter()
        .map(|s| s.len() + SYM_LEN_HDR)
        .max()
        .unwrap_or(0)
}

fn xor_source_into(acc: &mut [u8], src: &[u8], f: u8) {
    let Some(row) = gf().mul.get(usize::from(f)) else {
        return;
    };
    let len_bytes = (src.len() as u16).to_be_bytes();
    if let Some((hdr, body)) = acc.split_at_mut_checked(SYM_LEN_HDR) {
        for (d, &lb) in hdr.iter_mut().zip(len_bytes.iter()) {
            *d ^= row.get(usize::from(lb)).copied().unwrap_or(0);
        }
        if let Some(dst) = body.get_mut(..src.len()) {
            add_mul(dst, src, f);
        }
    }
}

pub(crate) fn encode_repair(sources: &[&[u8]], e: usize, seed: u32, mixed: bool) -> Vec<u8> {
    let mut coeffs = vec![0u8; sources.len()];
    fill_coeffs(&mut coeffs, seed, mixed);
    let mut coded = vec![0u8; e];
    for (src, &f) in sources.iter().zip(coeffs.iter()) {
        xor_source_into(&mut coded, src, f);
    }
    coded
}

pub(crate) struct RepairRow<'a> {
    pub(crate) seed: u32,
    pub(crate) coded: &'a [u8],
    pub(crate) mixed: bool,
}

pub(crate) fn rebuild(
    have: &[Option<&[u8]>],
    repairs: &[RepairRow<'_>],
    e: usize,
) -> Option<Vec<(usize, Vec<u8>)>> {
    let k = have.len();
    if k == 0 || k > MAX_GEN_K || e < SYM_LEN_HDR {
        return None;
    }
    let missing: Vec<usize> = have
        .iter()
        .enumerate()
        .filter_map(|(i, s)| s.is_none().then_some(i))
        .collect();
    let m = missing.len();
    if m == 0 || repairs.len() < m {
        return None;
    }
    let InvertedSystem { inv, rows, picked } = invert_system(k, &missing, repairs, e)?;
    let mut rhs: Vec<Vec<u8>> = Vec::with_capacity(m);
    for (r_idx, &coded) in picked.iter().enumerate() {
        let mut acc = coded.to_vec();
        let coeff_row = rows.get(r_idx)?;
        for (src_opt, &f) in have.iter().zip(coeff_row.iter()) {
            if let Some(src) = src_opt
                && f != 0
            {
                xor_source_into(&mut acc, src, f);
            }
        }
        rhs.push(acc);
    }
    let mut out = Vec::with_capacity(m);
    for (t_idx, &miss_idx) in missing.iter().enumerate() {
        let mut sym = vec![0u8; e];
        let inv_row = inv.get(t_idx)?;
        for (rhs_row, &coeff) in rhs.iter().zip(inv_row.iter()) {
            add_mul(&mut sym, rhs_row, coeff);
        }
        let [hi, lo, rest @ ..] = sym.as_slice() else {
            return None;
        };
        let n = usize::from(u16::from_be_bytes([*hi, *lo]));
        let slice = rest.get(..n)?;
        out.push((miss_idx, slice.to_vec()));
    }
    Some(out)
}

struct InvertedSystem<'a> {
    inv: Vec<Vec<u8>>,
    rows: Vec<Vec<u8>>,
    picked: Vec<&'a [u8]>,
}

fn invert_system<'a>(
    k: usize,
    missing: &[usize],
    repairs: &[RepairRow<'a>],
    e: usize,
) -> Option<InvertedSystem<'a>> {
    let m = missing.len();
    let mut basis: Vec<Vec<u8>> = Vec::with_capacity(m);
    let mut lead: Vec<usize> = Vec::with_capacity(m);
    let mut ops: Vec<Vec<u8>> = Vec::with_capacity(m);
    let mut rows: Vec<Vec<u8>> = Vec::with_capacity(m);
    let mut picked: Vec<&[u8]> = Vec::with_capacity(m);

    for rep in repairs {
        if rep.coded.len() != e {
            continue;
        }
        let mut c = vec![0u8; k];
        fill_coeffs(&mut c, rep.seed, rep.mixed);
        let mut red: Vec<u8> = missing
            .iter()
            .map(|&idx| c.get(idx).copied().unwrap_or(0))
            .collect();
        let mut row = vec![0u8; m];
        if let Some(slot) = row.get_mut(basis.len()) {
            *slot = 1;
        }
        for (j, br) in basis.iter().enumerate() {
            let lj = lead.get(j).copied()?;
            let f = red.get(lj).copied()?;
            if f != 0 {
                add_mul(&mut red, br, f);
                if let (Some(dst), Some(src)) =
                    (row.get_mut(..=j), ops.get(j).and_then(|o| o.get(..=j)))
                {
                    add_mul(dst, src, f);
                }
            }
        }
        let Some(col) = red.iter().position(|&v| v != 0) else {
            continue;
        };
        let unit = ginv(red.get(col).copied()?);
        scale(&mut red, unit);
        if let Some(prefix) = row.get_mut(..=basis.len()) {
            scale(prefix, unit);
        }
        basis.push(red);
        lead.push(col);
        ops.push(row);
        rows.push(c);
        picked.push(rep.coded);
        if picked.len() == m {
            break;
        }
    }
    if picked.len() < m {
        return None;
    }
    for i in (0..m).rev() {
        for j in (i + 1)..m {
            let lj = lead.get(j).copied()?;
            let v = basis.get(i).and_then(|b| b.get(lj)).copied()?;
            if v != 0 {
                let oj = ops.get(j)?.clone();
                if let Some(oi) = ops.get_mut(i) {
                    add_mul(oi, &oj, v);
                }
            }
        }
    }
    let mut inv = vec![Vec::new(); m];
    for (i, &col) in lead.iter().enumerate() {
        if let (Some(dst), Some(src)) = (inv.get_mut(col), ops.get_mut(i)) {
            *dst = std::mem::take(src);
        }
    }
    Some(InvertedSystem { inv, rows, picked })
}
