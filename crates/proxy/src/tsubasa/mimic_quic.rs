use std::collections::BTreeMap;
use std::io;

use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::hkdf::Prk;

use super::crypto::{hkdf_expand_prk, hkdf_extract};
use crate::util::invalid_data;

const INITIAL_SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

pub(super) struct InitialKeys {
    aead: LessSafeKey,
    iv: [u8; 12],
    hp: Aes128,
}

impl InitialKeys {
    pub(super) fn derive_pair(dcid: &[u8]) -> io::Result<(Self, Self)> {
        let initial_secret = hkdf_extract(&INITIAL_SALT_V1, dcid);
        Ok((
            Self::for_label(&initial_secret, "client in")?,
            Self::for_label(&initial_secret, "server in")?,
        ))
    }

    fn for_label(prk: &Prk, label: &str) -> io::Result<Self> {
        let mut secret = [0u8; 32];
        expand_tls_label(prk, label, &mut secret)?;
        let sec_prk = Prk::new_less_safe(aws_lc_rs::hkdf::HKDF_SHA256, &secret);
        let mut key = [0u8; 16];
        let mut iv = [0u8; 12];
        let mut hp = [0u8; 16];
        expand_tls_label(&sec_prk, "quic key", &mut key)?;
        expand_tls_label(&sec_prk, "quic iv", &mut iv)?;
        expand_tls_label(&sec_prk, "quic hp", &mut hp)?;
        let unbound = UnboundKey::new(&AES_128_GCM, &key)
            .map_err(|_| invalid_data("tsubasa invalid quic initial key"))?;
        Ok(Self {
            aead: LessSafeKey::new(unbound),
            iv,
            hp: Aes128::new(&hp.into()),
        })
    }

    fn header_mask(&self, sample: &[u8]) -> [u8; 5] {
        aes_hp_mask(&self.hp, sample)
    }

    fn nonce(&self, pn: u64) -> Nonce {
        let mut n = self.iv;
        let pb = pn.to_be_bytes();
        if let Some(tail) = n.get_mut(4..) {
            for (d, &s) in tail.iter_mut().zip(pb.iter()) {
                *d ^= s;
            }
        }
        Nonce::assume_unique_for_key(n)
    }

    pub(super) fn seal(
        &self,
        hdr: &[u8],
        pn_len: usize,
        pn: u64,
        payload: &[u8],
    ) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(hdr.len() + payload.len() + 16);
        out.extend_from_slice(hdr);
        out.extend_from_slice(payload);
        let Some((aad, body)) = out.split_at_mut_checked(hdr.len()) else {
            return Err(invalid_data("tsubasa quic initial split failed"));
        };
        let tag = self
            .aead
            .seal_in_place_separate_tag(self.nonce(pn), Aad::from(aad), body)
            .map_err(|_| invalid_data("tsubasa quic initial seal failed"))?;
        out.extend_from_slice(tag.as_ref());
        let pn_off = hdr.len().saturating_sub(pn_len);
        let sample = out
            .get(pn_off + 4..pn_off + 20)
            .ok_or_else(|| invalid_data("tsubasa quic initial sample"))?;
        let mask = self.header_mask(sample);
        if let Some(b0) = out.first_mut() {
            *b0 ^= mask[0] & 0x0f;
        }
        if let (Some(pn_bytes), Some(m_pn)) = (
            out.get_mut(pn_off..pn_off + pn_len),
            mask.get(1..1 + pn_len),
        ) {
            for (b, &m) in pn_bytes.iter_mut().zip(m_pn.iter()) {
                *b ^= m;
            }
        }
        Ok(out)
    }

    pub(super) fn open(&self, pkt: &[u8], pn_off: usize) -> io::Result<(u64, Vec<u8>)> {
        let sample = pkt
            .get(pn_off + 4..pn_off + 20)
            .ok_or_else(|| invalid_data("tsubasa quic initial too short"))?;
        let mask = self.header_mask(sample);
        let first = pkt
            .first()
            .copied()
            .ok_or_else(|| invalid_data("tsubasa quic initial empty"))?
            ^ (mask[0] & 0x0f);
        let pn_len = usize::from(first & 0x03) + 1;
        let Some((hdr_slice, cipher)) = pkt.split_at_checked(pn_off + pn_len) else {
            return Err(invalid_data("tsubasa quic initial header"));
        };
        let mut hdr = hdr_slice.to_vec();
        if let Some(b0) = hdr.first_mut() {
            *b0 = first;
        }
        let mut pn = 0u64;
        if let (Some(pn_bytes), Some(m_pn)) = (
            hdr.get_mut(pn_off..pn_off + pn_len),
            mask.get(1..1 + pn_len),
        ) {
            for (b, &m) in pn_bytes.iter_mut().zip(m_pn.iter()) {
                *b ^= m;
                pn = (pn << 8) | u64::from(*b);
            }
        }
        let mut body = cipher.to_vec();
        let pt_len = self
            .aead
            .open_in_place(self.nonce(pn), Aad::from(&hdr), &mut body)
            .map_err(|_| invalid_data("tsubasa quic initial open failed"))?
            .len();
        body.truncate(pt_len);
        Ok((pn, body))
    }
}

pub(super) fn aes_hp_mask(hp: &Aes128, sample: &[u8]) -> [u8; 5] {
    let mut input = [0u8; 16];
    if let Some(src) = sample.get(..16) {
        input.copy_from_slice(src);
    }
    let mut blk = aes::Block::from(input);
    hp.encrypt_block(&mut blk);
    let enc: [u8; 16] = blk.into();
    [enc[0], enc[1], enc[2], enc[3], enc[4]]
}

fn expand_tls_label(prk: &Prk, label: &str, out: &mut [u8]) -> io::Result<()> {
    let full_len = 6 + label.len();
    let mut info = Vec::with_capacity(4 + full_len);
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push(full_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label.as_bytes());
    info.push(0);
    hkdf_expand_prk(prk, &[&info], out)
}

pub(super) fn read_qvarint(b: &[u8]) -> Option<(u64, usize)> {
    let &first = b.first()?;
    let n = 1usize << (first >> 6);
    let tail = b.get(1..n)?;
    let mut v = u64::from(first & 0x3f);
    for &byte in tail {
        v = (v << 8) | u64::from(byte);
    }
    Some((v, n))
}

pub(super) fn push_qvarint(out: &mut Vec<u8>, v: u64, fixed_len: usize) {
    let size = if fixed_len != 0 {
        fixed_len
    } else if v < (1 << 6) {
        1
    } else if v < (1 << 14) {
        2
    } else if v < (1 << 30) {
        4
    } else {
        8
    };
    match size {
        1 => out.push(v as u8),
        2 => out.extend_from_slice(&[0x40 | ((v >> 8) as u8), v as u8]),
        4 => out.extend_from_slice(&[
            0x80 | ((v >> 24) as u8),
            (v >> 16) as u8,
            (v >> 8) as u8,
            v as u8,
        ]),
        _ => {
            let mut bytes = v.to_be_bytes();
            bytes[0] |= 0xc0;
            out.extend_from_slice(&bytes);
        }
    }
}

pub(super) fn append_crypto_frame(out: &mut Vec<u8>, off: usize, data: &[u8]) {
    out.push(0x06);
    push_qvarint(out, off as u64, 0);
    push_qvarint(out, data.len() as u64, 0);
    out.extend_from_slice(data);
}

pub(super) fn build_initial_packet(
    keys: &InitialKeys,
    dcid: &[u8],
    pn: u64,
    pn_len: usize,
    frames: &[u8],
    target_size: usize,
) -> io::Result<Vec<u8>> {
    let hdr_base = 1 + 4 + 1 + dcid.len() + 1 + 1 + 2;
    let payload_room = target_size.saturating_sub(hdr_base + pn_len + 16);
    let mut padded = Vec::with_capacity(payload_room.max(frames.len()));
    padded.extend_from_slice(frames);
    if padded.len() < payload_room {
        padded.resize(payload_room, 0);
    }
    let mut hdr = Vec::with_capacity(hdr_base + pn_len);
    hdr.push(0xc0 | ((pn_len - 1) as u8));
    hdr.extend_from_slice(&1u32.to_be_bytes());
    hdr.push(dcid.len() as u8);
    hdr.extend_from_slice(dcid);
    hdr.push(0);
    hdr.push(0);
    push_qvarint(&mut hdr, (pn_len + padded.len() + 16) as u64, 2);
    for shift in (0..pn_len).rev() {
        hdr.push((pn >> (shift * 8)) as u8);
    }
    keys.seal(&hdr, pn_len, pn, &padded)
}

pub(super) fn parse_initial_hdr(b: &[u8]) -> Option<(&[u8], &[u8], usize, usize)> {
    let [first, v0, v1, v2, v3, rest @ ..] = b else {
        return None;
    };
    if (*first & 0xf0) != 0xc0 || u32::from_be_bytes([*v0, *v1, *v2, *v3]) != 1 {
        return None;
    }
    let (&dl_b, after_dl) = rest.split_first()?;
    let dl = usize::from(dl_b);
    if dl > 20 {
        return None;
    }
    let (dcid, after_dcid) = after_dl.split_at_checked(dl)?;
    let (&sl_b, after_sl) = after_dcid.split_first()?;
    let sl = usize::from(sl_b);
    if sl > 20 {
        return None;
    }
    let (scid, after_scid) = after_sl.split_at_checked(sl)?;
    let (tok_len, tn) = read_qvarint(after_scid)?;
    let tok_len = usize::try_from(tok_len).ok()?;
    let after_tok = after_scid.get(tn.checked_add(tok_len)?..)?;
    let (pkt_len, ln) = read_qvarint(after_tok)?;
    let pkt_len = usize::try_from(pkt_len).ok()?;
    let pn_off = b.len() - after_tok.len() + ln;
    if pkt_len < 20 || pn_off + pkt_len > b.len() {
        return None;
    }
    Some((dcid, scid, pn_off, pn_off + pkt_len))
}

pub(super) fn parse_handshake_hdr(b: &[u8]) -> Option<(usize, usize)> {
    let [first, v0, v1, v2, v3, rest @ ..] = b else {
        return None;
    };
    if (*first & 0xf0) != 0xe0 || u32::from_be_bytes([*v0, *v1, *v2, *v3]) != 1 {
        return None;
    }
    let (&dl_b, after_dl) = rest.split_first()?;
    let dl = usize::from(dl_b);
    if dl > 20 {
        return None;
    }
    let after_dcid = after_dl.get(dl..)?;
    let (&sl_b, after_sl) = after_dcid.split_first()?;
    let sl = usize::from(sl_b);
    if sl > 20 {
        return None;
    }
    let after_scid = after_sl.get(sl..)?;
    let (pkt_len, ln) = read_qvarint(after_scid)?;
    let pkt_len = usize::try_from(pkt_len).ok()?;
    let pn_off = b.len() - after_scid.len() + ln;
    if pkt_len < 20 || pn_off + pkt_len > b.len() {
        return None;
    }
    Some((pn_off, pn_off + pkt_len))
}

fn skip_qvarint(s: &mut &[u8]) -> Option<u64> {
    let (v, n) = read_qvarint(s)?;
    *s = s.get(n..)?;
    Some(v)
}

pub(super) fn extract_crypto_stream(mut frames: &[u8]) -> Vec<u8> {
    let mut chunks: BTreeMap<usize, &[u8]> = BTreeMap::new();
    while let Some((&ty, rest)) = frames.split_first() {
        frames = rest;
        match ty {
            0x00 | 0x01 => {}
            0x02 | 0x03 => {
                if skip_qvarint(&mut frames).is_none() || skip_qvarint(&mut frames).is_none() {
                    break;
                }
                let Some(cnt) = skip_qvarint(&mut frames) else {
                    break;
                };
                if skip_qvarint(&mut frames).is_none() {
                    break;
                }
                for _ in 0..cnt {
                    if skip_qvarint(&mut frames).is_none() || skip_qvarint(&mut frames).is_none() {
                        break;
                    }
                }
                if ty == 0x03 {
                    for _ in 0..3 {
                        if skip_qvarint(&mut frames).is_none() {
                            break;
                        }
                    }
                }
            }
            0x06 => {
                let (Some(off), Some(len)) = (skip_qvarint(&mut frames), skip_qvarint(&mut frames))
                else {
                    break;
                };
                let Some((chunk, tail)) = frames.split_at_checked(len as usize) else {
                    break;
                };
                chunks.insert(off as usize, chunk);
                frames = tail;
            }
            _ => break,
        }
    }
    let mut out = Vec::new();
    for (off, data) in chunks {
        if off > out.len() {
            break;
        }
        if off + data.len() > out.len()
            && let Some(tail) = data.get(out.len() - off..)
        {
            out.extend_from_slice(tail);
        }
    }
    out
}
