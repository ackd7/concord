use std::io;

use aes::Aes128;
use aes::cipher::KeyInit;
use rand::RngExt;

use super::crypto::{
    HYBRID_KEM_CIPHER_SIZE, HYBRID_REPLY_MIN, HybridInitiator, NONCE_SIZE, PSK_SIZE, PUB_SIZE,
    Session, hkdf_expand_parts, x25519_generate,
};
use super::mimic_quic::{
    InitialKeys, aes_hp_mask, append_crypto_frame, build_initial_packet, extract_crypto_stream,
    parse_handshake_hdr, parse_initial_hdr, push_qvarint,
};
use crate::util::invalid_data;

pub(crate) const QUIC_DATAGRAM_SIZE: usize = 1250;
const GROUP_X25519: u16 = 0x001d;
const GROUP_X25519_MLKEM768: u16 = 0x11ec;
const SUITE_AES_128_GCM: u16 = 0x1301;
const SUITE_AES_256_GCM: u16 = 0x1302;
const SUITE_CHACHA20: u16 = 0x1303;
const ECH_PAYLOAD_LENS: [usize; 4] = [144, 176, 208, 240];
const HELLO_TAIL_LEN: usize = 64;
const MAX_HELD_INITS: usize = 8;
const MAX_HELD_HS: usize = 16;
const DEFAULT_SNI: &str = "www.google.com";

fn build_chrome_transport_params() -> Vec<u8> {
    let params: &[(u64, &[u8])] = &[
        (0x01, &[0x80, 0x00, 0x75, 0x30]),
        (0x03, &[0x45, 0xc0]),
        (0x04, &[0x80, 0xf0, 0x00, 0x00]),
        (0x05, &[0x80, 0x60, 0x00, 0x00]),
        (0x06, &[0x80, 0x60, 0x00, 0x00]),
        (0x07, &[0x80, 0x60, 0x00, 0x00]),
        (0x08, &[0x40, 0x64]),
        (0x09, &[0x40, 0x67]),
        (0x0f, &[]),
        (0x20, &[0x80, 0x01, 0x00, 0x00]),
    ];
    let mut out = Vec::new();
    for &(id, val) in params {
        push_qvarint(&mut out, id, 0);
        push_qvarint(&mut out, val.len() as u64, 0);
        out.extend_from_slice(val);
    }
    out
}

fn push_ext(exts: &mut Vec<u8>, ty: u16, body: &[u8]) {
    exts.extend_from_slice(&ty.to_be_bytes());
    exts.extend_from_slice(&(body.len() as u16).to_be_bytes());
    exts.extend_from_slice(body);
}

fn build_client_hello(
    sni: &str,
    hybrid_key: &[u8],
    x25519_key: &[u8; PUB_SIZE],
    ech_enc: &[u8; PUB_SIZE],
    ech_payload: &[u8],
) -> Vec<u8> {
    let mut exts = Vec::with_capacity(1600);
    let host = if sni.is_empty() { DEFAULT_SNI } else { sni };
    let mut sni_body = Vec::with_capacity(5 + host.len());
    sni_body.extend_from_slice(&((3 + host.len()) as u16).to_be_bytes());
    sni_body.push(0);
    sni_body.extend_from_slice(&(host.len() as u16).to_be_bytes());
    sni_body.extend_from_slice(host.as_bytes());
    push_ext(&mut exts, 0x0000, &sni_body);

    push_ext(
        &mut exts,
        0x000a,
        &[0x00, 0x08, 0x11, 0xec, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18],
    );
    push_ext(
        &mut exts,
        0x000d,
        &[
            0x00, 0x10, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01,
            0x08, 0x06, 0x06, 0x01,
        ],
    );
    push_ext(&mut exts, 0x0010, &[0x00, 0x03, 0x02, b'h', b'3']);
    push_ext(&mut exts, 0x002b, &[0x02, 0x03, 0x04]);
    push_ext(&mut exts, 0x002d, &[0x01, 0x01]);

    let mut ks = Vec::with_capacity(2 + 4 + hybrid_key.len() + 4 + x25519_key.len());
    let ks_len = (4 + hybrid_key.len() + 4 + x25519_key.len()) as u16;
    ks.extend_from_slice(&ks_len.to_be_bytes());
    ks.extend_from_slice(&GROUP_X25519_MLKEM768.to_be_bytes());
    ks.extend_from_slice(&(hybrid_key.len() as u16).to_be_bytes());
    ks.extend_from_slice(hybrid_key);
    ks.extend_from_slice(&GROUP_X25519.to_be_bytes());
    ks.extend_from_slice(&(x25519_key.len() as u16).to_be_bytes());
    ks.extend_from_slice(x25519_key);
    push_ext(&mut exts, 0x0033, &ks);

    let tp = build_chrome_transport_params();
    push_ext(&mut exts, 0x0039, &tp);

    let cfg_id: u8 = rand::rng().random();
    let mut ech = Vec::with_capacity(10 + ech_enc.len() + ech_payload.len());
    ech.push(0);
    ech.extend_from_slice(&0x0001u16.to_be_bytes());
    ech.extend_from_slice(&0x0001u16.to_be_bytes());
    ech.push(cfg_id);
    ech.extend_from_slice(&(ech_enc.len() as u16).to_be_bytes());
    ech.extend_from_slice(ech_enc);
    ech.extend_from_slice(&(ech_payload.len() as u16).to_be_bytes());
    ech.extend_from_slice(ech_payload);
    push_ext(&mut exts, 0xfe0d, &ech);

    let random: [u8; 32] = rand::rng().random();
    let mut body = Vec::with_capacity(64 + exts.len());
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(&random);
    body.push(0);
    body.extend_from_slice(&6u16.to_be_bytes());
    body.extend_from_slice(&SUITE_AES_128_GCM.to_be_bytes());
    body.extend_from_slice(&SUITE_AES_256_GCM.to_be_bytes());
    body.extend_from_slice(&SUITE_CHACHA20.to_be_bytes());
    body.extend_from_slice(&[1, 0]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut msg = Vec::with_capacity(4 + body.len());
    msg.push(1);
    msg.push((body.len() >> 16) as u8);
    msg.push((body.len() >> 8) as u8);
    msg.push(body.len() as u8);
    msg.extend_from_slice(&body);
    msg
}

fn parse_server_hello_key_share(sh: &[u8]) -> Option<(u16, &[u8])> {
    let [2, l0, l1, l2, b @ ..] = sh else {
        return None;
    };
    let body_len = (usize::from(*l0) << 16) | (usize::from(*l1) << 8) | usize::from(*l2);
    if b.len() != body_len {
        return None;
    }
    let [0x03, 0x03, after_ver @ ..] = b else {
        return None;
    };
    let after_rand = after_ver.get(32..)?;
    let (&sid_len_b, after_sid_len) = after_rand.split_first()?;
    let after_sid = after_sid_len.get(usize::from(sid_len_b)..)?;
    let [cs0, cs1, 0, el0, el1, ext @ ..] = after_sid else {
        return None;
    };
    let mut ext = ext;
    let suite = u16::from_be_bytes([*cs0, *cs1]);
    if !matches!(
        suite,
        SUITE_AES_128_GCM | SUITE_AES_256_GCM | SUITE_CHACHA20
    ) {
        return None;
    }
    let exts_len = usize::from(u16::from_be_bytes([*el0, *el1]));
    if ext.len() != exts_len {
        return None;
    }
    let mut ver_ok = false;
    let mut key_share: Option<&[u8]> = None;
    while let [t0, t1, l0, l1, rest @ ..] = ext {
        let ty = u16::from_be_bytes([*t0, *t1]);
        let len = usize::from(u16::from_be_bytes([*l0, *l1]));
        let (val, tail) = rest.split_at_checked(len)?;
        match ty {
            0x002b if val == [0x03, 0x04] => ver_ok = true,
            0x0033 => {
                if let [g0, g1, k0, k1, ks @ ..] = val {
                    let grp = u16::from_be_bytes([*g0, *g1]);
                    let kl = usize::from(u16::from_be_bytes([*k0, *k1]));
                    if grp == GROUP_X25519_MLKEM768
                        && kl == HYBRID_KEM_CIPHER_SIZE + PUB_SIZE
                        && ks.len() == kl
                    {
                        key_share = Some(ks);
                    }
                }
            }
            _ => {}
        }
        ext = tail;
    }
    if ver_ok && ext.is_empty() {
        key_share.map(|ks| (suite, ks))
    } else {
        None
    }
}

pub(crate) struct QuicLookHandshake {
    psk: [u8; PSK_SIZE],
    dcid: [u8; 8],
    hello: Vec<u8>,
    x25519: [u8; PUB_SIZE],
    hybrid: HybridInitiator,
    client_keys: InitialKeys,
    server_keys: InitialKeys,
    next_pn: u64,
    inits: Vec<Vec<u8>>,
    hs: Vec<Vec<u8>>,
    server_scid: Vec<u8>,
    heard_pn: Vec<u64>,
    suite: u16,
    hp: Option<Aes128>,
}

impl QuicLookHandshake {
    pub(crate) fn start(
        psk: [u8; PSK_SIZE],
        caps: u64,
        sni: &str,
        hello_browser: bool,
    ) -> io::Result<(Self, Vec<Vec<u8>>)> {
        let hybrid = HybridInitiator::new(psk, caps)?;
        let ech_len = ECH_PAYLOAD_LENS
            .get(rand::rng().random_range(0..ECH_PAYLOAD_LENS.len()))
            .copied()
            .unwrap_or(144);
        let init = hybrid.init(ech_len - NONCE_SIZE)?;
        let (_, enc_pub) = x25519_generate()?;
        let x25519_share = if hello_browser {
            x25519_generate()?.1
        } else {
            init.x25519
        };
        let mut ech_payload = Vec::with_capacity(ech_len);
        ech_payload.extend_from_slice(&init.nonce);
        ech_payload.extend_from_slice(&init.sealed);
        let mut hybrid_key = Vec::with_capacity(init.kem_key.len() + PUB_SIZE);
        hybrid_key.extend_from_slice(&init.kem_key);
        hybrid_key.extend_from_slice(&init.x25519);
        let hello = build_client_hello(sni, &hybrid_key, &x25519_share, &enc_pub, &ech_payload);
        let dcid: [u8; 8] = rand::rng().random();
        let (client_keys, server_keys) = InitialKeys::derive_pair(&dcid)?;
        let mut hs = Self {
            psk,
            dcid,
            hello,
            x25519: init.x25519,
            hybrid,
            client_keys,
            server_keys,
            next_pn: 1,
            inits: Vec::new(),
            hs: Vec::new(),
            server_scid: Vec::new(),
            heard_pn: Vec::new(),
            suite: SUITE_AES_128_GCM,
            hp: None,
        };
        let flight = hs.resend()?;
        Ok((hs, flight))
    }

    pub(crate) fn resend(&mut self) -> io::Result<Vec<Vec<u8>>> {
        let mid = self.hello.len() / 2;
        let Some((lo, hi)) = self.hello.split_at_checked(mid) else {
            return Err(invalid_data("tsubasa hello split"));
        };
        let mut f1 = Vec::new();
        append_crypto_frame(&mut f1, 0, lo);
        let mut f2 = Vec::new();
        append_crypto_frame(&mut f2, mid, hi);
        let pn1 = self.next_pn;
        let pn2 = self.next_pn + 1;
        self.next_pn += 2;
        let p1 = build_initial_packet(
            &self.client_keys,
            &self.dcid,
            pn1,
            1,
            &f1,
            QUIC_DATAGRAM_SIZE,
        )?;
        let p2 = build_initial_packet(
            &self.client_keys,
            &self.dcid,
            pn2,
            2,
            &f2,
            QUIC_DATAGRAM_SIZE,
        )?;
        Ok(vec![p1, p2])
    }

    pub(crate) fn receive(&mut self, mut dg: &[u8]) -> io::Result<Option<Session>> {
        let mut added = false;
        while let Some(&first) = dg.first() {
            let end = match first & 0xf0 {
                0xc0 => parse_initial_hdr(dg).map(|(_, _, _, e)| {
                    if let Some(pkt) = dg.get(..e)
                        && self.inits.len() < MAX_HELD_INITS
                        && !self.inits.iter().any(|x| x.as_slice() == pkt)
                    {
                        self.inits.push(pkt.to_vec());
                    }
                    e
                }),
                0xe0 => parse_handshake_hdr(dg).map(|(_, e)| {
                    if let Some(pkt) = dg.get(..e)
                        && self.hs.len() < MAX_HELD_HS
                        && !self.hs.iter().any(|x| x.as_slice() == pkt)
                    {
                        self.hs.push(pkt.to_vec());
                    }
                    e
                }),
                _ => None,
            };
            let Some(e) = end else {
                break;
            };
            added = true;
            let Some(next) = dg.get(e..) else {
                break;
            };
            dg = next;
        }
        if !added {
            return Ok(None);
        }
        let mut tail_mask = [0u8; HELLO_TAIL_LEN];
        hkdf_expand_parts(
            &self.psk,
            &[b"tsubasa hello tail|", &self.x25519],
            &mut tail_mask,
        )?;
        let inits = self.inits.clone();
        let hs_list = self.hs.clone();
        for init_pkt in &inits {
            if let Some(sess) = self.try_complete_init(init_pkt, &hs_list, &tail_mask)? {
                return Ok(Some(sess));
            }
        }
        Ok(None)
    }

    fn try_complete_init(
        &mut self,
        init_pkt: &[u8],
        hs_list: &[Vec<u8>],
        tail_mask: &[u8; HELLO_TAIL_LEN],
    ) -> io::Result<Option<Session>> {
        let Some((_, scid, pn_off, _)) = parse_initial_hdr(init_pkt) else {
            return Ok(None);
        };
        let Ok((pn, payload)) = self.server_keys.open(init_pkt, pn_off) else {
            return Ok(None);
        };
        if self.heard_pn.len() < MAX_HELD_INITS && !self.heard_pn.contains(&pn) {
            self.heard_pn.push(pn);
        }
        let stream = extract_crypto_stream(&payload);
        let [2, l0, l1, l2, ..] = stream.as_slice() else {
            return Ok(None);
        };
        let total = 4 + ((usize::from(*l0) << 16) | (usize::from(*l1) << 8) | usize::from(*l2));
        if total < stream.len() || total - stream.len() > HELLO_TAIL_LEN {
            return Ok(None);
        }
        let missing = total - stream.len();
        for hs_pkt in hs_list {
            if let Some((sess, suite, hp)) =
                self.try_complete_pair(&stream, missing, hs_pkt, tail_mask)?
            {
                self.server_scid = scid.to_vec();
                self.suite = suite;
                self.hp = Some(hp);
                return Ok(Some(sess));
            }
        }
        Ok(None)
    }

    fn try_complete_pair(
        &self,
        stream: &[u8],
        missing: usize,
        hs_pkt: &[u8],
        tail_mask: &[u8; HELLO_TAIL_LEN],
    ) -> io::Result<Option<(Session, u16, Aes128)>> {
        let Some(tail_start) = hs_pkt.len().checked_sub(HELLO_TAIL_LEN) else {
            return Ok(None);
        };
        let Some(tail_bytes) = hs_pkt.get(tail_start + HELLO_TAIL_LEN - missing..) else {
            return Ok(None);
        };
        let Some(mask_bytes) = tail_mask.get(HELLO_TAIL_LEN - missing..) else {
            return Ok(None);
        };
        let mut full_sh = stream.to_vec();
        for (&b, &m) in tail_bytes.iter().zip(mask_bytes.iter()) {
            full_sh.push(b ^ m);
        }
        let Some((suite, ks)) = parse_server_hello_key_share(&full_sh) else {
            return Ok(None);
        };
        let Some((ct, eph_s_slice)) = ks.split_at_checked(HYBRID_KEM_CIPHER_SIZE) else {
            return Ok(None);
        };
        let Ok(eph_s) = <[u8; PUB_SIZE]>::try_from(eph_s_slice) else {
            return Ok(None);
        };
        let mut hp_key = [0u8; 16];
        hkdf_expand_parts(
            &self.psk,
            &[b"tsubasa handshake hp|", &self.x25519, &eph_s],
            &mut hp_key,
        )?;
        let hp = Aes128::new(&hp_key.into());
        let Some((h_pn_off, h_end)) = parse_handshake_hdr(hs_pkt) else {
            return Ok(None);
        };
        if h_end != hs_pkt.len() {
            return Ok(None);
        }
        let Some(sample) = hs_pkt.get(h_pn_off + 4..h_pn_off + 20) else {
            return Ok(None);
        };
        let mask = aes_hp_mask(&hp, sample);
        let first = hs_pkt.first().copied().unwrap_or(0);
        if ((first ^ (mask[0] & 0x0f)) & 0x03) != 3 {
            return Ok(None);
        }
        let Some([p0, p1, p2, p3]) = hs_pkt.get(h_pn_off..h_pn_off + 4) else {
            return Ok(None);
        };
        let hs_pn =
            u32::from_be_bytes([*p0 ^ mask[1], *p1 ^ mask[2], *p2 ^ mask[3], *p3 ^ mask[4]]);
        let Some(body) = hs_pkt.get(h_pn_off + 4..h_end) else {
            return Ok(None);
        };
        if hs_pn != 0 || body.len() < NONCE_SIZE + HYBRID_REPLY_MIN + HELLO_TAIL_LEN {
            return Ok(None);
        }
        let Some(reply_body) = body.get(..body.len() - HELLO_TAIL_LEN) else {
            return Ok(None);
        };
        let Some((nonce_slice, sealed)) = reply_body.split_at_checked(NONCE_SIZE) else {
            return Ok(None);
        };
        let Ok(nonce) = <[u8; NONCE_SIZE]>::try_from(nonce_slice) else {
            return Ok(None);
        };
        if let Ok(sess) = self.hybrid.finish(&eph_s, ct, nonce, sealed) {
            return Ok(Some((sess, suite, hp)));
        }
        Ok(None)
    }

    pub(crate) fn finish_flight(&mut self) -> io::Result<Vec<Vec<u8>>> {
        let mut out = Vec::with_capacity(3);
        let largest = self.heard_pn.iter().copied().max().unwrap_or(0);
        let mut ack = vec![0x02];
        push_qvarint(&mut ack, largest, 0);
        push_qvarint(&mut ack, 0, 0);
        push_qvarint(&mut ack, 0, 0);
        push_qvarint(&mut ack, 0, 0);
        let pn = self.next_pn;
        self.next_pn += 1;
        out.push(build_initial_packet(
            &self.client_keys,
            &self.dcid,
            pn,
            1,
            &ack,
            QUIC_DATAGRAM_SIZE,
        )?);
        if let Some(hp) = &self.hp {
            let fin_size = if self.suite == SUITE_AES_256_GCM {
                89
            } else {
                73
            };
            for (pn, size) in [(0u32, 39usize), (1u32, fin_size)] {
                let hdr_len = 1 + 4 + 1 + self.server_scid.len() + 1 + 2 + 4;
                if size >= hdr_len + 16 {
                    let mut pkt = Vec::with_capacity(size);
                    pkt.push(0xe3);
                    pkt.extend_from_slice(&1u32.to_be_bytes());
                    pkt.push(self.server_scid.len() as u8);
                    pkt.extend_from_slice(&self.server_scid);
                    pkt.push(0);
                    push_qvarint(&mut pkt, (size - hdr_len + 4) as u64, 2);
                    let pn_off = pkt.len();
                    pkt.extend_from_slice(&pn.to_be_bytes());
                    let mut noise = vec![0u8; size - hdr_len];
                    rand::rng().fill(noise.as_mut_slice());
                    pkt.extend_from_slice(&noise);
                    let mask =
                        aes_hp_mask(hp, pkt.get(pn_off + 4..pn_off + 20).unwrap_or_default());
                    if let Some(b0) = pkt.first_mut() {
                        *b0 ^= mask[0] & 0x0f;
                    }
                    if let (Some(pn_bytes), Some(m_pn)) =
                        (pkt.get_mut(pn_off..pn_off + 4), mask.get(1..5))
                    {
                        for (b, &m) in pn_bytes.iter_mut().zip(m_pn.iter()) {
                            *b ^= m;
                        }
                    }
                    out.push(pkt);
                }
            }
        }
        Ok(out)
    }
}
