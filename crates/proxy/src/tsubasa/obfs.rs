use std::io;

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Aes256};
use concord_config::proxy::TsubasaObfs;
use rand::RngExt;
use sha2::{Digest, Sha256};

use super::crypto::{HEADER_SIZE, NONCE_SIZE, PSK_SIZE, SHORT_HEADER, hkdf_expand_parts};
use crate::util::invalid_data;

pub(crate) const OBFS_PREFIX_LEN: usize = 5;
pub(crate) const OBFS_OVERHEAD: usize = OBFS_PREFIX_LEN + NONCE_SIZE;
pub(crate) const QUIC_CLIENT_OVERHEAD: usize = 9;
pub(crate) const QUIC_SERVER_OVERHEAD: usize = 1;
const QUIC_CID_LEN: usize = 8;
const QUIC_SAMPLE_LEN: usize = 16;

pub(crate) struct ObfsCipher {
    aes: Aes256,
    tls_prefix: bool,
}

impl ObfsCipher {
    pub(crate) fn new(psk: &[u8; PSK_SIZE], mode: TsubasaObfs) -> Self {
        let mut h = Sha256::new();
        h.update(b"tsubasa-obfs-v1\x00");
        h.update(psk);
        let key: [u8; 32] = h.finalize().into();
        Self {
            aes: Aes256::new(&key.into()),
            tls_prefix: mode == TsubasaObfs::Tls,
        }
    }

    fn xor_ctr(&self, nonce: &[u8; NONCE_SIZE], data: &mut [u8]) {
        let mut counter = 0u32;
        for chunk in data.chunks_mut(16) {
            let mut blk = [0u8; 16];
            if let Some((head, tail)) = blk.split_at_mut_checked(NONCE_SIZE) {
                head.copy_from_slice(nonce);
                tail.copy_from_slice(&counter.to_be_bytes());
            }
            let mut b = aes::Block::from(blk);
            self.aes.encrypt_block(&mut b);
            let ks: [u8; 16] = b.into();
            for (d, k) in chunk.iter_mut().zip(ks.iter()) {
                *d ^= *k;
            }
            counter = counter.wrapping_add(1);
        }
    }

    fn short_mask(&self, sealed: &[u8]) -> [u8; 8] {
        let mut blk = [0u8; 16];
        if let (Some(dst), Some(src)) = (blk.get_mut(..NONCE_SIZE), sealed.get(..NONCE_SIZE)) {
            dst.copy_from_slice(src);
        }
        let mut b = aes::Block::from(blk);
        self.aes.encrypt_block(&mut b);
        let ks: [u8; 16] = b.into();
        let mut out = [0u8; 8];
        if let Some(prefix) = ks.get(..8) {
            out.copy_from_slice(prefix);
        }
        out
    }

    pub(crate) fn wrap_full(&self, pkt: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(OBFS_OVERHEAD + pkt.len());
        let nonce: [u8; NONCE_SIZE] = rand::rng().random();
        if self.tls_prefix {
            let rest_len = (NONCE_SIZE + pkt.len()) as u16;
            out.extend_from_slice(&[0x17, 0x03, 0x03]);
            out.extend_from_slice(&rest_len.to_be_bytes());
        } else {
            let prefix: [u8; OBFS_PREFIX_LEN] = rand::rng().random();
            out.extend_from_slice(&prefix);
        }
        out.extend_from_slice(&nonce);
        out.extend_from_slice(pkt);
        if let Some(body) = out.get_mut(OBFS_OVERHEAD..) {
            self.xor_ctr(&nonce, body);
        }
        out
    }

    pub(crate) fn unwrap_full(&self, wire: &[u8]) -> io::Result<Vec<u8>> {
        let Some((head, body)) = wire.split_at_checked(OBFS_OVERHEAD) else {
            return Err(invalid_data("tsubasa obfs short datagram"));
        };
        let nonce: [u8; NONCE_SIZE] = head
            .get(OBFS_PREFIX_LEN..OBFS_OVERHEAD)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| invalid_data("tsubasa obfs nonce"))?;
        let mut out = body.to_vec();
        self.xor_ctr(&nonce, &mut out);
        Ok(out)
    }

    pub(crate) fn wrap_short(&self, pkt: &[u8]) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(if self.tls_prefix { OBFS_PREFIX_LEN } else { 0 } + pkt.len());
        if self.tls_prefix {
            out.extend_from_slice(&[0x17, 0x03, 0x03]);
            out.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
        }
        let start = out.len();
        out.extend_from_slice(pkt);
        if let Some(tail) = pkt.get(SHORT_HEADER..) {
            let mask = self.short_mask(tail);
            if let Some(hdr) = out.get_mut(start..start + SHORT_HEADER) {
                for (b, m) in hdr.iter_mut().zip(mask.iter()) {
                    *b ^= *m;
                }
            }
        }
        out
    }

    pub(crate) fn unwrap_short(&self, wire: &[u8]) -> io::Result<Vec<u8>> {
        let body = match wire {
            [0x17, 0x03, 0x03, hi, lo, rest @ ..]
                if usize::from(u16::from_be_bytes([*hi, *lo])) == rest.len() =>
            {
                rest
            }
            _ => wire,
        };
        if body.len() < SHORT_HEADER + QUIC_SAMPLE_LEN {
            return Err(invalid_data("tsubasa short obfs truncated"));
        }
        let mut out = body.to_vec();
        let mask = self.short_mask(out.get(SHORT_HEADER..).unwrap_or_default());
        if let Some(hdr) = out.get_mut(..SHORT_HEADER) {
            for (b, m) in hdr.iter_mut().zip(mask.iter()) {
                *b ^= *m;
            }
        }
        Ok(out)
    }

    pub(crate) fn overhead(&self, short: bool) -> usize {
        if short {
            if self.tls_prefix { OBFS_PREFIX_LEN } else { 0 }
        } else {
            OBFS_OVERHEAD
        }
    }
}

pub(crate) struct QuicDataShaper {
    hp: Aes128,
    cid: Aes128,
    inner_head: usize,
}

impl QuicDataShaper {
    pub(crate) fn new(psk: &[u8; PSK_SIZE], short_header: bool) -> io::Result<Self> {
        let mut hp_key = [0u8; 16];
        let mut cid_key = [0u8; 16];
        hkdf_expand_parts(psk, &[b"tsubasa quic data hp v1"], &mut hp_key)?;
        hkdf_expand_parts(psk, &[b"tsubasa quic data cid v1"], &mut cid_key)?;
        Ok(Self {
            hp: Aes128::new(&hp_key.into()),
            cid: Aes128::new(&cid_key.into()),
            inner_head: if short_header {
                SHORT_HEADER
            } else {
                HEADER_SIZE
            },
        })
    }

    fn conn_id(&self, hdr: &[u8]) -> [u8; QUIC_CID_LEN] {
        let mut input = [0u8; 16];
        if let [b0, b1, b2, b3, b4, ..] = hdr {
            input[0] = *b0;
            input[1] = *b1;
            input[2] = *b2;
            input[3] = *b3;
            input[4] = *b4 & 0x7f;
        }
        let mut blk = aes::Block::from(input);
        self.cid.encrypt_block(&mut blk);
        let enc: [u8; 16] = blk.into();
        let mut id = [0u8; QUIC_CID_LEN];
        if let Some(prefix) = enc.get(..QUIC_CID_LEN) {
            id.copy_from_slice(prefix);
        }
        id
    }

    fn mask(&self, sample: &[u8]) -> [u8; 16] {
        let mut input = [0u8; 16];
        if let Some(src) = sample.get(..QUIC_SAMPLE_LEN) {
            input.copy_from_slice(src);
        }
        let mut blk = aes::Block::from(input);
        self.hp.encrypt_block(&mut blk);
        blk.into()
    }

    pub(crate) fn wrap_client(&self, pkt: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(QUIC_CLIENT_OVERHEAD + pkt.len());
        let cid = self.conn_id(pkt);
        let m = self.mask(pkt.get(self.inner_head..).unwrap_or_default());
        let first_mask = m.get(self.inner_head).copied().unwrap_or(0);
        out.push(0x40 | (first_mask & 0x1f));
        out.extend_from_slice(&cid);
        out.extend_from_slice(pkt);
        if let Some(hdr) = out.get_mut(QUIC_CLIENT_OVERHEAD..QUIC_CLIENT_OVERHEAD + self.inner_head)
        {
            for (b, mv) in hdr.iter_mut().zip(m.iter()) {
                *b ^= *mv;
            }
        }
        out
    }

    pub(crate) fn unwrap_server(&self, wire: &[u8]) -> io::Result<Vec<u8>> {
        if wire.len() < QUIC_SERVER_OVERHEAD + self.inner_head + QUIC_SAMPLE_LEN {
            return Err(invalid_data("tsubasa quic data short"));
        }
        let Some((&first, body)) = wire.split_first() else {
            return Err(invalid_data("tsubasa quic data short"));
        };
        if (first & 0xc0) != 0x40 {
            return Err(invalid_data("tsubasa not quic short header"));
        }
        let m = self.mask(body.get(self.inner_head..).unwrap_or_default());
        let mut out = body.to_vec();
        if let Some(hdr) = out.get_mut(..self.inner_head) {
            for (b, mv) in hdr.iter_mut().zip(m.iter()) {
                *b ^= *mv;
            }
        }
        Ok(out)
    }
}

pub(crate) enum DataWire {
    Plain,
    Obfs {
        cipher: Box<ObfsCipher>,
        short: bool,
    },
    Quic(Box<QuicDataShaper>),
}

impl DataWire {
    pub(crate) fn wrap(&self, pkt: &[u8]) -> Vec<u8> {
        match self {
            DataWire::Plain => pkt.to_vec(),
            DataWire::Obfs {
                cipher,
                short: true,
            } => cipher.wrap_short(pkt),
            DataWire::Obfs {
                cipher,
                short: false,
            } => cipher.wrap_full(pkt),
            DataWire::Quic(shaper) => shaper.wrap_client(pkt),
        }
    }

    pub(crate) fn unwrap(&self, wire: &[u8]) -> io::Result<Vec<u8>> {
        match self {
            DataWire::Plain => Ok(wire.to_vec()),
            DataWire::Obfs {
                cipher,
                short: true,
            } => cipher.unwrap_short(wire),
            DataWire::Obfs {
                cipher,
                short: false,
            } => cipher.unwrap_full(wire),
            DataWire::Quic(shaper) => shaper.unwrap_server(wire),
        }
    }

    pub(crate) fn client_overhead(&self) -> usize {
        match self {
            DataWire::Plain => 0,
            DataWire::Obfs { cipher, short } => cipher.overhead(*short),
            DataWire::Quic(_) => QUIC_CLIENT_OVERHEAD,
        }
    }
}
