use std::io;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use argon2::{Argon2, Params, Version};
use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{PrivateKey as X25519Priv, UnparsedPublicKey, X25519, agree};
use aws_lc_rs::hkdf::{HKDF_SHA256, KeyType, Prk, Salt};
use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey};
use ml_kem::{Decapsulate, KeyExport, Seed};
use rand::RngExt;
use sha2::{Digest, Sha256};

use crate::util::{invalid_data, lock};

pub(crate) const VERSION: u8 = 2;
pub(crate) const MIN_VERSION: u8 = 2;
pub(crate) const HEADER_SIZE: usize = 12;
pub(crate) const SHORT_HEADER: usize = 8;
pub(crate) const TAG_SIZE: usize = 16;
pub(crate) const OVERHEAD: usize = HEADER_SIZE + TAG_SIZE;
pub(crate) const HS_PAD_TO: usize = 128;
pub(crate) const HS_MAX: usize = 280;
pub(crate) const PSK_SIZE: usize = 32;
pub(crate) const PUB_SIZE: usize = 32;
pub(crate) const NONCE_SIZE: usize = 12;
pub(crate) const MAX_SKEW_SECS: i64 = 120;
pub(crate) const HYBRID_KEM_CIPHER_SIZE: usize = 1088;
pub(crate) const HYBRID_INIT_MIN: usize = 8 + 16 + TAG_SIZE;
pub(crate) const HYBRID_REPLY_MIN: usize = 8 + 4 + 16 + TAG_SIZE;

pub(crate) const CAP_PQ: u64 = 1 << 0;
pub(crate) const CAP_STREAM: u64 = 1 << 3;
pub(crate) const CAP_DATAGRAM: u64 = 1 << 4;
pub(crate) const CAP_310: u64 = (1 << 7) | (1 << 8);
pub(crate) const CAP_312: u64 = 1 << 15;
pub(crate) const CAP_TWO_KEYS: u64 = 1 << 16;
pub(crate) const CAP_WAITS: u64 = 1 << 18;
pub(crate) const CAP_DATAGRAM_PACKET: u64 = 1 << 19;
pub(crate) const CAP_BRIEF: u64 = 1 << 25;

pub(crate) const CLIENT_CAPS_PQ: u64 = CAP_PQ
    | CAP_STREAM
    | CAP_DATAGRAM
    | CAP_310
    | CAP_312
    | CAP_TWO_KEYS
    | CAP_WAITS
    | CAP_DATAGRAM_PACKET
    | CAP_BRIEF;
pub(crate) const CLIENT_CAPS_NO_PQ: u64 = CLIENT_CAPS_PQ & !CAP_PQ;

const FIELD_END: u8 = 0;
const FIELD_VERSIONS: u8 = 1;
const FIELD_CAPS: u8 = 2;

const PSK_TIME: u32 = 3;
const PSK_MEMORY_KIB: u32 = 64 * 1024;
const PSK_THREADS: u32 = 4;
const PSK_SALT: &[u8] = b"tsubasa-psk-v1\x00\x00";
const HYBRID_LABEL: &[u8] = b"tsubasa-hybrid-v1|";

const PHASE_BIT: u64 = 1 << 63;
const PATH_SHIFT: u32 = 56;
const NUMBER_MASK: u64 = (1 << 56) - 1;
const SHORT_NUMBERS: u64 = 1 << 24;
const REPLAY_WORDS: usize = 127;
const REPLAY_WINDOW: u64 = (REPLAY_WORDS as u64) * 64;

struct OutLen(usize);

impl KeyType for OutLen {
    fn len(&self) -> usize {
        self.0
    }
}

pub(crate) fn derive_psk(password: &str) -> io::Result<[u8; PSK_SIZE]> {
    let params = Params::new(PSK_MEMORY_KIB, PSK_TIME, PSK_THREADS, Some(PSK_SIZE))
        .map_err(|err| io::Error::other(err.to_string()))?;
    let mut out = [0u8; PSK_SIZE];
    Argon2::new(argon2::Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), PSK_SALT, &mut out)
        .map_err(|err| io::Error::other(err.to_string()))?;
    Ok(out)
}

pub(crate) fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> Prk {
    Salt::new(HKDF_SHA256, salt).extract(ikm)
}

pub(crate) fn hkdf_expand_parts(
    prk_bytes: &[u8],
    info: &[&[u8]],
    out: &mut [u8],
) -> io::Result<()> {
    let prk = Prk::new_less_safe(HKDF_SHA256, prk_bytes);
    let okm = prk
        .expand(info, OutLen(out.len()))
        .map_err(|_| invalid_data("tsubasa hkdf expand failed"))?;
    okm.fill(out)
        .map_err(|_| invalid_data("tsubasa hkdf fill failed"))
}

pub(crate) fn hkdf_expand_prk(prk: &Prk, info: &[&[u8]], out: &mut [u8]) -> io::Result<()> {
    let okm = prk
        .expand(info, OutLen(out.len()))
        .map_err(|_| invalid_data("tsubasa hkdf expand failed"))?;
    okm.fill(out)
        .map_err(|_| invalid_data("tsubasa hkdf fill failed"))
}

fn new_aes256_gcm(key: &[u8; 32]) -> io::Result<LessSafeKey> {
    let unbound = UnboundKey::new(&AES_256_GCM, key)
        .map_err(|_| invalid_data("tsubasa invalid aes-256-gcm key"))?;
    Ok(LessSafeKey::new(unbound))
}

fn nonce_for_counter(ctr: u64) -> Nonce {
    let b = ctr.to_be_bytes();
    Nonce::assume_unique_for_key([0, 0, 0, 0, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub(crate) fn x25519_generate() -> io::Result<(X25519Priv, [u8; PUB_SIZE])> {
    let raw: [u8; PUB_SIZE] = rand::rng().random();
    let priv_key = X25519Priv::from_private_key(&X25519, &raw)
        .map_err(|_| invalid_data("tsubasa x25519 keygen failed"))?;
    let pub_key = priv_key
        .compute_public_key()
        .map_err(|_| invalid_data("tsubasa x25519 pubkey failed"))?;
    let mut out = [0u8; PUB_SIZE];
    out.copy_from_slice(pub_key.as_ref());
    Ok((priv_key, out))
}

fn x25519_dh(priv_key: &X25519Priv, peer_pub: &[u8]) -> io::Result<[u8; PUB_SIZE]> {
    let peer = UnparsedPublicKey::new(&X25519, peer_pub);
    agree(
        priv_key,
        peer,
        invalid_data("tsubasa x25519 dh failed"),
        |s| {
            let mut out = [0u8; PUB_SIZE];
            if s.len() != PUB_SIZE {
                return Err(invalid_data("tsubasa x25519 shared length"));
            }
            out.copy_from_slice(s);
            Ok(out)
        },
    )
}

pub(crate) fn mlkem_generate() -> (DecapsulationKey, Vec<u8>) {
    let seed: [u8; 64] = rand::rng().random();
    let dk = DecapsulationKey::from_seed(Seed::from(seed));
    let ek = dk.encapsulation_key().to_bytes().to_vec();
    (dk, ek)
}

pub(crate) fn mlkem_decapsulate(dk: &DecapsulationKey, ct: &[u8]) -> io::Result<[u8; 32]> {
    let ct = Ciphertext::try_from(ct).map_err(|_| invalid_data("tsubasa invalid ml-kem ct"))?;
    let shared = dk.decapsulate(&ct);
    let mut out = [0u8; 32];
    out.copy_from_slice(shared.as_slice());
    Ok(out)
}

fn write_hello_plaintext(pt_len: usize, versions: &[u8], caps: u64) -> Vec<u8> {
    let mut pt = Vec::with_capacity(pt_len);
    pt.extend_from_slice(&(unix_now() as u64).to_be_bytes());
    pt.push(FIELD_VERSIONS);
    pt.push(versions.len() as u8);
    pt.extend_from_slice(versions);
    pt.push(FIELD_CAPS);
    pt.push(8);
    pt.extend_from_slice(&caps.to_le_bytes());
    pt.resize(pt_len, 0);
    pt
}

fn parse_fields(mut b: &[u8]) -> Option<(&[u8], u64)> {
    let mut versions: &[u8] = &[];
    let mut caps = 0u64;
    while let [tag, len_b, rest @ ..] = b {
        if *tag == FIELD_END {
            break;
        }
        let len = usize::from(*len_b);
        let (val, tail) = rest.split_at_checked(len)?;
        match *tag {
            FIELD_VERSIONS => versions = val,
            FIELD_CAPS => {
                let mut raw = [0u8; 8];
                let copy_len = val.len().min(8);
                if let (Some(dst), Some(src)) = (raw.get_mut(..copy_len), val.get(..copy_len)) {
                    dst.copy_from_slice(src);
                }
                caps = u64::from_le_bytes(raw);
            }
            _ => {}
        }
        b = tail;
    }
    Some((versions, caps))
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct PacketMeta {
    pub(crate) upgraded: bool,
    pub(crate) number: u64,
    pub(crate) counter: u64,
}

impl PacketMeta {
    pub(crate) fn parse(counter: u64) -> Self {
        Self {
            upgraded: (counter & PHASE_BIT) != 0,
            number: counter & NUMBER_MASK,
            counter,
        }
    }
}

fn nearest_short(next: u64, low: u64) -> u64 {
    let mut n = (next & !(SHORT_NUMBERS - 1)) | low;
    if n + SHORT_NUMBERS / 2 <= next {
        n = n.wrapping_add(SHORT_NUMBERS);
    } else if n > next + SHORT_NUMBERS / 2 && n >= SHORT_NUMBERS {
        n -= SHORT_NUMBERS;
    }
    n & NUMBER_MASK
}

struct ReplayWindow {
    init: bool,
    last: u64,
    bits: [u64; REPLAY_WORDS],
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self {
            init: false,
            last: 0,
            bits: [0; REPLAY_WORDS],
        }
    }
}

impl ReplayWindow {
    fn next_expected(&self) -> u64 {
        if self.init { self.last + 1 } else { 0 }
    }

    fn admit(&mut self, n: u64) -> bool {
        if !self.init {
            self.init = true;
            self.last = n;
            if let Some(w0) = self.bits.first_mut() {
                *w0 = 1;
            }
            return true;
        }
        if n > self.last {
            let shift = n - self.last;
            if shift >= REPLAY_WINDOW {
                self.bits.fill(0);
            } else {
                let word_shift = (shift / 64) as usize;
                let bit_shift = (shift % 64) as u32;
                for i in (0..REPLAY_WORDS).rev() {
                    let mut w = i
                        .checked_sub(word_shift)
                        .and_then(|idx| self.bits.get(idx).copied())
                        .map_or(0, |v| v << bit_shift);
                    if bit_shift > 0
                        && let Some(prev) = i
                            .checked_sub(word_shift + 1)
                            .and_then(|idx| self.bits.get(idx).copied())
                    {
                        w |= prev >> (64 - bit_shift);
                    }
                    if let Some(slot) = self.bits.get_mut(i) {
                        *slot = w;
                    }
                }
            }
            self.last = n;
            if let Some(w0) = self.bits.first_mut() {
                *w0 |= 1;
            }
            return true;
        }
        let diff = self.last - n;
        if diff >= REPLAY_WINDOW {
            return false;
        }
        let word = (diff / 64) as usize;
        let bit = 1u64 << (diff % 64);
        let Some(slot) = self.bits.get_mut(word) else {
            return false;
        };
        if (*slot & bit) != 0 {
            return false;
        }
        *slot |= bit;
        true
    }
}

struct PhaseKeys {
    send: LessSafeKey,
    recv: LessSafeKey,
}

struct SessionInner {
    phase: [Option<PhaseKeys>; 2],
    send_num: [u64; 2],
    window: [ReplayWindow; 2],
    upgraded: bool,
    chain: Option<[u8; 32]>,
}

struct SessionSeed<'a> {
    psk: &'a [u8; PSK_SIZE],
    dh: &'a [u8; PUB_SIZE],
    eph_c: &'a [u8; PUB_SIZE],
    eph_s: &'a [u8; PUB_SIZE],
    id: u32,
    version: u8,
    caps: u64,
}

pub(crate) struct Session {
    id: u32,
    caps: u64,
    inner: Mutex<SessionInner>,
}

impl Session {
    fn create(seed: SessionSeed<'_>) -> io::Result<Self> {
        let prk = hkdf_extract(seed.psk, seed.dh);
        let ver = [seed.version];
        let mut send_key = [0u8; 32];
        let mut recv_key = [0u8; 32];
        hkdf_expand_prk(
            &prk,
            &[b"tsubasa key c2s v0|", seed.eph_c, seed.eph_s, &ver],
            &mut send_key,
        )?;
        hkdf_expand_prk(
            &prk,
            &[b"tsubasa key s2c v0|", seed.eph_c, seed.eph_s, &ver],
            &mut recv_key,
        )?;
        let phase0 = PhaseKeys {
            send: new_aes256_gcm(&send_key)?,
            recv: new_aes256_gcm(&recv_key)?,
        };
        let chain = if (seed.caps & CAP_PQ) != 0 {
            let mut c = [0u8; 32];
            let caps_le = seed.caps.to_le_bytes();
            hkdf_expand_prk(
                &prk,
                &[b"tsubasa chain v1|", seed.eph_c, seed.eph_s, &ver, &caps_le],
                &mut c,
            )?;
            Some(c)
        } else {
            None
        };
        Ok(Self {
            id: seed.id,
            caps: seed.caps,
            inner: Mutex::new(SessionInner {
                phase: [Some(phase0), None],
                send_num: [0, 0],
                window: [ReplayWindow::default(), ReplayWindow::default()],
                upgraded: false,
                chain,
            }),
        })
    }

    pub(crate) fn has(&self, cap: u64) -> bool {
        (self.caps & cap) == cap
    }

    pub(crate) fn short_header(&self) -> bool {
        self.has(CAP_312)
    }

    pub(crate) fn header_size(&self) -> usize {
        if self.short_header() {
            SHORT_HEADER
        } else {
            HEADER_SIZE
        }
    }

    pub(crate) fn overhead(&self) -> usize {
        self.header_size() + TAG_SIZE
    }

    pub(crate) fn upgraded(&self) -> bool {
        lock(&self.inner).upgraded
    }

    pub(crate) fn upgrade(
        &self,
        shared: &[u8; 32],
        transcript: &[u8],
        drop_phase0: bool,
    ) -> io::Result<()> {
        let mut inner = lock(&self.inner);
        let chain = inner
            .chain
            .take()
            .ok_or_else(|| invalid_data("tsubasa session cannot upgrade"))?;
        let prk = hkdf_extract(&chain, shared);
        let h = Sha256::digest(transcript);
        let mut send_key = [0u8; 32];
        let mut recv_key = [0u8; 32];
        hkdf_expand_prk(
            &prk,
            &[b"tsubasa key c2s pq v1|", h.as_slice()],
            &mut send_key,
        )?;
        hkdf_expand_prk(
            &prk,
            &[b"tsubasa key s2c pq v1|", h.as_slice()],
            &mut recv_key,
        )?;
        inner.phase[1] = Some(PhaseKeys {
            send: new_aes256_gcm(&send_key)?,
            recv: new_aes256_gcm(&recv_key)?,
        });
        inner.upgraded = true;
        if drop_phase0 {
            inner.phase[0] = None;
        }
        Ok(())
    }

    pub(crate) fn seal(&self, frame: &[u8], initial: bool) -> io::Result<(Vec<u8>, u64)> {
        let mut inner = lock(&self.inner);
        let ph = usize::from(inner.upgraded && !initial);
        let num = inner
            .send_num
            .get(ph)
            .copied()
            .ok_or_else(|| invalid_data("tsubasa invalid phase"))?;
        if num > NUMBER_MASK {
            return Err(invalid_data("tsubasa packet numbers exhausted"));
        }
        if let Some(slot) = inner.send_num.get_mut(ph) {
            *slot = num + 1;
        }
        let ctr = ((ph as u64) << 63) | num;
        let head = self.header_size();
        let mut out = Vec::with_capacity(head + frame.len() + TAG_SIZE);
        out.extend_from_slice(&self.id.to_be_bytes());
        if self.short_header() {
            out.push((ctr >> PATH_SHIFT) as u8);
            out.push((ctr >> 16) as u8);
            out.push((ctr >> 8) as u8);
            out.push(ctr as u8);
        } else {
            out.extend_from_slice(&ctr.to_be_bytes());
        }
        out.extend_from_slice(frame);
        let key = inner
            .phase
            .get(ph)
            .and_then(Option::as_ref)
            .ok_or_else(|| invalid_data("tsubasa missing phase key"))?;
        let Some((aad, body)) = out.split_at_mut_checked(head) else {
            return Err(invalid_data("tsubasa header split failed"));
        };
        let tag = key
            .send
            .seal_in_place_separate_tag(nonce_for_counter(ctr), Aad::from(aad), body)
            .map_err(|_| invalid_data("tsubasa seal failed"))?;
        out.extend_from_slice(tag.as_ref());
        Ok((out, ctr))
    }

    pub(crate) fn open(&self, wire: &[u8]) -> io::Result<(Vec<u8>, PacketMeta)> {
        let head = self.header_size();
        if wire.len() < head + TAG_SIZE {
            return Err(invalid_data("tsubasa short packet"));
        }
        let Some((aad, cipher)) = wire.split_at_checked(head) else {
            return Err(invalid_data("tsubasa short packet"));
        };
        let [s0, s1, s2, s3, flags, rest_hdr @ ..] = aad else {
            return Err(invalid_data("tsubasa short header"));
        };
        let sid = u32::from_be_bytes([*s0, *s1, *s2, *s3]);
        if sid != self.id {
            return Err(invalid_data("tsubasa wrong session id"));
        }
        let path = *flags & 0x7f;
        let ph = usize::from(*flags >> 7);
        if path != 0 {
            return Err(invalid_data("tsubasa unexpected path"));
        }
        let mut inner = lock(&self.inner);
        let next = inner.window.get(ph).map_or(0, ReplayWindow::next_expected);
        let ctr = if self.short_header() {
            let [b0, b1, b2] = rest_hdr else {
                return Err(invalid_data("tsubasa short header len"));
            };
            let low = (u64::from(*b0) << 16) | (u64::from(*b1) << 8) | u64::from(*b2);
            (u64::from(*flags) << PATH_SHIFT) | nearest_short(next, low)
        } else {
            let [b1, b2, b3, b4, b5, b6, b7] = rest_hdr else {
                return Err(invalid_data("tsubasa long header len"));
            };
            u64::from_be_bytes([*flags, *b1, *b2, *b3, *b4, *b5, *b6, *b7])
        };
        let meta = PacketMeta::parse(ctr);
        let key = inner
            .phase
            .get(ph)
            .and_then(Option::as_ref)
            .ok_or_else(|| invalid_data("tsubasa missing recv key"))?;
        let mut buf = cipher.to_vec();
        let plain_len = key
            .recv
            .open_in_place(nonce_for_counter(ctr), Aad::from(aad), &mut buf)
            .map_err(|_| invalid_data("tsubasa auth failed"))?
            .len();
        buf.truncate(plain_len);
        let admitted = inner
            .window
            .get_mut(ph)
            .is_some_and(|w| w.admit(meta.number));
        if !admitted {
            return Err(invalid_data("tsubasa replay packet"));
        }
        Ok((buf, meta))
    }
}

pub(crate) struct PlainInitiator {
    psk: [u8; PSK_SIZE],
    priv_key: X25519Priv,
    eph_c: [u8; PUB_SIZE],
    caps: u64,
}

impl PlainInitiator {
    pub(crate) fn new(psk: [u8; PSK_SIZE], caps: u64) -> io::Result<Self> {
        let (priv_key, eph_c) = x25519_generate()?;
        Ok(Self {
            psk,
            priv_key,
            eph_c,
            caps,
        })
    }

    pub(crate) fn hello(&self) -> io::Result<Vec<u8>> {
        let mut hs_key = [0u8; 32];
        hkdf_expand_parts(
            &self.psk,
            &[b"tsubasa-handshake-v1|", &self.eph_c],
            &mut hs_key,
        )?;
        let aead = new_aes256_gcm(&hs_key)?;
        let nonce: [u8; NONCE_SIZE] = rand::rng().random();
        let size = rand::rng().random_range(HS_PAD_TO..=HS_MAX);
        let head = 4 + PUB_SIZE + NONCE_SIZE;
        let pt_len = size - head - TAG_SIZE;
        let mut pt = write_hello_plaintext(pt_len, &[MIN_VERSION, VERSION], self.caps);
        let tag = aead
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&self.eph_c),
                &mut pt,
            )
            .map_err(|_| invalid_data("tsubasa hello seal failed"))?;
        let mut out = Vec::with_capacity(size);
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&self.eph_c);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&pt);
        out.extend_from_slice(tag.as_ref());
        Ok(out)
    }

    pub(crate) fn finish(&self, resp: &[u8]) -> io::Result<Session> {
        let head = PUB_SIZE + NONCE_SIZE;
        if resp.len() < head + 12 + TAG_SIZE {
            return Err(invalid_data("tsubasa short handshake response"));
        }
        let Some((hdr, body)) = resp.split_at_checked(head) else {
            return Err(invalid_data("tsubasa short handshake response"));
        };
        let Some((eph_s_b, nonce_b)) = hdr.split_at_checked(PUB_SIZE) else {
            return Err(invalid_data("tsubasa short handshake response"));
        };
        let eph_s: [u8; PUB_SIZE] = eph_s_b
            .try_into()
            .map_err(|_| invalid_data("tsubasa eph_s"))?;
        let nonce: [u8; NONCE_SIZE] = nonce_b
            .try_into()
            .map_err(|_| invalid_data("tsubasa nonce"))?;
        let mut hs_key = [0u8; 32];
        hkdf_expand_parts(
            &self.psk,
            &[b"tsubasa-handshake-v1|", &self.eph_c, &eph_s],
            &mut hs_key,
        )?;
        let aead = new_aes256_gcm(&hs_key)?;
        let mut pt = body.to_vec();
        let pt_len = aead
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&eph_s),
                &mut pt,
            )
            .map_err(|_| invalid_data("tsubasa handshake auth failed"))?
            .len();
        pt.truncate(pt_len);
        let (sid, version, peer_caps) = parse_resp_plaintext(&pt)?;
        let dh = x25519_dh(&self.priv_key, &eph_s)?;
        Session::create(SessionSeed {
            psk: &self.psk,
            dh: &dh,
            eph_c: &self.eph_c,
            eph_s: &eph_s,
            id: sid,
            version,
            caps: self.caps & peer_caps,
        })
    }
}

pub(crate) struct HybridInit {
    pub(crate) x25519: [u8; PUB_SIZE],
    pub(crate) kem_key: Vec<u8>,
    pub(crate) nonce: [u8; NONCE_SIZE],
    pub(crate) sealed: Vec<u8>,
}

pub(crate) struct HybridInitiator {
    psk: [u8; PSK_SIZE],
    priv_key: X25519Priv,
    eph_c: [u8; PUB_SIZE],
    dk: DecapsulationKey,
    ek: Vec<u8>,
    caps: u64,
}

impl HybridInitiator {
    pub(crate) fn new(psk: [u8; PSK_SIZE], caps: u64) -> io::Result<Self> {
        let (priv_key, eph_c) = x25519_generate()?;
        let (dk, ek) = mlkem_generate();
        Ok(Self {
            psk,
            priv_key,
            eph_c,
            dk,
            ek,
            caps: caps | CAP_PQ,
        })
    }

    pub(crate) fn init(&self, sealed_len: usize) -> io::Result<HybridInit> {
        if sealed_len < HYBRID_INIT_MIN {
            return Err(invalid_data("tsubasa hybrid init too short"));
        }
        let mut hs_key = [0u8; 32];
        hkdf_expand_parts(
            &self.psk,
            &[
                b"tsubasa-handshake-v1|",
                HYBRID_LABEL,
                b"init|",
                &self.eph_c,
            ],
            &mut hs_key,
        )?;
        let aead = new_aes256_gcm(&hs_key)?;
        let nonce: [u8; NONCE_SIZE] = rand::rng().random();
        let mut pt =
            write_hello_plaintext(sealed_len - TAG_SIZE, &[MIN_VERSION, VERSION], self.caps);
        let mut aad = Vec::with_capacity(PUB_SIZE + self.ek.len());
        aad.extend_from_slice(&self.eph_c);
        aad.extend_from_slice(&self.ek);
        let tag = aead
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&aad),
                &mut pt,
            )
            .map_err(|_| invalid_data("tsubasa hybrid init seal failed"))?;
        pt.extend_from_slice(tag.as_ref());
        Ok(HybridInit {
            x25519: self.eph_c,
            kem_key: self.ek.clone(),
            nonce,
            sealed: pt,
        })
    }

    pub(crate) fn finish(
        &self,
        eph_s: &[u8; PUB_SIZE],
        kem_ct: &[u8],
        nonce: [u8; NONCE_SIZE],
        sealed: &[u8],
    ) -> io::Result<Session> {
        if kem_ct.len() != HYBRID_KEM_CIPHER_SIZE || sealed.len() < HYBRID_REPLY_MIN {
            return Err(invalid_data("tsubasa short hybrid reply"));
        }
        let mut hs_key = [0u8; 32];
        hkdf_expand_parts(
            &self.psk,
            &[
                b"tsubasa-handshake-v1|",
                HYBRID_LABEL,
                b"reply|",
                &self.eph_c,
                eph_s,
            ],
            &mut hs_key,
        )?;
        let aead = new_aes256_gcm(&hs_key)?;
        let mut aad = Vec::with_capacity(PUB_SIZE + kem_ct.len());
        aad.extend_from_slice(eph_s);
        aad.extend_from_slice(kem_ct);
        let mut pt = sealed.to_vec();
        let pt_len = aead
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&aad),
                &mut pt,
            )
            .map_err(|_| invalid_data("tsubasa hybrid reply auth failed"))?
            .len();
        pt.truncate(pt_len);
        let (sid, version, peer_caps) = parse_resp_plaintext(&pt)?;
        let dh = x25519_dh(&self.priv_key, eph_s)?;
        let shared = mlkem_decapsulate(&self.dk, kem_ct)?;
        let sess = Session::create(SessionSeed {
            psk: &self.psk,
            dh: &dh,
            eph_c: &self.eph_c,
            eph_s,
            id: sid,
            version,
            caps: (self.caps | CAP_PQ) & (peer_caps | CAP_PQ),
        })?;
        let mut transcript = Vec::with_capacity(HYBRID_LABEL.len() + self.ek.len() + kem_ct.len());
        transcript.extend_from_slice(HYBRID_LABEL);
        transcript.extend_from_slice(&self.ek);
        transcript.extend_from_slice(kem_ct);
        sess.upgrade(&shared, &transcript, true)?;
        Ok(sess)
    }
}

fn parse_resp_plaintext(pt: &[u8]) -> io::Result<(u32, u8, u64)> {
    let [t0, t1, t2, t3, t4, t5, t6, t7, s0, s1, s2, s3, rest @ ..] = pt else {
        return Err(invalid_data("tsubasa short response plaintext"));
    };
    let raw_ts = u64::from_be_bytes([*t0, *t1, *t2, *t3, *t4, *t5, *t6, *t7]);
    let ts = i64::try_from(raw_ts).map_err(|_| invalid_data("tsubasa stale timestamp"))?;
    let now = unix_now();
    if ts < now - MAX_SKEW_SECS || ts > now + MAX_SKEW_SECS {
        return Err(invalid_data("tsubasa handshake timestamp out of window"));
    }
    let sid = u32::from_be_bytes([*s0, *s1, *s2, *s3]);
    let (versions, peer_caps) =
        parse_fields(rest).ok_or_else(|| invalid_data("tsubasa malformed handshake fields"))?;
    if sid == 0 {
        return Err(invalid_data("tsubasa protocol version mismatch"));
    }
    let [ver] = versions else {
        return Err(invalid_data("tsubasa unexpected protocol version"));
    };
    if *ver < MIN_VERSION || *ver > VERSION {
        return Err(invalid_data("tsubasa unexpected protocol version"));
    }
    Ok((sid, *ver, peer_caps))
}
