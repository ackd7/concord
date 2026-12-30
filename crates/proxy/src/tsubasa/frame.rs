use std::io;

use crate::util::invalid_data;

pub(crate) const FLAG_FIELDS: u8 = 0x80;
pub(crate) const FLAG_WANT: u8 = 0x40;
const TYPE_BITS: u8 = 0x3F;

pub(crate) const TYPE_NONE: u8 = 0x00;
pub(crate) const TYPE_DATA: u8 = 0x01;
pub(crate) const TYPE_KEEPALIVE: u8 = 0x03;
pub(crate) const TYPE_KEM: u8 = 0x0E;
pub(crate) const TYPE_STREAM: u8 = 0x0F;
pub(crate) const TYPE_STREAM_SHORT: u8 = 0x13;
pub(crate) const TYPE_DATA_SHORT: u8 = 0x14;

pub(crate) const FIELD_REPORT: u8 = 0x01;
pub(crate) const FIELD_SEEN: u8 = 0x02;
pub(crate) const FIELD_BRIEF: u8 = 0x05;
pub(crate) const FIELD_DECL_LO: u8 = 0x10;
pub(crate) const FIELD_EVERY: u8 = 0x17;
pub(crate) const FIELD_DECL_HI: u8 = 0x1A;

pub(crate) const KEEP_OVER: u8 = 2;

pub(crate) const KEM_KEY_SOURCE: u8 = 1;
pub(crate) const KEM_KEY_REPAIR: u8 = 2;
pub(crate) const KEM_CIPHER_SOURCE: u8 = 3;
pub(crate) const KEM_CIPHER_REPAIR: u8 = 4;
pub(crate) const KEM_HAVE: u8 = 5;

pub(crate) const KEM_HDR: usize = 9;
pub(crate) const STREAM_HDR: usize = 7;
pub(crate) const STREAM_SHORT_HDR: usize = 2;
pub(crate) const DATA_HDR: usize = 7;
pub(crate) const DATA_SHORT_HDR: usize = 4;

const BRIEF_MASK: u32 = (1 << 24) - 1;

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct TunnelAck {
    pub(crate) path: u8,
    pub(crate) ctr: u64,
    pub(crate) packets: u64,
    pub(crate) bytes: u64,
    pub(crate) recv_at_us: u64,
    pub(crate) hold_us: u32,
}

pub(crate) fn append_field(dst: &mut Vec<u8>, tag: u8, val: &[u8]) {
    dst.push(tag);
    dst.push(val.len() as u8);
    dst.extend_from_slice(val);
}

pub(crate) fn encode_ack_full(a: &TunnelAck) -> [u8; 37] {
    let mut b = Vec::with_capacity(37);
    b.push(a.path);
    b.extend_from_slice(&a.ctr.to_be_bytes());
    b.extend_from_slice(&a.packets.to_be_bytes());
    b.extend_from_slice(&a.bytes.to_be_bytes());
    b.extend_from_slice(&a.recv_at_us.to_be_bytes());
    b.extend_from_slice(&a.hold_us.to_be_bytes());
    b.try_into().unwrap_or([0; 37])
}

pub(crate) fn encode_ack_brief(a: &TunnelAck) -> [u8; 17] {
    let w0 = ((u32::from(a.path) << 24) | ((a.ctr as u32) & BRIEF_MASK)).to_be_bytes();
    let w1 = (((a.packets as u32) << 8) | (((a.bytes >> 24) as u32) & 0xff)).to_be_bytes();
    let hold = a.hold_us.min(BRIEF_MASK);
    [
        w0[0],
        w0[1],
        w0[2],
        w0[3],
        w1[0],
        w1[1],
        w1[2],
        w1[3],
        (a.bytes >> 16) as u8,
        (a.bytes >> 8) as u8,
        a.bytes as u8,
        (a.recv_at_us >> 16) as u8,
        (a.recv_at_us >> 8) as u8,
        a.recv_at_us as u8,
        (hold >> 16) as u8,
        (hold >> 8) as u8,
        hold as u8,
    ]
}

pub(crate) fn attach_fields(frame: &mut Vec<u8>, fields: &[u8], want: bool) {
    if !fields.is_empty() {
        if let Some(first) = frame.first_mut() {
            *first |= FLAG_FIELDS;
        }
        frame.extend_from_slice(fields);
        frame.extend_from_slice(&(fields.len() as u16).to_be_bytes());
    }
    if want && let Some(first) = frame.first_mut() {
        *first |= FLAG_WANT;
    }
}

pub(crate) fn split_plain(plain: &[u8]) -> io::Result<(u8, &[u8], &[u8], bool)> {
    let Some((&first, rest)) = plain.split_first() else {
        return Err(invalid_data("tsubasa empty plaintext"));
    };
    let want = (first & FLAG_WANT) != 0;
    let ty = first & TYPE_BITS;
    let (body, fields) = if (first & FLAG_FIELDS) != 0 {
        let Some((prefix, len_bytes)) = rest.split_at_checked(rest.len().saturating_sub(2)) else {
            return Err(invalid_data("tsubasa truncated fields"));
        };
        let [hi, lo] = len_bytes else {
            return Err(invalid_data("tsubasa truncated fields"));
        };
        let n = usize::from(u16::from_be_bytes([*hi, *lo]));
        let Some(split) = prefix.len().checked_sub(n) else {
            return Err(invalid_data("tsubasa fields out of bounds"));
        };
        prefix
            .split_at_checked(split)
            .ok_or_else(|| invalid_data("tsubasa fields out of bounds"))?
    } else {
        (rest, &[][..])
    };
    Ok((ty, body, fields, want))
}

pub(crate) struct FieldsIter<'a>(pub(crate) &'a [u8]);

impl<'a> Iterator for FieldsIter<'a> {
    type Item = (u8, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let [tag, len_b, rest @ ..] = self.0 else {
            return None;
        };
        let len = usize::from(*len_b);
        let Some((val, tail)) = rest.split_at_checked(len) else {
            self.0 = &[];
            return None;
        };
        self.0 = tail;
        Some((*tag, val))
    }
}

pub(crate) fn build_kem(
    kind: u8,
    n: u8,
    idx: u8,
    seed: u32,
    data: &[u8],
    pad_to: usize,
) -> Vec<u8> {
    let total = pad_to.max(KEM_HDR + data.len());
    let mut out = Vec::with_capacity(total);
    out.push(TYPE_KEM);
    out.push(kind);
    out.push(n);
    out.push(idx);
    out.extend_from_slice(&seed.to_be_bytes());
    out.push(data.len() as u8);
    out.extend_from_slice(data);
    out.resize(total, 0);
    out
}

pub(crate) struct KemFrame<'a> {
    pub(crate) kind: u8,
    pub(crate) n: u8,
    pub(crate) idx: u8,
    pub(crate) seed: u32,
    pub(crate) data: &'a [u8],
}

pub(crate) fn parse_kem(body: &[u8]) -> io::Result<KemFrame<'_>> {
    let [kind, n, idx, s0, s1, s2, s3, len_b, rest @ ..] = body else {
        return Err(invalid_data("tsubasa short kem frame"));
    };
    let len = usize::from(*len_b);
    let data = rest
        .get(..len)
        .ok_or_else(|| invalid_data("tsubasa truncated kem data"))?;
    Ok(KemFrame {
        kind: *kind,
        n: *n,
        idx: *idx,
        seed: u32::from_be_bytes([*s0, *s1, *s2, *s3]),
        data,
    })
}

pub(crate) fn build_stream_full(token: u32, pkt: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(STREAM_HDR + pkt.len());
    out.push(TYPE_STREAM);
    out.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
    out.extend_from_slice(&token.to_be_bytes());
    out.extend_from_slice(pkt);
    out
}

pub(crate) fn build_stream_short(token: u32, pkt: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(STREAM_SHORT_HDR + pkt.len());
    out.push(TYPE_STREAM_SHORT);
    out.push(token as u8);
    out.extend_from_slice(pkt);
    out
}

pub(crate) fn build_data(seq: u32, data: &[u8], short: bool) -> Vec<u8> {
    if short {
        let mut out = Vec::with_capacity(DATA_SHORT_HDR + data.len());
        out.push(TYPE_DATA_SHORT);
        out.push((seq >> 16) as u8);
        out.push((seq >> 8) as u8);
        out.push(seq as u8);
        out.extend_from_slice(data);
        out
    } else {
        let mut out = Vec::with_capacity(DATA_HDR + data.len());
        out.push(TYPE_DATA);
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(data);
        out
    }
}

pub(crate) fn parse_stream_frame(
    ty: u8,
    body: &[u8],
    expected_token: u32,
) -> io::Result<(u32, &[u8])> {
    if ty == TYPE_STREAM_SHORT {
        let Some((&tok, rest)) = body.split_first() else {
            return Err(invalid_data("tsubasa short stream frame"));
        };
        if tok != (expected_token as u8) {
            return Err(invalid_data("tsubasa short stream token mismatch"));
        }
        return Ok((expected_token, rest));
    }
    let [l0, l1, t0, t1, t2, t3, rest @ ..] = body else {
        return Err(invalid_data("tsubasa truncated stream frame"));
    };
    let len = usize::from(u16::from_be_bytes([*l0, *l1]));
    let token = u32::from_be_bytes([*t0, *t1, *t2, *t3]);
    let payload = rest
        .get(..len)
        .ok_or_else(|| invalid_data("tsubasa stream payload out of bounds"))?;
    Ok((token, payload))
}

pub(crate) fn parse_data_frame(ty: u8, body: &[u8]) -> io::Result<&[u8]> {
    if ty == TYPE_DATA_SHORT {
        return body
            .get(3..)
            .ok_or_else(|| invalid_data("tsubasa short data frame"));
    }
    let [l0, l1, _, _, _, _, rest @ ..] = body else {
        return Err(invalid_data("tsubasa truncated data frame"));
    };
    let len = usize::from(u16::from_be_bytes([*l0, *l1]));
    rest.get(..len)
        .ok_or_else(|| invalid_data("tsubasa data payload out of bounds"))
}
