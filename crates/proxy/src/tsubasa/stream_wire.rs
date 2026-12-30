use std::io;

use super::fec::repair_seed;
use crate::util::invalid_data;

pub(crate) const F_STREAM: u8 = 0x01;
pub(crate) const F_MAX_DATA: u8 = 0x03;
pub(crate) const F_RESET: u8 = 0x04;
pub(crate) const F_OPEN: u8 = 0x05;
pub(crate) const F_PING: u8 = 0x06;
pub(crate) const F_REPAIR: u8 = 0x07;
pub(crate) const F_ACK_FREQ: u8 = 0x09;
pub(crate) const F_DATAGRAM: u8 = 0x0A;
pub(crate) const F_MEMBER: u8 = 0x0B;
pub(crate) const F_TALLY: u8 = 0x0D;
pub(crate) const F_WINDOWS: u8 = 0x0E;
pub(crate) const F_GONE: u8 = 0x0F;
pub(crate) const F_BRIEF_MEMBER: u8 = 0x10;
pub(crate) const F_BRIEF_REPAIR: u8 = 0x11;
pub(crate) const F_AGAIN: u8 = 0x12;
pub(crate) const F_WAYS: u8 = 0x13;
pub(crate) const F_WHOLE_REPAIR: u8 = 0x14;
pub(crate) const F_COPY: u8 = 0x15;
pub(crate) const F_LAST: u8 = 0x18;
pub(crate) const F_LAST_REPAIR: u8 = 0x1C;

pub(crate) const FLAG_FIN: u8 = 0x01;
pub(crate) const FLAG_UNCUT: u8 = 0x01;
pub(crate) const FLAG_BRIEF: u8 = 0x02;

pub(crate) const DATAGRAM_PACKET_BYTE: u8 = 0x01;
pub(crate) const STRIPE_MAX: usize = 256;
pub(crate) const STRIPES_ALL: usize = 400;
const LAST_TAIL_LEN: usize = 3;

pub(crate) fn put_uv(dst: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        dst.push((v as u8) | 0x80);
        v >>= 7;
    }
    dst.push(v as u8);
}

pub(crate) fn read_uv(b: &mut &[u8]) -> Option<u64> {
    let mut x = 0u64;
    let mut s = 0u32;
    for (i, &byte) in b.iter().enumerate() {
        if i == 10 {
            return None;
        }
        if byte < 0x80 {
            if i == 9 && byte > 1 {
                return None;
            }
            *b = b.get(i + 1..).unwrap_or_default();
            return Some(x | (u64::from(byte) << s));
        }
        x |= u64::from(byte & 0x7f) << s;
        s += 7;
    }
    None
}

#[derive(Clone, Debug)]
pub(crate) struct HeldStripe {
    pub(crate) first: u64,
    pub(crate) whole: bool,
    pub(crate) packets: usize,
    pub(crate) repairs: usize,
}

#[derive(Clone, Debug)]
pub(crate) struct Tally {
    pub(crate) largest: u64,
    pub(crate) settled: u64,
    pub(crate) next: u64,
    pub(crate) stripes: Vec<HeldStripe>,
    pub(crate) more: bool,
}

pub(crate) fn append_tally(dst: &mut Vec<u8>, t: &Tally) {
    dst.push(F_TALLY);
    put_uv(dst, t.largest);
    put_uv(dst, (t.largest + 1).saturating_sub(t.settled));
    put_uv(dst, (t.largest + 1).saturating_sub(t.next));
    let n = ((t.stripes.len() as u64) << 1) | u64::from(t.more);
    put_uv(dst, n);
    let mut prev = t.largest;
    for (i, s) in t.stripes.iter().enumerate() {
        if i == 0 {
            put_uv(dst, prev.saturating_sub(s.first));
        } else {
            put_uv(dst, s.first.saturating_sub(prev));
        }
        prev = s.first;
        if s.whole {
            dst.push(0);
        } else {
            put_uv(dst, (s.packets as u64) + 1);
            put_uv(dst, s.repairs as u64);
        }
    }
}

fn read_tally(r: &mut &[u8]) -> Option<Tally> {
    let largest = read_uv(r)?;
    let settled_off = read_uv(r)?;
    let next_off = read_uv(r)?;
    let n = read_uv(r)?;
    let count = (n >> 1) as usize;
    if settled_off > largest + 1 || next_off > largest + 1 || count > STRIPES_ALL {
        return None;
    }
    let settled = largest + 1 - settled_off;
    let next = largest + 1 - next_off;
    let more = (n & 1) != 0;
    let mut stripes = Vec::with_capacity(count.min(r.len() / 2));
    let mut prev = largest;
    for i in 0..count {
        let gap = read_uv(r)?;
        let first = if i == 0 {
            if gap > prev {
                return None;
            }
            prev - gap
        } else {
            if gap == 0 || gap > largest.saturating_sub(prev) {
                return None;
            }
            prev + gap
        };
        if first == 0 {
            return None;
        }
        prev = first;
        let st = read_uv(r)?;
        let (whole, packets, repairs) = if st == 0 {
            (true, 0, 0)
        } else {
            let rep = read_uv(r)?;
            let p = (st - 1) as usize;
            let rp = rep as usize;
            if p > STRIPE_MAX || rp > 4 * STRIPE_MAX {
                return None;
            }
            (false, p, rp)
        };
        stripes.push(HeldStripe {
            first,
            whole,
            packets,
            repairs,
        });
    }
    Some(Tally {
        largest,
        settled,
        next,
        stripes,
        more,
    })
}

pub(crate) enum StreamFrame<'a> {
    Stream {
        id: u64,
        off: u64,
        fin: bool,
        data: &'a [u8],
    },
    MaxData {
        id: u64,
        max: u64,
    },
    Windows {
        stream: u64,
        conn: u64,
    },
    Reset {
        id: u64,
        code: u8,
    },
    Open,
    Ping,
    Gone,
    Tally(Tally),
    AckFreq,
    Datagram {
        id: u64,
        data: &'a [u8],
    },
    Member {
        index: usize,
        off: u64,
        brief: bool,
    },
    Repair {
        first: u64,
        span: u64,
        k: usize,
        seed: u32,
        brief: bool,
        uncut: bool,
        coded: &'a [u8],
    },
}

pub(crate) struct ParsedPacket<'a> {
    pub(crate) pn: u64,
    pub(crate) below: u64,
    pub(crate) own_part: &'a [u8],
    pub(crate) frames: Vec<StreamFrame<'a>>,
}

fn is_report_type(ty: u8) -> bool {
    matches!(ty, F_TALLY | F_GONE | F_AGAIN | F_WAYS | F_COPY)
}

pub(crate) fn parse_packet(p: &[u8]) -> io::Result<ParsedPacket<'_>> {
    let mut r = p;
    let mut frames = Vec::with_capacity(4);
    if let Some((&0, after)) = r.split_first() {
        r = after;
        let n = read_uv(&mut r).ok_or_else(|| invalid_data("stream report len"))? as usize;
        let Some((mut rep, tail)) = r.split_at_checked(n) else {
            return Err(invalid_data("stream report truncated"));
        };
        r = tail;
        parse_frames(&mut rep, 0, true, &mut frames)?;
        if r.is_empty() {
            return Ok(ParsedPacket {
                pn: 0,
                below: 0,
                own_part: &[],
                frames,
            });
        }
    }
    let own_part = r;
    let pn = read_uv(&mut r).ok_or_else(|| invalid_data("stream pn"))?;
    let below = read_uv(&mut r).ok_or_else(|| invalid_data("stream below"))?;
    if pn == 0 {
        return Err(invalid_data("stream pn zero"));
    }
    parse_frames(&mut r, pn, false, &mut frames)?;
    Ok(ParsedPacket {
        pn,
        below,
        own_part,
        frames,
    })
}

fn take_bytes<'a>(r: &mut &'a [u8], n: usize) -> io::Result<&'a [u8]> {
    let Some((head, tail)) = r.split_at_checked(n) else {
        return Err(invalid_data("stream frame truncated"));
    };
    *r = tail;
    Ok(head)
}

fn take_u8(r: &mut &[u8]) -> io::Result<u8> {
    take_bytes(r, 1)?
        .first()
        .copied()
        .ok_or_else(|| invalid_data("stream byte truncated"))
}

fn parse_frames<'a>(
    r: &mut &'a [u8],
    pn: u64,
    reports: bool,
    out: &mut Vec<StreamFrame<'a>>,
) -> io::Result<()> {
    while !r.is_empty() {
        let ty = take_u8(r)?;
        if is_report_type(ty) != reports {
            return Err(invalid_data("stream frame in wrong packet section"));
        }
        parse_one_frame(ty, r, pn, out)?;
    }
    Ok(())
}

fn parse_one_frame<'a>(
    ty: u8,
    r: &mut &'a [u8],
    pn: u64,
    out: &mut Vec<StreamFrame<'a>>,
) -> io::Result<()> {
    match ty {
        F_STREAM => {
            let flags = take_u8(r)?;
            let id = read_uv(r).ok_or_else(|| invalid_data("stream id"))?;
            let off = read_uv(r).ok_or_else(|| invalid_data("stream off"))?;
            let len = read_uv(r).ok_or_else(|| invalid_data("stream len"))? as usize;
            let data = take_bytes(r, len)?;
            out.push(StreamFrame::Stream {
                id,
                off,
                fin: (flags & FLAG_FIN) != 0,
                data,
            });
        }
        F_MAX_DATA => {
            let id = read_uv(r).ok_or_else(|| invalid_data("maxdata id"))?;
            let max = read_uv(r).ok_or_else(|| invalid_data("maxdata max"))?;
            out.push(StreamFrame::MaxData { id, max });
        }
        F_WINDOWS => {
            let stream = read_uv(r).ok_or_else(|| invalid_data("windows stream"))?;
            let conn = read_uv(r).ok_or_else(|| invalid_data("windows conn"))?;
            out.push(StreamFrame::Windows { stream, conn });
        }
        F_RESET => {
            let id = read_uv(r).ok_or_else(|| invalid_data("reset id"))?;
            let code = take_u8(r)?;
            out.push(StreamFrame::Reset { id, code });
        }
        F_OPEN => {
            let _id = read_uv(r).ok_or_else(|| invalid_data("open id"))?;
            let alen = usize::from(take_u8(r)?);
            let _addr = take_bytes(r, alen)?;
            out.push(StreamFrame::Open);
        }
        F_PING => out.push(StreamFrame::Ping),
        F_GONE => out.push(StreamFrame::Gone),
        F_COPY => {}
        F_AGAIN => {
            read_uv(r).ok_or_else(|| invalid_data("again"))?;
        }
        F_WAYS => {
            let n = read_uv(r).ok_or_else(|| invalid_data("ways count"))?;
            for _ in 0..n {
                take_u8(r)?;
                read_uv(r).ok_or_else(|| invalid_data("ways entry"))?;
            }
        }
        F_TALLY => {
            let tally = read_tally(r).ok_or_else(|| invalid_data("tally"))?;
            out.push(StreamFrame::Tally(tally));
        }
        F_ACK_FREQ => {
            let _seq = read_uv(r).ok_or_else(|| invalid_data("ackfreq seq"))?;
            let _every = read_uv(r).ok_or_else(|| invalid_data("ackfreq every"))?;
            let _delay_us = read_uv(r).ok_or_else(|| invalid_data("ackfreq delay"))?;
            out.push(StreamFrame::AckFreq);
        }
        F_DATAGRAM => {
            let id = read_uv(r).ok_or_else(|| invalid_data("datagram id"))?;
            let len = read_uv(r).ok_or_else(|| invalid_data("datagram len"))? as usize;
            let data = take_bytes(r, len)?;
            out.push(StreamFrame::Datagram { id, data });
        }
        _ => parse_fec_frame(ty, r, pn, out)?,
    }
    Ok(())
}

fn parse_fec_frame<'a>(
    ty: u8,
    r: &mut &'a [u8],
    pn: u64,
    out: &mut Vec<StreamFrame<'a>>,
) -> io::Result<()> {
    match ty {
        t if (F_LAST..=F_LAST + 3).contains(&t) => {
            let fin = (t & FLAG_FIN) != 0;
            let brief = (t & FLAG_BRIEF) != 0;
            let id = read_uv(r).ok_or_else(|| invalid_data("last id"))?;
            let off = read_uv(r).ok_or_else(|| invalid_data("last off"))?;
            let data_len = r
                .len()
                .checked_sub(LAST_TAIL_LEN)
                .ok_or_else(|| invalid_data("last tail truncated"))?;
            let data = take_bytes(r, data_len)?;
            let tail = take_bytes(r, LAST_TAIL_LEN)?;
            let [t0, t1, t2] = tail else {
                return Err(invalid_data("last tail"));
            };
            let index = usize::from(*t0);
            let stripe_off = u64::from(u16::from_be_bytes([*t1, *t2]));
            out.push(StreamFrame::Stream { id, off, fin, data });
            out.push(StreamFrame::Member {
                index,
                off: stripe_off,
                brief,
            });
        }
        t if (F_LAST_REPAIR..=F_LAST_REPAIR + 3).contains(&t) => {
            let uncut = (t & FLAG_UNCUT) != 0;
            let brief = (t & FLAG_BRIEF) != 0;
            let h = take_bytes(r, 8)?;
            let [h0, h1, h2, h3, h4, h5, h6, h7] = h else {
                return Err(invalid_data("last repair header"));
            };
            let back = (u64::from(*h0) << 16) | (u64::from(*h1) << 8) | u64::from(*h2);
            let first = pn.saturating_sub(back);
            let span = u64::from(u16::from_be_bytes([*h3, *h4]));
            let k = usize::from(*h5) + 1;
            let r_idx = usize::from(u16::from_be_bytes([*h6, *h7]));
            let coded = take_bytes(r, r.len())?;
            out.push(StreamFrame::Repair {
                first,
                span,
                k,
                seed: repair_seed(0, r_idx),
                brief,
                uncut,
                coded,
            });
        }
        F_MEMBER | F_BRIEF_MEMBER => {
            let index = read_uv(r).ok_or_else(|| invalid_data("member index"))? as usize;
            let off = read_uv(r).ok_or_else(|| invalid_data("member off"))?;
            out.push(StreamFrame::Member {
                index,
                off,
                brief: ty == F_BRIEF_MEMBER,
            });
        }
        F_REPAIR | F_BRIEF_REPAIR | F_WHOLE_REPAIR => {
            let brief = ty == F_BRIEF_REPAIR;
            let first = read_uv(r).ok_or_else(|| invalid_data("repair first"))?;
            let span = read_uv(r).ok_or_else(|| invalid_data("repair span"))?;
            let raw_k = read_uv(r).ok_or_else(|| invalid_data("repair k"))?;
            let (k, uncut) = if brief {
                ((raw_k >> 1) as usize, (raw_k & 1) != 0)
            } else {
                (raw_k as usize, ty == F_WHOLE_REPAIR)
            };
            let sb = take_bytes(r, 4)?;
            let [s0, s1, s2, s3] = sb else {
                return Err(invalid_data("repair seed"));
            };
            let seed = u32::from_be_bytes([*s0, *s1, *s2, *s3]);
            let len = read_uv(r).ok_or_else(|| invalid_data("repair len"))? as usize;
            let coded = take_bytes(r, len)?;
            out.push(StreamFrame::Repair {
                first,
                span,
                k,
                seed,
                brief,
                uncut,
                coded,
            });
        }
        _ => return Err(invalid_data("stream unknown frame type")),
    }
    Ok(())
}

pub(crate) fn append_open(dst: &mut Vec<u8>, id: u64, addr: &str) {
    dst.push(F_OPEN);
    put_uv(dst, id);
    dst.push(addr.len() as u8);
    dst.extend_from_slice(addr.as_bytes());
}

pub(crate) fn append_stream(dst: &mut Vec<u8>, id: u64, off: u64, fin: bool, data: &[u8]) {
    dst.push(F_STREAM);
    dst.push(u8::from(fin));
    put_uv(dst, id);
    put_uv(dst, off);
    put_uv(dst, data.len() as u64);
    dst.extend_from_slice(data);
}

pub(crate) fn append_max_data(dst: &mut Vec<u8>, id: u64, max: u64) {
    dst.push(F_MAX_DATA);
    put_uv(dst, id);
    put_uv(dst, max);
}

pub(crate) fn append_reset(dst: &mut Vec<u8>, id: u64, code: u8) {
    dst.push(F_RESET);
    put_uv(dst, id);
    dst.push(code);
}

pub(crate) fn append_member(dst: &mut Vec<u8>, index: usize, off: u64) {
    dst.push(F_MEMBER);
    put_uv(dst, index as u64);
    put_uv(dst, off);
}

pub(crate) fn append_repair(
    dst: &mut Vec<u8>,
    first: u64,
    span: u64,
    k: usize,
    seed: u32,
    uncut: bool,
    coded: &[u8],
) {
    dst.push(if uncut { F_WHOLE_REPAIR } else { F_REPAIR });
    put_uv(dst, first);
    put_uv(dst, span);
    put_uv(dst, k as u64);
    dst.extend_from_slice(&seed.to_be_bytes());
    put_uv(dst, coded.len() as u64);
    dst.extend_from_slice(coded);
}

pub(crate) fn append_datagram_frame(dst: &mut Vec<u8>, id: u64, payload: &[u8]) {
    dst.push(F_DATAGRAM);
    put_uv(dst, id);
    put_uv(dst, payload.len() as u64);
    dst.extend_from_slice(payload);
}

pub(crate) fn build_report_prefix(reports: &[u8]) -> Vec<u8> {
    if reports.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(1 + 4 + reports.len());
    out.push(0);
    put_uv(&mut out, reports.len() as u64);
    out.extend_from_slice(reports);
    out
}

pub(crate) fn encode_datagram_packet(token: u32, stream_id: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + 10 + payload.len());
    out.push(DATAGRAM_PACKET_BYTE);
    out.extend_from_slice(&token.to_be_bytes());
    put_uv(&mut out, stream_id);
    out.extend_from_slice(payload);
    out
}

pub(crate) fn parse_datagram_packet(pkt: &[u8]) -> Option<(u32, u64, &[u8])> {
    let [DATAGRAM_PACKET_BYTE, t0, t1, t2, t3, rest @ ..] = pkt else {
        return None;
    };
    let mut rest = rest;
    let token = u32::from_be_bytes([*t0, *t1, *t2, *t3]);
    let stream_id = read_uv(&mut rest)?;
    Some((token, stream_id, rest))
}
