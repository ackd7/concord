use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::time::{Instant, sleep};

use super::crypto::{CAP_BRIEF, CAP_DATAGRAM_PACKET, CAP_PQ, Session};
use super::frame::{
    DATA_HDR, DATA_SHORT_HDR, FIELD_BRIEF, FIELD_DECL_HI, FIELD_DECL_LO, FIELD_EVERY, FIELD_REPORT,
    FIELD_SEEN, FieldsIter, KEEP_OVER, STREAM_HDR, STREAM_SHORT_HDR, TYPE_DATA, TYPE_DATA_SHORT,
    TYPE_KEEPALIVE, TYPE_NONE, TYPE_STREAM, TYPE_STREAM_SHORT, TunnelAck, append_field,
    attach_fields, build_data, build_stream_full, build_stream_short, encode_ack_brief,
    encode_ack_full, parse_data_frame, parse_stream_frame, split_plain,
};
use super::handshake::Carrier;
use super::obfs::DataWire;
use super::stream_conn::{CONN_WINDOW, ConnHandle, ControlItem, STREAM_WINDOW};
use super::stream_wire::{
    F_PING, StreamFrame, append_datagram_frame, append_max_data, append_member, append_open,
    append_repair, append_reset, append_stream, append_tally, build_report_prefix,
    encode_datagram_packet, parse_datagram_packet, parse_packet, put_uv,
};
use super::stripe::{OutRepair, RecvTracker, SendTracker};
use crate::util::lock;

const ACK_DELAY: Duration = Duration::from_millis(5);
const SETTLE_WAIT: Duration = Duration::from_millis(20);
const REPORT_INTERVAL_DEFAULT: Duration = Duration::from_millis(250);
const PTO_BASE: Duration = Duration::from_millis(250);
const PTO_MAX: Duration = Duration::from_secs(2);
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const RECV_BUF_SIZE: usize = 65536;
const MIN_STREAM_PAYLOAD: usize = 256;
const FIELDS_ROOM: usize = 48;
const MEMBER_RESERVE: usize = 8;
const CTRL_FRAME_ESTIMATE: usize = 22;
const STREAM_FRAME_HDR_ESTIMATE: usize = 24;
const STREAM_FRAME_TAIL_MIN: usize = 32;
const DATAGRAM_PKT_OVERHEAD: usize = 15;
const PTO_SHIFT_MAX: u32 = 4;

pub(crate) struct Driver {
    handle: Arc<ConnHandle>,
    carrier: Carrier,
    session: Session,
    wire: DataWire,
    token: u32,
    max_wire: usize,
    keepalive: Duration,
    epoch: Instant,
    next_pn: u64,
    data_seq: u32,
    recv_tracker: RecvTracker,
    send_tracker: SendTracker,
    pending_repairs: VecDeque<OutRepair>,
    peer_sent_stream: bool,
    rx_high_ctr: u64,
    rx_high_at: Option<Instant>,
    rx_pkts: u64,
    rx_bytes: u64,
    rx_since_report: u64,
    report_every: Duration,
    last_report_at: Instant,
    want_report_now: bool,
    seen_decls: Vec<(u8, u16)>,
    decl_versions: HashMap<u8, u16>,
    ack_due: Option<Instant>,
    ack_now: bool,
    settle_due: Option<Instant>,
    pto_due: Option<Instant>,
    pto_count: u32,
    last_rx: Instant,
    last_tx: Instant,
}

impl Driver {
    pub(crate) fn new(
        handle: Arc<ConnHandle>,
        carrier: Carrier,
        session: Session,
        wire: DataWire,
        token: u32,
        max_wire: usize,
        keepalive: Duration,
    ) -> Self {
        let now = Instant::now();
        Self {
            handle,
            carrier,
            session,
            wire,
            token,
            max_wire,
            keepalive,
            epoch: now,
            next_pn: 1,
            data_seq: 0,
            recv_tracker: RecvTracker::new(),
            send_tracker: SendTracker::new(),
            pending_repairs: VecDeque::new(),
            peer_sent_stream: false,
            rx_high_ctr: 0,
            rx_high_at: None,
            rx_pkts: 0,
            rx_bytes: 0,
            rx_since_report: 0,
            report_every: REPORT_INTERVAL_DEFAULT,
            last_report_at: now,
            want_report_now: false,
            seen_decls: Vec::new(),
            decl_versions: HashMap::new(),
            ack_due: None,
            ack_now: false,
            settle_due: None,
            pto_due: None,
            pto_count: 0,
            last_rx: now,
            last_tx: now,
        }
    }

    fn max_stream_payload(&self, fields_room: usize) -> usize {
        let stream_hdr = if self.session.short_header() && self.peer_sent_stream {
            STREAM_SHORT_HDR
        } else {
            STREAM_HDR
        };
        let fixed =
            self.wire.client_overhead() + self.session.overhead() + stream_hdr + fields_room;
        self.max_wire.saturating_sub(fixed).max(MIN_STREAM_PAYLOAD)
    }

    pub(crate) async fn run(mut self) {
        let mut recv_buf = vec![0u8; RECV_BUF_SIZE];
        loop {
            if !self.handle.is_alive() {
                break;
            }
            if self.flush_outgoing().await.is_err() {
                break;
            }
            let next_deadline = self.next_timer();
            tokio::select! {
                res = self.carrier.recv(&mut recv_buf) => {
                    match res {
                        Ok(n) => {
                            if let Some(pkt) = recv_buf.get(..n)
                                && self.on_wire(pkt)
                            {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                _ = self.handle.notify.notified() => {}
                _ = sleep(next_deadline.saturating_duration_since(Instant::now())) => {
                    if self.on_timer().await {
                        break;
                    }
                }
            }
        }
        let close_frame = [TYPE_KEEPALIVE, KEEP_OVER, 0];
        if let Ok((sealed, _)) = self.session.seal(&close_frame, false) {
            let _ = self.carrier.send(&self.wire.wrap(&sealed)).await;
        }
        self.carrier.close();
        self.handle.close();
    }

    fn next_timer(&self) -> Instant {
        let report_due = (self.rx_since_report > 0 && !self.report_every.is_zero())
            .then(|| self.last_report_at + self.report_every);
        [
            Some(self.last_tx + self.keepalive),
            Some(self.last_rx + IDLE_TIMEOUT),
            self.ack_due,
            self.settle_due,
            self.pto_due,
            report_due,
        ]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(self.last_tx + self.keepalive)
    }

    async fn on_timer(&mut self) -> bool {
        let now = Instant::now();
        if self.settle_due.is_some_and(|t| now >= t) {
            self.settle_due = None;
            self.recv_tracker.settle_all();
            self.ack_now = true;
        }
        if self.ack_due.is_some_and(|t| now >= t) {
            self.ack_due = None;
            self.ack_now = true;
        }
        if self.rx_since_report > 0
            && !self.report_every.is_zero()
            && now >= self.last_report_at + self.report_every
        {
            self.want_report_now = true;
        }
        if self.pto_due.is_some_and(|t| now >= t) {
            if !self.send_tracker.is_empty() {
                self.pending_repairs.extend(self.send_tracker.pto_repairs());
                self.pto_count = (self.pto_count + 1).min(PTO_SHIFT_MAX);
                let delay = (PTO_BASE * (1 << self.pto_count)).min(PTO_MAX);
                self.pto_due = Some(now + delay);
            } else {
                self.pto_due = None;
            }
        }
        let has_streams = !lock(&self.handle.shared).streams.is_empty();
        if !has_streams && now.duration_since(self.last_rx) >= IDLE_TIMEOUT {
            return true;
        }
        if now.duration_since(self.last_tx) >= self.keepalive {
            if has_streams {
                if self.send_ping().await.is_err() {
                    return true;
                }
            } else if self.send_keepalive().await.is_err() {
                return true;
            }
        }
        false
    }

    fn on_wire(&mut self, datagram: &[u8]) -> bool {
        let Ok(unwrapped) = self.wire.unwrap(datagram) else {
            return false;
        };
        let unwrapped_len = unwrapped.len() as u64;
        let Ok((plain, meta)) = self.session.open(&unwrapped) else {
            return false;
        };
        if self.session.has(CAP_PQ) && !meta.upgraded {
            return false;
        }
        let now = Instant::now();
        self.last_rx = now;
        if self.rx_pkts == 0 || meta.counter > self.rx_high_ctr {
            self.rx_high_ctr = meta.counter;
            self.rx_high_at = Some(now);
        }
        self.rx_pkts += 1;
        self.rx_bytes += unwrapped_len;
        let Ok((ty, body, fields, want)) = split_plain(&plain) else {
            return false;
        };
        if ty != TYPE_NONE {
            self.rx_since_report += unwrapped_len;
        }
        if want {
            self.want_report_now = true;
        }
        self.handle_fields(fields);
        match ty {
            TYPE_STREAM | TYPE_STREAM_SHORT => {
                if let Ok((tok, payload)) = parse_stream_frame(ty, body, self.token)
                    && tok == self.token
                {
                    self.peer_sent_stream = true;
                    return self.on_stream_packet(payload, now);
                }
            }
            TYPE_DATA | TYPE_DATA_SHORT => {
                if let Ok(payload) = parse_data_frame(ty, body)
                    && let Some((tok, stream_id, dg)) = parse_datagram_packet(payload)
                    && tok == self.token
                {
                    self.deliver_datagram(stream_id, dg);
                }
            }
            TYPE_KEEPALIVE if body.first() == Some(&KEEP_OVER) => return true,
            _ => {}
        }
        false
    }

    fn handle_fields(&mut self, fields: &[u8]) {
        for (tag, val) in FieldsIter(fields) {
            if (FIELD_DECL_LO..=FIELD_DECL_HI).contains(&tag)
                && let Some((ver_bytes, rest)) = val.split_at_checked(2)
            {
                let [v0, v1] = ver_bytes else {
                    continue;
                };
                let ver = u16::from_be_bytes([*v0, *v1]);
                let is_newer = self
                    .decl_versions
                    .get(&tag)
                    .is_none_or(|&prev| (ver.wrapping_sub(prev) as i16) > 0);
                if is_newer {
                    self.decl_versions.insert(tag, ver);
                    if tag == FIELD_EVERY
                        && let Some((us_bytes, _)) = rest.split_at_checked(4)
                        && let [u0, u1, u2, u3] = us_bytes
                    {
                        let us = u32::from_be_bytes([*u0, *u1, *u2, *u3]);
                        self.report_every = Duration::from_micros(u64::from(us));
                    }
                }
                if !self.seen_decls.contains(&(tag, ver)) {
                    self.seen_decls.push((tag, ver));
                }
            }
        }
    }

    fn on_stream_packet(&mut self, payload: &[u8], now: Instant) -> bool {
        let Ok(pkt) = parse_packet(payload) else {
            return false;
        };
        let mut gone = false;
        let mut member: Option<(u64, usize, bool)> = None;
        let mut rebuilt_pkts: Vec<Vec<u8>> = Vec::new();
        if pkt.pn > 0 {
            let wm = pkt.pn.saturating_sub(pkt.below);
            self.recv_tracker.advance_watermark(wm);
            let is_new = self.recv_tracker.mark_received(pkt.pn);
            if self.recv_tracker.largest >= self.recv_tracker.next && self.settle_due.is_none() {
                self.settle_due = Some(now + SETTLE_WAIT);
            } else if self.recv_tracker.largest < self.recv_tracker.next {
                self.settle_due = None;
            }
            if self.ack_due.is_none() {
                self.ack_due = Some(now + ACK_DELAY);
            }
            if !is_new {
                for f in &pkt.frames {
                    if let StreamFrame::Tally(t) = f {
                        self.on_tally(t);
                    } else if matches!(f, StreamFrame::Gone) {
                        gone = true;
                    }
                }
                return gone;
            }
        }
        for f in pkt.frames {
            match f {
                StreamFrame::Tally(t) => self.on_tally(&t),
                StreamFrame::Gone => gone = true,
                StreamFrame::Member { index, off, brief } if pkt.pn > 0 && off < pkt.pn => {
                    member = Some((pkt.pn - off, index, brief));
                }
                StreamFrame::Member { .. } => {}
                StreamFrame::Repair {
                    first,
                    span,
                    k,
                    seed,
                    brief,
                    uncut,
                    coded,
                } => {
                    let rec = self
                        .recv_tracker
                        .add_repair(first, span, k, seed, brief, uncut, coded);
                    if !rec.is_empty() {
                        self.ack_now = true;
                        rebuilt_pkts.extend(rec);
                    }
                }
                other => self.apply_data_frame(other),
            }
        }
        if let Some((first, index, brief)) = member {
            let rec = self
                .recv_tracker
                .add_member(first, index, brief, pkt.own_part);
            if !rec.is_empty() {
                self.ack_now = true;
                rebuilt_pkts.extend(rec);
            }
        }
        for raw in rebuilt_pkts {
            self.on_rebuilt_packet(&raw);
        }
        gone
    }

    fn on_rebuilt_packet(&mut self, own_part: &[u8]) {
        let Ok(pkt) = parse_packet(own_part) else {
            return;
        };
        if pkt.pn == 0 || !self.recv_tracker.mark_received(pkt.pn) {
            return;
        }
        for f in pkt.frames {
            if !matches!(f, StreamFrame::Repair { .. } | StreamFrame::Member { .. }) {
                self.apply_data_frame(f);
            }
        }
    }

    fn apply_data_frame(&mut self, frame: StreamFrame<'_>) {
        match frame {
            StreamFrame::Stream { id, off, fin, data } => self.on_stream_data(id, off, fin, data),
            StreamFrame::MaxData { id, max } => {
                let mut s = lock(&self.handle.shared);
                if id == 0 {
                    if max > s.conn_peer_max {
                        s.conn_peer_max = max;
                    }
                } else if let Some(st) = s.streams.get_mut(&id)
                    && max > st.peer_max
                {
                    st.peer_max = max;
                    st.chan.write_waker.wake();
                }
            }
            StreamFrame::Windows { stream, conn } => {
                let mut s = lock(&self.handle.shared);
                s.peer_window = stream;
                if s.conn_peer_max == CONN_WINDOW {
                    s.conn_peer_max = conn;
                }
                for st in s.streams.values_mut() {
                    if st.peer_max == STREAM_WINDOW {
                        st.peer_max = stream;
                    }
                }
            }
            StreamFrame::Reset { id, code } => {
                let mut s = lock(&self.handle.shared);
                if let Some(st) = s.streams.remove(&id) {
                    let kind = match code {
                        1 => io::ErrorKind::ConnectionRefused,
                        5 => io::ErrorKind::PermissionDenied,
                        _ => io::ErrorKind::ConnectionReset,
                    };
                    st.chan
                        .fail(kind, format!("tsubasa stream reset (code {code})"));
                }
            }
            StreamFrame::Datagram { id, data } => self.deliver_datagram(id, data),
            StreamFrame::Ping | StreamFrame::AckFreq | StreamFrame::Open => {}
            _ => {}
        }
    }

    fn on_stream_data(&mut self, id: u64, off: u64, fin: bool, data: &[u8]) {
        let mut s = lock(&self.handle.shared);
        let Some(st) = s.streams.get_mut(&id) else {
            return;
        };
        let end = off.saturating_add(data.len() as u64);
        if fin {
            st.recv_fin_off = Some(end);
        }
        if !data.is_empty() && end > st.recv_next {
            if off > st.recv_next {
                let entry = st.recv_ooo.entry(off).or_default();
                if data.len() > entry.len() {
                    *entry = data.to_vec();
                }
            } else {
                let skip = (st.recv_next - off) as usize;
                if let Some(tail) = data.get(skip..) {
                    st.chan.push_data(tail);
                    st.recv_next = end;
                }
                while let Some((&next_off, _)) = st.recv_ooo.first_key_value() {
                    if next_off > st.recv_next {
                        break;
                    }
                    let Some((_, seg)) = st.recv_ooo.pop_first() else {
                        break;
                    };
                    let seg_end = next_off + seg.len() as u64;
                    if seg_end > st.recv_next {
                        let skip = (st.recv_next - next_off) as usize;
                        if let Some(tail) = seg.get(skip..) {
                            st.chan.push_data(tail);
                            st.recv_next = seg_end;
                        }
                    }
                }
            }
        }
        if let Some(fin_off) = st.recv_fin_off
            && st.recv_next >= fin_off
        {
            st.chan.mark_fin();
            if st.fin_sent {
                s.streams.remove(&id);
            }
        }
    }

    fn deliver_datagram(&self, id: u64, data: &[u8]) {
        let s = lock(&self.handle.shared);
        if let Some(st) = s.streams.get(&id) {
            st.chan.push_datagram(Bytes::copy_from_slice(data));
        }
    }

    fn on_tally(&mut self, tally: &super::stream_wire::Tally) {
        let (progressed, repairs) = self.send_tracker.on_tally(tally, self.next_pn);
        for rep in repairs {
            self.pending_repairs.push_back(rep);
        }
        if progressed {
            self.pto_count = 0;
            if self.send_tracker.is_empty() {
                self.pto_due = None;
            } else {
                self.pto_due = Some(Instant::now() + PTO_BASE);
            }
        }
    }

    fn take_tunnel_fields(&mut self, force_report: bool) -> Vec<u8> {
        let mut fields = Vec::new();
        if !self.seen_decls.is_empty() {
            let mut val = Vec::with_capacity(self.seen_decls.len() * 3);
            for (tag, ver) in self.seen_decls.drain(..) {
                val.push(tag);
                val.extend_from_slice(&ver.to_be_bytes());
            }
            append_field(&mut fields, FIELD_SEEN, &val);
        }
        if (self.want_report_now || force_report) && self.rx_pkts > 0 {
            let now = Instant::now();
            let high_at = self.rx_high_at.unwrap_or(now);
            let ack = TunnelAck {
                path: 0,
                ctr: self.rx_high_ctr,
                packets: self.rx_pkts,
                bytes: self.rx_bytes,
                recv_at_us: high_at.saturating_duration_since(self.epoch).as_micros() as u64,
                hold_us: now.saturating_duration_since(high_at).as_micros() as u32,
            };
            if self.session.has(CAP_BRIEF) {
                append_field(&mut fields, FIELD_BRIEF, &encode_ack_brief(&ack));
            } else {
                append_field(&mut fields, FIELD_REPORT, &encode_ack_full(&ack));
            }
            self.want_report_now = false;
            self.rx_since_report = 0;
            self.last_report_at = now;
        }
        fields
    }

    async fn flush_outgoing(&mut self) -> io::Result<()> {
        let mut sent_any = false;
        loop {
            let fields_room = if self.want_report_now || !self.seen_decls.is_empty() {
                FIELDS_ROOM
            } else {
                0
            };
            let max_pkt = self.max_stream_payload(fields_room);
            let mut reports = Vec::new();
            if self.ack_now
                && let Some(tally) = self.recv_tracker.build_tally()
            {
                append_tally(&mut reports, &tally);
            }
            let prefix = build_report_prefix(&reports);
            let avail = max_pkt.saturating_sub(prefix.len());
            let own = self.build_next_own_part(avail);
            if own.is_empty() {
                if !prefix.is_empty() {
                    self.send_stream_frame(&prefix, true).await?;
                    self.ack_now = false;
                    self.ack_due = None;
                }
                break;
            }
            let mut full = Vec::with_capacity(prefix.len() + own.len());
            full.extend_from_slice(&prefix);
            full.extend_from_slice(&own);
            self.send_stream_frame(&full, !prefix.is_empty()).await?;
            if !prefix.is_empty() {
                self.ack_now = false;
                self.ack_due = None;
            }
            sent_any = true;
            if self.pto_due.is_none() {
                self.pto_due = Some(Instant::now() + PTO_BASE);
            }
        }
        if sent_any {
            self.send_tracker.close_open();
        }
        self.flush_datagrams().await?;
        let fields = self.take_tunnel_fields(false);
        if !fields.is_empty() {
            let mut frame = vec![TYPE_NONE];
            attach_fields(&mut frame, &fields, false);
            self.send_sealed(&frame).await?;
        }
        Ok(())
    }

    async fn send_sealed(&mut self, frame: &[u8]) -> io::Result<()> {
        let (sealed, _) = self.session.seal(frame, false)?;
        self.carrier.send(&self.wire.wrap(&sealed)).await?;
        self.last_tx = Instant::now();
        Ok(())
    }

    async fn flush_datagrams(&mut self) -> io::Result<()> {
        if !self.session.has(CAP_DATAGRAM_PACKET) {
            return Ok(());
        }
        let data_hdr = if self.session.short_header() {
            DATA_SHORT_HDR
        } else {
            DATA_HDR
        };
        let max_data = self
            .max_wire
            .saturating_sub(self.wire.client_overhead() + self.session.overhead() + data_hdr);
        loop {
            let item = {
                let mut s = lock(&self.handle.shared);
                loop {
                    let Some((stream_id, dg)) = s.dg_out.pop_front() else {
                        break None;
                    };
                    if dg.len() + DATAGRAM_PKT_OVERHEAD <= max_data {
                        break Some((stream_id, dg));
                    }
                }
            };
            let Some((stream_id, dg)) = item else {
                break;
            };
            let pkt = encode_datagram_packet(self.token, stream_id, &dg);
            let seq = self.data_seq;
            self.data_seq = self.data_seq.wrapping_add(1);
            let mut frame = build_data(seq, &pkt, self.session.short_header());
            let fields = self.take_tunnel_fields(false);
            attach_fields(&mut frame, &fields, false);
            self.send_sealed(&frame).await?;
        }
        Ok(())
    }

    fn build_next_own_part(&mut self, max_len: usize) -> Vec<u8> {
        let pn = self.next_pn;
        let below = pn.saturating_sub(self.send_tracker.watermark);
        let mut body = Vec::new();
        put_uv(&mut body, pn);
        put_uv(&mut body, below);
        let header_len = body.len();
        while let Some(rep) = self.pending_repairs.pop_front() {
            let rep_need = 26 + rep.coded.len();
            if header_len + rep_need <= max_len {
                append_repair(
                    &mut body, rep.first, rep.span, rep.k, rep.seed, false, &rep.coded,
                );
                self.next_pn += 1;
                return body;
            }
        }
        let limit = max_len.saturating_sub(MEMBER_RESERVE);
        if !self.pack_own_frames(&mut body, header_len, limit) {
            return Vec::new();
        }
        let (first, idx) = self.send_tracker.next_member(pn);
        append_member(&mut body, idx, pn - first);
        self.send_tracker.record_packet(pn, body.clone());
        self.next_pn += 1;
        body
    }

    fn pack_own_frames(&mut self, body: &mut Vec<u8>, header_len: usize, limit: usize) -> bool {
        let mut has_data = false;
        let mut s = lock(&self.handle.shared);
        while !s.ctrl_out.is_empty() && body.len() + CTRL_FRAME_ESTIMATE <= limit {
            let Some(ctrl) = s.ctrl_out.pop_front() else {
                break;
            };
            match ctrl {
                ControlItem::MaxData { id, max } => append_max_data(body, id, max),
                ControlItem::Reset { id, code } => append_reset(body, id, code),
            }
            has_data = true;
        }
        if !self.session.has(CAP_DATAGRAM_PACKET) {
            while let Some((_, dg)) = s.dg_out.front() {
                let need = DATAGRAM_PKT_OVERHEAD + dg.len();
                if body.len() + need > limit {
                    if header_len + need > limit {
                        s.dg_out.pop_front();
                        continue;
                    }
                    break;
                }
                if let Some((id, dg)) = s.dg_out.pop_front() {
                    append_datagram_frame(body, id, &dg);
                    has_data = true;
                }
            }
        }
        let conn_avail = s.conn_peer_max.saturating_sub(s.conn_sent);
        let mut conn_used = 0u64;
        let mut ids: Vec<u64> = s.streams.keys().copied().collect();
        ids.sort_unstable();
        let mut done_ids = Vec::new();
        for id in ids {
            let Some(st) = s.streams.get_mut(&id) else {
                continue;
            };
            if st.reset {
                done_ids.push(id);
                continue;
            }
            if let Some(addr) = &st.open_addr {
                if body.len() + 12 + addr.len() > limit {
                    break;
                }
                if let Some(addr) = st.open_addr.take() {
                    append_open(body, id, &addr);
                    has_data = true;
                }
            }
            let mut ch = lock(&st.chan.shared);
            let stream_avail = st.peer_max.saturating_sub(st.send_off);
            let win = stream_avail.min(conn_avail.saturating_sub(conn_used)) as usize;
            let room = limit.saturating_sub(body.len() + STREAM_FRAME_HDR_ESTIMATE);
            let take = ch.write_buf.len().min(win).min(room);
            let send_fin = !st.fin_sent && ch.write_fin && take == ch.write_buf.len();
            if take > 0 || send_fin {
                let chunk: Vec<u8> = ch.write_buf.drain(..take).collect();
                drop(ch);
                append_stream(body, id, st.send_off, send_fin, &chunk);
                st.send_off += take as u64;
                conn_used += take as u64;
                if send_fin {
                    st.fin_sent = true;
                    if st.recv_fin_off.is_some_and(|off| st.recv_next >= off) {
                        done_ids.push(id);
                    }
                }
                if take > 0 {
                    st.chan.write_waker.wake();
                }
                has_data = true;
                if body.len() + STREAM_FRAME_TAIL_MIN >= limit {
                    break;
                }
            }
        }
        s.conn_sent += conn_used;
        for id in done_ids {
            s.streams.remove(&id);
        }
        has_data
    }

    async fn send_stream_frame(&mut self, pkt: &[u8], report_along: bool) -> io::Result<()> {
        let mut frame = if self.session.short_header() && self.peer_sent_stream {
            build_stream_short(self.token, pkt)
        } else {
            build_stream_full(self.token, pkt)
        };
        let fields = self.take_tunnel_fields(report_along);
        attach_fields(&mut frame, &fields, false);
        self.send_sealed(&frame).await
    }

    async fn send_ping(&mut self) -> io::Result<()> {
        let pn = self.next_pn;
        let below = pn.saturating_sub(self.send_tracker.watermark);
        let mut own = Vec::with_capacity(24);
        put_uv(&mut own, pn);
        put_uv(&mut own, below);
        own.push(F_PING);
        let (first, idx) = self.send_tracker.next_member(pn);
        append_member(&mut own, idx, pn - first);
        self.send_tracker.record_packet(pn, own.clone());
        self.send_tracker.close_open();
        self.next_pn += 1;
        self.send_stream_frame(&own, false).await
    }

    async fn send_keepalive(&mut self) -> io::Result<()> {
        let mut frame = vec![TYPE_KEEPALIVE];
        let fields = self.take_tunnel_fields(false);
        attach_fields(&mut frame, &fields, true);
        self.send_sealed(&frame).await
    }
}
