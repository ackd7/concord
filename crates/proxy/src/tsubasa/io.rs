use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::Bytes;
use concord_common::packet::{Take, UdpPayload, poll_recv_lent};
use concord_common::waiters::Ticket;
use concord_common::{Address, BoxRead, BoxWrite, PacketBuf, PacketSession, Stream};
use futures_util::task::AtomicWaker;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::stream_conn::{ConnHandle, STREAM_WINDOW};
use crate::util::lock;

const SEND_BUF_LIMIT: usize = 256 * 1024;
const MAX_DG_QUEUE: usize = 256;

pub(crate) struct StreamShared {
    pub(crate) id: u64,
    pub(crate) read_buf: VecDeque<Bytes>,
    pub(crate) read_bytes: usize,
    pub(crate) read_consumed: u64,
    pub(crate) recv_max: u64,
    pub(crate) recv_fin: bool,
    pub(crate) write_buf: VecDeque<u8>,
    pub(crate) write_fin: bool,
    pub(crate) write_closed: bool,
    pub(crate) read_closed: bool,
    pub(crate) err: Option<io::ErrorKind>,
    pub(crate) err_msg: Option<String>,
    pub(crate) dg_in: VecDeque<Bytes>,
}

impl StreamShared {
    pub(crate) fn new(id: u64) -> Self {
        Self {
            id,
            read_buf: VecDeque::new(),
            read_bytes: 0,
            read_consumed: 0,
            recv_max: STREAM_WINDOW,
            recv_fin: false,
            write_buf: VecDeque::new(),
            write_fin: false,
            write_closed: false,
            read_closed: false,
            err: None,
            err_msg: None,
            dg_in: VecDeque::new(),
        }
    }

    pub(crate) fn make_err(&self) -> io::Error {
        let kind = self.err.unwrap_or(io::ErrorKind::BrokenPipe);
        match &self.err_msg {
            Some(msg) => io::Error::new(kind, msg.clone()),
            None => io::Error::from(kind),
        }
    }
}

pub(crate) struct StreamChannel {
    pub(crate) shared: Mutex<StreamShared>,
    pub(crate) read_waker: AtomicWaker,
    pub(crate) write_waker: AtomicWaker,
}

impl StreamChannel {
    pub(crate) fn new(id: u64) -> Arc<Self> {
        Arc::new(Self {
            shared: Mutex::new(StreamShared::new(id)),
            read_waker: AtomicWaker::new(),
            write_waker: AtomicWaker::new(),
        })
    }

    pub(crate) fn push_data(&self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let mut s = lock(&self.shared);
        if s.read_closed || s.err.is_some() {
            return;
        }
        s.read_bytes += data.len();
        s.read_buf.push_back(Bytes::copy_from_slice(data));
        drop(s);
        self.read_waker.wake();
    }

    pub(crate) fn mark_fin(&self) {
        lock(&self.shared).recv_fin = true;
        self.read_waker.wake();
    }

    pub(crate) fn fail(&self, kind: io::ErrorKind, msg: String) {
        let mut s = lock(&self.shared);
        if s.err.is_none() {
            s.err = Some(kind);
            s.err_msg = Some(msg);
        }
        drop(s);
        self.read_waker.wake();
        self.write_waker.wake();
    }

    pub(crate) fn push_datagram(&self, data: Bytes) {
        let mut s = lock(&self.shared);
        if s.read_closed || s.err.is_some() {
            return;
        }
        if s.dg_in.len() >= MAX_DG_QUEUE {
            s.dg_in.pop_front();
        }
        s.dg_in.push_back(data);
        drop(s);
        self.read_waker.wake();
    }
}

pub(crate) struct TsubasaRead {
    chan: Arc<StreamChannel>,
    conn: Arc<ConnHandle>,
}

pub(crate) struct TsubasaWrite {
    chan: Arc<StreamChannel>,
    conn: Arc<ConnHandle>,
}

pub(crate) struct TsubasaStream {
    read: TsubasaRead,
    write: TsubasaWrite,
}

impl TsubasaStream {
    pub(crate) fn new(chan: Arc<StreamChannel>, conn: Arc<ConnHandle>) -> Self {
        Self {
            read: TsubasaRead {
                chan: chan.clone(),
                conn: conn.clone(),
            },
            write: TsubasaWrite { chan, conn },
        }
    }
}

impl AsyncRead for TsubasaRead {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut s = lock(&self.chan.shared);
        if let Some(front) = s.read_buf.front_mut() {
            let take = front.len().min(buf.remaining());
            if let Some(chunk) = front.get(..take) {
                buf.put_slice(chunk);
            }
            if take == front.len() {
                s.read_buf.pop_front();
            } else {
                let _ = front.split_to(take);
            }
            s.read_bytes -= take;
            s.read_consumed += take as u64;
            let notify_window = s.read_consumed + STREAM_WINDOW >= s.recv_max + STREAM_WINDOW / 8;
            let id = s.id;
            let new_max = s.read_consumed + STREAM_WINDOW;
            if notify_window {
                s.recv_max = new_max;
            }
            drop(s);
            self.conn
                .on_consumed(id, take as u64, notify_window.then_some(new_max));
            return Poll::Ready(Ok(()));
        }
        if s.recv_fin {
            return Poll::Ready(Ok(()));
        }
        if s.err.is_some() {
            return Poll::Ready(Err(s.make_err()));
        }
        self.chan.read_waker.register(cx.waker());
        if !s.read_buf.is_empty() || s.recv_fin || s.err.is_some() {
            drop(s);
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }
}

impl Drop for TsubasaRead {
    fn drop(&mut self) {
        let mut s = lock(&self.chan.shared);
        s.read_closed = true;
        let id = s.id;
        let need_reset = !s.recv_fin && s.err.is_none();
        drop(s);
        if need_reset {
            self.conn.reset_stream(id, 4);
        }
    }
}

impl AsyncWrite for TsubasaWrite {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut s = lock(&self.chan.shared);
        if s.err.is_some() {
            return Poll::Ready(Err(s.make_err()));
        }
        if s.write_fin || s.write_closed {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        let space = SEND_BUF_LIMIT.saturating_sub(s.write_buf.len());
        if space == 0 {
            self.chan.write_waker.register(cx.waker());
            return Poll::Pending;
        }
        let take = buf.len().min(space);
        if let Some(chunk) = buf.get(..take) {
            s.write_buf.extend(chunk);
        }
        drop(s);
        self.conn.wake_writer();
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = lock(&self.chan.shared);
        if s.err.is_some() {
            return Poll::Ready(Err(s.make_err()));
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut s = lock(&self.chan.shared);
        s.write_fin = true;
        drop(s);
        self.conn.wake_writer();
        Poll::Ready(Ok(()))
    }
}

impl Drop for TsubasaWrite {
    fn drop(&mut self) {
        let mut s = lock(&self.chan.shared);
        s.write_closed = true;
        s.write_fin = true;
        drop(s);
        self.conn.wake_writer();
    }
}

impl AsyncRead for TsubasaStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.read).poll_read(cx, buf)
    }
}

impl AsyncWrite for TsubasaStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.write).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.write).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.write).poll_shutdown(cx)
    }
}

impl Stream for TsubasaStream {
    concord_common::stream_policy!(
        own: into_split;
        default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer,
            tcp, peer_addr, needs_handshake, direct, into_tcp, write_closed
    );

    fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
        let this = *self;
        (Box::new(this.read), Box::new(this.write))
    }
}

pub(crate) struct TsubasaDatagram {
    chan: Arc<StreamChannel>,
    conn: Arc<ConnHandle>,
    target: Address,
    closed: AtomicBool,
}

impl TsubasaDatagram {
    pub(crate) fn new(chan: Arc<StreamChannel>, conn: Arc<ConnHandle>, target: Address) -> Self {
        Self {
            chan,
            conn,
            target,
            closed: AtomicBool::new(false),
        }
    }
}

impl PacketSession for TsubasaDatagram {
    fn poll_send_with(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        pkt: &mut PacketBuf,
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        self.poll_send_slice(cx, ticket, &mut None, pkt.as_slice(), dst)
    }

    fn poll_send_slice(
        &self,
        _cx: &mut Context<'_>,
        _ticket: Option<&mut Ticket>,
        _copy: &mut Option<PacketBuf>,
        payload: &[u8],
        _dst: &Address,
    ) -> Poll<io::Result<()>> {
        if self.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        let s = lock(&self.chan.shared);
        if s.err.is_some() {
            return Poll::Ready(Err(s.make_err()));
        }
        let id = s.id;
        drop(s);
        Poll::Ready(self.conn.send_datagram(id, payload))
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut PacketBuf) -> Poll<io::Result<Address>> {
        poll_recv_lent(self, cx, buf)
    }

    fn poll_lend(&self, cx: &mut Context<'_>, take: &mut Take<'_>) -> Poll<io::Result<()>> {
        let popped = {
            let mut s = lock(&self.chan.shared);
            if let Some(pkt) = s.dg_in.pop_front() {
                Some(pkt)
            } else {
                if s.recv_fin || self.closed.load(Ordering::Relaxed) {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::UnexpectedEof)));
                }
                if s.err.is_some() {
                    return Poll::Ready(Err(s.make_err()));
                }
                self.chan.read_waker.register(cx.waker());
                return Poll::Pending;
            }
        };
        if let Some(pkt) = popped
            && take(cx, UdpPayload::Borrowed(&pkt), self.target.clone()).is_err()
        {
            lock(&self.chan.shared).dg_in.push_front(pkt);
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }

    fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            let mut s = lock(&self.chan.shared);
            s.read_closed = true;
            s.write_fin = true;
            let id = s.id;
            drop(s);
            self.chan.read_waker.wake();
            self.conn.close_stream(id);
        }
    }
}

impl Drop for TsubasaDatagram {
    fn drop(&mut self) {
        self.close();
    }
}
