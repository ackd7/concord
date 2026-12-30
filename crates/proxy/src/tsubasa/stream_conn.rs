use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_common::Tasks;
use concord_config::proxy::TsubasaLook;
use rand::RngExt;
use tokio::sync::Notify;

use super::crypto::{CAP_DATAGRAM, CAP_STREAM};
use super::driver::Driver;
use super::handshake::{Carrier, HandshakeParams, run_handshake};
use super::io::StreamChannel;
use super::mimic::QUIC_DATAGRAM_SIZE;
use crate::util::{invalid_data, lock};

pub(crate) const STREAM_WINDOW: u64 = 8 << 20;
pub(crate) const CONN_WINDOW: u64 = 32 << 20;
const DEFAULT_MTU_PLAIN: usize = 1452;
const DEFAULT_KEEPALIVE_PLAIN: u64 = 15;
const DEFAULT_KEEPALIVE_QUIC: u64 = 27;
const MAX_DG_OUT: usize = 64;
const MAX_ADDR_LEN: usize = 255;

pub(crate) struct StreamState {
    pub(crate) chan: Arc<StreamChannel>,
    pub(crate) open_addr: Option<String>,
    pub(crate) send_off: u64,
    pub(crate) peer_max: u64,
    pub(crate) fin_sent: bool,
    pub(crate) recv_next: u64,
    pub(crate) recv_fin_off: Option<u64>,
    pub(crate) recv_ooo: BTreeMap<u64, Vec<u8>>,
    pub(crate) reset: bool,
}

impl StreamState {
    fn new(chan: Arc<StreamChannel>, addr: String, peer_window: u64) -> Self {
        Self {
            chan,
            open_addr: Some(addr),
            send_off: 0,
            peer_max: peer_window,
            fin_sent: false,
            recv_next: 0,
            recv_fin_off: None,
            recv_ooo: BTreeMap::new(),
            reset: false,
        }
    }
}

pub(crate) enum ControlItem {
    MaxData { id: u64, max: u64 },
    Reset { id: u64, code: u8 },
}

pub(crate) struct SharedConn {
    pub(crate) next_id: u64,
    pub(crate) streams: HashMap<u64, StreamState>,
    pub(crate) ctrl_out: VecDeque<ControlItem>,
    pub(crate) dg_out: VecDeque<(u64, Vec<u8>)>,
    pub(crate) conn_consumed: u64,
    pub(crate) conn_recv_max: u64,
    pub(crate) peer_window: u64,
    pub(crate) conn_peer_max: u64,
    pub(crate) conn_sent: u64,
    pub(crate) closed: bool,
}

pub(crate) struct ConnHandle {
    pub(crate) shared: Mutex<SharedConn>,
    pub(crate) notify: Notify,
    alive: AtomicBool,
    datagrams: bool,
}

impl ConnHandle {
    pub(crate) async fn connect(
        carrier: Carrier,
        params: &HandshakeParams,
        tasks: &Tasks,
    ) -> io::Result<Arc<Self>> {
        let (session, wire) = run_handshake(&carrier, params).await?;
        if !session.has(CAP_STREAM) {
            carrier.close();
            return Err(invalid_data(
                "tsubasa server does not advertise streams (-streams required)",
            ));
        }
        let datagrams = session.has(CAP_DATAGRAM);
        let token = loop {
            let t: u32 = rand::rng().random();
            if t != 0 {
                break t;
            }
        };
        let default_mtu = if params.look == TsubasaLook::Quic {
            QUIC_DATAGRAM_SIZE
        } else {
            DEFAULT_MTU_PLAIN
        };
        let max_wire = if params.mtu == 0 {
            default_mtu
        } else if params.look == TsubasaLook::Quic {
            usize::from(params.mtu).min(QUIC_DATAGRAM_SIZE)
        } else {
            usize::from(params.mtu)
        };
        let keepalive_secs = if params.keepalive > 0 {
            u64::from(params.keepalive)
        } else if params.look == TsubasaLook::Quic {
            DEFAULT_KEEPALIVE_QUIC
        } else {
            DEFAULT_KEEPALIVE_PLAIN
        };
        let handle = Arc::new(Self {
            shared: Mutex::new(SharedConn {
                next_id: 1,
                streams: HashMap::new(),
                ctrl_out: VecDeque::new(),
                dg_out: VecDeque::new(),
                conn_consumed: 0,
                conn_recv_max: CONN_WINDOW,
                peer_window: STREAM_WINDOW,
                conn_peer_max: CONN_WINDOW,
                conn_sent: 0,
                closed: false,
            }),
            notify: Notify::new(),
            alive: AtomicBool::new(true),
            datagrams,
        });
        let driver = Driver::new(
            handle.clone(),
            carrier,
            session,
            wire,
            token,
            max_wire,
            Duration::from_secs(keepalive_secs),
        );
        tasks.spawn(driver.run());
        Ok(handle)
    }

    pub(crate) fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    pub(crate) fn supports_datagrams(&self) -> bool {
        self.datagrams
    }

    pub(crate) fn open_stream(&self, addr: String) -> io::Result<Arc<StreamChannel>> {
        if addr.len() > MAX_ADDR_LEN {
            return Err(invalid_data("tsubasa target address too long"));
        }
        let mut s = lock(&self.shared);
        if s.closed {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }
        let id = s.next_id;
        s.next_id += 2;
        let chan = StreamChannel::new(id);
        let peer_window = s.peer_window;
        s.streams
            .insert(id, StreamState::new(chan.clone(), addr, peer_window));
        drop(s);
        self.notify.notify_one();
        Ok(chan)
    }

    pub(crate) fn wake_writer(&self) {
        self.notify.notify_one();
    }

    pub(crate) fn on_consumed(&self, id: u64, n: u64, stream_new_max: Option<u64>) {
        let mut s = lock(&self.shared);
        if s.closed {
            return;
        }
        let mut woke = false;
        if let Some(max) = stream_new_max {
            s.ctrl_out.push_back(ControlItem::MaxData { id, max });
            woke = true;
        }
        s.conn_consumed += n;
        if s.conn_consumed + CONN_WINDOW >= s.conn_recv_max + CONN_WINDOW / 8 {
            let new_max = s.conn_consumed + CONN_WINDOW;
            s.conn_recv_max = new_max;
            s.ctrl_out.push_back(ControlItem::MaxData {
                id: 0,
                max: new_max,
            });
            woke = true;
        }
        drop(s);
        if woke {
            self.notify.notify_one();
        }
    }

    pub(crate) fn reset_stream(&self, id: u64, code: u8) {
        let mut s = lock(&self.shared);
        if s.closed {
            return;
        }
        if let Some(st) = s.streams.get_mut(&id) {
            if st.reset {
                return;
            }
            st.reset = true;
            s.ctrl_out.push_back(ControlItem::Reset { id, code });
        }
        drop(s);
        self.notify.notify_one();
    }

    pub(crate) fn close_stream(&self, id: u64) {
        let mut s = lock(&self.shared);
        if s.closed {
            return;
        }
        if let Some(st) = s.streams.get_mut(&id) {
            st.open_addr = None;
            if !st.reset {
                st.reset = true;
                s.ctrl_out.push_back(ControlItem::Reset { id, code: 3 });
            }
        }
        drop(s);
        self.notify.notify_one();
    }

    pub(crate) fn send_datagram(&self, id: u64, payload: &[u8]) -> io::Result<()> {
        let mut s = lock(&self.shared);
        if s.closed {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }
        if s.dg_out.len() >= MAX_DG_OUT {
            s.dg_out.pop_front();
        }
        s.dg_out.push_back((id, payload.to_vec()));
        drop(s);
        self.notify.notify_one();
        Ok(())
    }

    pub(crate) fn close(&self) {
        let mut s = lock(&self.shared);
        if s.closed {
            return;
        }
        s.closed = true;
        self.alive.store(false, Ordering::Release);
        for st in s.streams.values() {
            st.chan
                .fail(io::ErrorKind::BrokenPipe, "tsubasa session closed".into());
        }
        s.streams.clear();
        drop(s);
        self.notify.notify_one();
    }
}
