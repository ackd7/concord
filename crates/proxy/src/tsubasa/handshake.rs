use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use concord_common::waiters::Ticket;
use concord_common::{Address, PacketBuf, PacketSession};
use concord_config::proxy::{TsubasaLook, TsubasaObfs};
use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout};

use super::crypto::{CAP_PQ, CLIENT_CAPS_NO_PQ, CLIENT_CAPS_PQ, PSK_SIZE, PlainInitiator, Session};
use super::frame::{TYPE_KEM, split_plain};
use super::mimic::QuicLookHandshake;
use super::obfs::{DataWire, ObfsCipher, QuicDataShaper};
use super::pq::PqExchange;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const HANDSHAKE_RETRY_PLAIN: Duration = Duration::from_millis(250);
const HANDSHAKE_RETRY_QUIC: Duration = Duration::from_millis(300);
const HANDSHAKE_RETRY_MAX: Duration = Duration::from_secs(2);
const HANDSHAKE_BUF_SIZE: usize = 4096;

pub(crate) enum Carrier {
    Socket {
        sock: Arc<UdpSocket>,
        peer: SocketAddr,
    },
    Session {
        session: Arc<dyn PacketSession>,
        target: Address,
    },
}

impl Carrier {
    pub(crate) async fn send(&self, data: &[u8]) -> io::Result<()> {
        match self {
            Carrier::Socket { sock, peer } => {
                sock.send_to(data, *peer).await?;
                Ok(())
            }
            Carrier::Session { session, target } => {
                let mut pkt = PacketBuf::from_slice(data);
                let mut ticket = Ticket::default();
                poll_fn(|cx| session.poll_send_with(cx, Some(&mut ticket), &mut pkt, target)).await
            }
        }
    }

    pub(crate) async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Carrier::Socket { sock, peer } => loop {
                let (n, from) = sock.recv_from(buf).await?;
                if from == *peer {
                    return Ok(n);
                }
            },
            Carrier::Session { session, .. } => {
                let mut pkt = PacketBuf::take();
                let _ = poll_fn(|cx| session.poll_recv(cx, &mut pkt)).await?;
                let slice = pkt.as_slice();
                let n = slice.len().min(buf.len());
                if let (Some(dst), Some(src)) = (buf.get_mut(..n), slice.get(..n)) {
                    dst.copy_from_slice(src);
                }
                Ok(n)
            }
        }
    }

    pub(crate) fn close(&self) {
        if let Carrier::Session { session, .. } = self {
            session.close();
        }
    }
}

pub(crate) struct HandshakeParams {
    pub(crate) psk: [u8; PSK_SIZE],
    pub(crate) obfs: TsubasaObfs,
    pub(crate) look: TsubasaLook,
    pub(crate) sni: String,
    pub(crate) hello_browser: bool,
    pub(crate) keepalive: u32,
    pub(crate) mtu: u16,
    pub(crate) pq: bool,
}

pub(crate) async fn run_handshake(
    carrier: &Carrier,
    params: &HandshakeParams,
) -> io::Result<(Session, DataWire)> {
    let caps = if params.pq {
        CLIENT_CAPS_PQ
    } else {
        CLIENT_CAPS_NO_PQ
    };
    if params.look == TsubasaLook::Quic {
        return timeout(HANDSHAKE_TIMEOUT, handshake_quic(carrier, params, caps))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tsubasa handshake timed out"))?;
    }
    timeout(HANDSHAKE_TIMEOUT, handshake_plain(carrier, params, caps))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tsubasa handshake timed out"))?
}

async fn handshake_quic(
    carrier: &Carrier,
    params: &HandshakeParams,
    caps: u64,
) -> io::Result<(Session, DataWire)> {
    let (mut hs, flight) =
        QuicLookHandshake::start(params.psk, caps, &params.sni, params.hello_browser)?;
    for pkt in &flight {
        carrier.send(pkt).await?;
    }
    let mut buf = vec![0u8; HANDSHAKE_BUF_SIZE];
    let mut wait = HANDSHAKE_RETRY_QUIC;
    let mut next_retry = Instant::now() + wait;
    let session = loop {
        tokio::select! {
            res = carrier.recv(&mut buf) => {
                let n = res?;
                if let Some(pkt) = buf.get(..n)
                    && let Some(sess) = hs.receive(pkt)?
                {
                    break sess;
                }
            }
            _ = tokio::time::sleep_until(next_retry) => {
                let retry = hs.resend()?;
                for pkt in &retry {
                    carrier.send(pkt).await?;
                }
                wait = (wait * 2).min(HANDSHAKE_RETRY_MAX);
                next_retry = Instant::now() + wait;
            }
        }
    };
    for pkt in &hs.finish_flight()? {
        let _ = carrier.send(pkt).await;
    }
    let wire = DataWire::Quic(Box::new(QuicDataShaper::new(
        &params.psk,
        session.short_header(),
    )?));
    Ok((session, wire))
}

async fn handshake_plain(
    carrier: &Carrier,
    params: &HandshakeParams,
    caps: u64,
) -> io::Result<(Session, DataWire)> {
    let obfs =
        (params.obfs != TsubasaObfs::None).then(|| ObfsCipher::new(&params.psk, params.obfs));
    let mut attempts: Vec<PlainInitiator> = Vec::new();
    let first = PlainInitiator::new(params.psk, caps)?;
    let hello = first.hello()?;
    send_hs_pkt(carrier, obfs.as_ref(), &hello).await?;
    attempts.push(first);
    let mut buf = vec![0u8; HANDSHAKE_BUF_SIZE];
    let mut wait = HANDSHAKE_RETRY_PLAIN;
    let mut next_retry = Instant::now() + wait;
    let session = loop {
        tokio::select! {
            res = carrier.recv(&mut buf) => {
                let n = res?;
                let Some(pkt) = buf.get(..n) else {
                    continue;
                };
                let raw = match &obfs {
                    Some(c) => match c.unwrap_full(pkt) {
                        Ok(r) => r,
                        Err(_) => continue,
                    },
                    None => pkt.to_vec(),
                };
                if let Some(sess) = attempts.iter().find_map(|init| init.finish(&raw).ok()) {
                    break sess;
                }
            }
            _ = tokio::time::sleep_until(next_retry) => {
                let next_init = PlainInitiator::new(params.psk, caps)?;
                let hello = next_init.hello()?;
                send_hs_pkt(carrier, obfs.as_ref(), &hello).await?;
                attempts.push(next_init);
                wait = (wait * 2).min(HANDSHAKE_RETRY_MAX);
                next_retry = Instant::now() + wait;
            }
        }
    };
    let wire = match obfs {
        Some(cipher) => DataWire::Obfs {
            cipher: Box::new(cipher),
            short: session.short_header(),
        },
        None => DataWire::Plain,
    };
    if session.has(CAP_PQ) && !session.upgraded() {
        run_pq_exchange(carrier, &session, &wire).await?;
    }
    Ok((session, wire))
}

async fn send_hs_pkt(carrier: &Carrier, obfs: Option<&ObfsCipher>, pkt: &[u8]) -> io::Result<()> {
    match obfs {
        Some(c) => carrier.send(&c.wrap_full(pkt)).await,
        None => carrier.send(pkt).await,
    }
}

async fn run_pq_exchange(carrier: &Carrier, session: &Session, wire: &DataWire) -> io::Result<()> {
    let mut pq = PqExchange::new();
    for pkt in pq.initial_flight(session)? {
        carrier.send(&wire.wrap(&pkt)).await?;
    }
    let mut buf = vec![0u8; HANDSHAKE_BUF_SIZE];
    let mut next_tick = Instant::now() + HANDSHAKE_RETRY_PLAIN;
    loop {
        tokio::select! {
            res = carrier.recv(&mut buf) => {
                let n = res?;
                let Some(pkt) = buf.get(..n) else {
                    continue;
                };
                let Ok(unwrapped) = wire.unwrap(pkt) else {
                    continue;
                };
                let Ok((plain, meta)) = session.open(&unwrapped) else {
                    continue;
                };
                if meta.upgraded {
                    continue;
                }
                let Ok((ty, body, _, _)) = split_plain(&plain) else {
                    continue;
                };
                if ty != TYPE_KEM {
                    continue;
                }
                if let Some(confirm) = pq.on_kem_body(session, body)? {
                    carrier.send(&wire.wrap(&confirm)).await?;
                    return Ok(());
                }
            }
            _ = tokio::time::sleep_until(next_tick) => {
                for pkt in pq.tick(session)? {
                    carrier.send(&wire.wrap(&pkt)).await?;
                }
                next_tick = Instant::now() + HANDSHAKE_RETRY_PLAIN;
            }
        }
    }
}
