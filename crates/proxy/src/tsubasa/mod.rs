pub(crate) mod crypto;
mod driver;
pub(crate) mod fec;
pub(crate) mod frame;
mod handshake;
mod io;
pub(crate) mod mimic;
mod mimic_quic;
pub(crate) mod obfs;
pub(crate) mod pq;
mod stream_conn;
pub(crate) mod stream_wire;
mod stripe;
#[cfg(test)]
mod tests;

use std::io as stdio;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use concord_common::{
    Address, BoxStream, DialCx, Outbound, OutboundInfo, OutboundKind, PacketSession, Tasks,
    Underlay,
};
use concord_config::proxy::{ProxyDef, TsubasaLook, TsubasaObfs, TsubasaOpts};
use tokio::sync::{Mutex as AsyncMutex, OnceCell};

use self::crypto::{PSK_SIZE, derive_psk};
use self::handshake::{Carrier, HandshakeParams};
use self::io::{TsubasaDatagram, TsubasaStream};
use self::stream_conn::ConnHandle;
use crate::ctx::{BuildCtx, BuildError};
use crate::node::{Egress, resolve_server};
use crate::util::lock;

struct Tsubasa {
    info: OutboundInfo,
    egress: Egress,
    server: String,
    port: u16,
    password: String,
    obfs: TsubasaObfs,
    look: TsubasaLook,
    sni: String,
    hello_browser: bool,
    keepalive: u32,
    mtu: u16,
    pq: bool,
    psk: OnceCell<[u8; PSK_SIZE]>,
    active: Mutex<Option<Arc<ConnHandle>>>,
    dial_lock: AsyncMutex<()>,
    tasks: Tasks,
}

impl Tsubasa {
    async fn get_psk(&self) -> stdio::Result<[u8; PSK_SIZE]> {
        let psk = self
            .psk
            .get_or_try_init(|| async {
                let password = self.password.clone();
                self.tasks
                    .spawn_blocking(move || derive_psk(&password))
                    .await
                    .map_err(|err| stdio::Error::other(format!("tsubasa psk task: {err}")))?
            })
            .await?;
        Ok(*psk)
    }

    async fn get_conn(&self, cx: &DialCx<'_>) -> stdio::Result<Arc<ConnHandle>> {
        if let Some(conn) = lock(&self.active)
            .as_ref()
            .filter(|c| c.is_alive())
            .cloned()
        {
            return Ok(conn);
        }
        let _guard = self.dial_lock.lock().await;
        if let Some(conn) = lock(&self.active)
            .as_ref()
            .filter(|c| c.is_alive())
            .cloned()
        {
            return Ok(conn);
        }
        let psk = self.get_psk().await?;
        let target = Address::new(&self.server, self.port);
        let server_addr = resolve_server(cx, &target, self.egress.version()).await?;
        let carrier = match self.egress.carrier(cx, server_addr).await? {
            Some(session) => Carrier::Session { session, target },
            None => {
                let mut opts = self.egress.sock_opts(cx.env);
                opts.tunnel_udp_buffers = true;
                let sock = Arc::new(cx.env.sockets.bind_udp(server_addr.ip(), &opts)?);
                Carrier::Socket {
                    sock,
                    peer: server_addr,
                }
            }
        };
        let params = HandshakeParams {
            psk,
            obfs: self.obfs,
            look: self.look,
            sni: self.sni.clone(),
            hello_browser: self.hello_browser,
            keepalive: self.keepalive,
            mtu: self.mtu,
            pq: self.pq,
        };
        let conn = ConnHandle::connect(carrier, &params, &self.tasks).await?;
        *lock(&self.active) = Some(conn.clone());
        Ok(conn)
    }

    fn drop_active(&self) {
        if let Some(conn) = lock(&self.active).take() {
            conn.close();
        }
    }
}

impl Drop for Tsubasa {
    fn drop(&mut self) {
        self.drop_active();
    }
}

#[async_trait]
impl Outbound for Tsubasa {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    fn underlay(&self) -> Underlay<'_> {
        self.egress.underlay()
    }

    fn multi_destination_udp(&self) -> bool {
        false
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> stdio::Result<BoxStream> {
        let conn = self.get_conn(cx).await?;
        let chan = conn.open_stream(dst.to_string())?;
        Ok(Box::new(TsubasaStream::new(chan, conn)))
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> stdio::Result<Arc<dyn PacketSession>> {
        if !self.info.udp {
            return Err(stdio::Error::new(
                stdio::ErrorKind::Unsupported,
                "udp disabled on tsubasa node",
            ));
        }
        let conn = self.get_conn(cx).await?;
        if !conn.supports_datagrams() {
            return Err(stdio::Error::new(
                stdio::ErrorKind::Unsupported,
                "tsubasa server does not advertise datagrams on streams",
            ));
        }
        let chan = conn.open_stream(format!("udp:{hint}"))?;
        Ok(Arc::new(TsubasaDatagram::new(chan, conn, hint.clone())))
    }

    fn reset_sessions(&self) {
        self.drop_active();
    }

    fn link_changed(&self) {
        self.drop_active();
    }
}

pub(crate) fn build(
    def: &ProxyDef,
    opts: &TsubasaOpts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    let egress = Egress::new(&def.name, &def.common);
    let info = OutboundInfo {
        name: Arc::from(def.name.as_str()),
        kind: OutboundKind::Tsubasa,
        addr: Arc::from(format!("{}:{}", opts.server, opts.port)),
        udp: def.common.udp,
        provider: None,
        ip_version: def.common.ip_version,
    };
    Ok(Arc::new(Tsubasa {
        info,
        egress,
        server: opts.server.clone(),
        port: opts.port,
        password: opts.password.clone(),
        obfs: opts.obfs,
        look: opts.look,
        sni: opts.sni.clone(),
        hello_browser: opts.hello_browser,
        keepalive: opts.keepalive,
        mtu: opts.mtu,
        pq: opts.pq,
        psk: OnceCell::new(),
        active: Mutex::new(None),
        dial_lock: AsyncMutex::new(()),
        tasks: ctx.tasks.clone(),
    }))
}
