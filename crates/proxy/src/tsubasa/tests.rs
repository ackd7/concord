#![allow(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "unit and loopback interop tests for tsubasa"
)]

use std::future::poll_fn;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use concord_common::{Address, DialCx, Initiator, Outbound, PacketBuf, waiters::Ticket};
use concord_config::proxy::{ProxyKind, TsubasaObfs};
use concord_config::{Capabilities, ProxyParse, parse_proxy};
use concord_tls::TrustStore;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

use super::crypto::derive_psk;
use super::fec::{RepairRow, encode_repair, rebuild, repair_seed, symbol_size};
use super::obfs::{ObfsCipher, QuicDataShaper};
use super::stream_wire::{
    HeldStripe, StreamFrame, Tally, append_tally, build_report_prefix, encode_datagram_packet,
    parse_datagram_packet, parse_packet,
};
use crate::ctx::BuildCtx;
use crate::testing::test_env;

#[test]
fn fec_rebuild_recovers_missing_symbols_for_xorshift_and_mixed() {
    let s0 = b"alpha-symbol-payload-0001".as_slice();
    let s1 = b"beta-symbol-payload-0002-extra".as_slice();
    let s2 = b"gamma-3".as_slice();
    let s3 = b"delta-symbol-payload-0004".as_slice();
    let sources = [s0, s1, s2, s3];
    let e = symbol_size(&sources);
    for mixed in [false, true] {
        let r0 = encode_repair(&sources, e, repair_seed(0, 0), mixed);
        let r1 = encode_repair(&sources, e, repair_seed(0, 1), mixed);
        let r2 = encode_repair(&sources, e, repair_seed(0, 2), mixed);
        let have = [Some(s0), None, Some(s2), None];
        let repairs = [
            RepairRow {
                seed: repair_seed(0, 0),
                coded: &r0,
                mixed,
            },
            RepairRow {
                seed: repair_seed(0, 1),
                coded: &r1,
                mixed,
            },
            RepairRow {
                seed: repair_seed(0, 2),
                coded: &r2,
                mixed,
            },
        ];
        let recovered = rebuild(&have, &repairs, e).unwrap();
        assert_eq!(recovered.len(), 2);
        assert_eq!(recovered[0], (1, s1.to_vec()));
        assert_eq!(recovered[1], (3, s3.to_vec()));
    }
}

#[test]
fn obfs_and_quic_shaper_roundtrip() {
    let psk = [0x42u8; 32];
    for mode in [TsubasaObfs::Plain, TsubasaObfs::Tls] {
        let cipher = ObfsCipher::new(&psk, mode);
        let payload = vec![0xab; 64];
        let full = cipher.wrap_full(&payload);
        assert_eq!(cipher.unwrap_full(&full).unwrap(), payload);
        let short = cipher.wrap_short(&payload);
        assert_eq!(cipher.unwrap_short(&short).unwrap(), payload);
    }
    let shaper = QuicDataShaper::new(&psk, true).unwrap();
    let payload = vec![0xcd; 48];
    let wrapped = shaper.wrap_client(&payload);
    assert_eq!(wrapped[0] & 0xc0, 0x40);
    let mut server_wire = Vec::with_capacity(1 + payload.len());
    server_wire.push(wrapped[0]);
    server_wire.extend_from_slice(&wrapped[9..]);
    assert_eq!(shaper.unwrap_server(&server_wire).unwrap(), payload);
}

#[test]
fn stream_wire_tally_and_datagram_roundtrip() {
    let tally = Tally {
        largest: 15,
        settled: 10,
        next: 12,
        stripes: vec![
            HeldStripe {
                first: 10,
                whole: true,
                packets: 0,
                repairs: 0,
            },
            HeldStripe {
                first: 13,
                whole: false,
                packets: 2,
                repairs: 1,
            },
        ],
        more: false,
    };
    let mut rep = Vec::new();
    append_tally(&mut rep, &tally);
    let pkt = build_report_prefix(&rep);
    let parsed = parse_packet(&pkt).unwrap();
    assert_eq!(parsed.pn, 0);
    assert_eq!(parsed.frames.len(), 1);
    let StreamFrame::Tally(got) = &parsed.frames[0] else {
        panic!("expected tally");
    };
    assert_eq!(got.largest, 15);
    assert_eq!(got.settled, 10);
    assert_eq!(got.next, 12);
    assert_eq!(got.stripes.len(), 2);
    assert!(got.stripes[0].whole);
    assert_eq!(got.stripes[1].packets, 2);

    let dg = encode_datagram_packet(0x1122_3344, 7, b"hello-udp");
    let (tok, sid, body) = parse_datagram_packet(&dg).unwrap();
    assert_eq!((tok, sid, body), (0x1122_3344, 7, b"hello-udp".as_slice()));
}

#[test]
fn derive_psk_is_deterministic() {
    let a = derive_psk("test-secret").unwrap();
    let b = derive_psk("test-secret").unwrap();
    assert_eq!(a, b);
    assert_ne!(a, [0u8; 32]);
}

struct ServerChild {
    child: Child,
    addr: SocketAddr,
}

impl Drop for ServerChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_test_server(args: &[&str]) -> Option<ServerChild> {
    let bin = std::env::var("TSUBASA_TEST_SRV").ok()?;
    let mut child = Command::new(bin)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn tsubasa-test-srv");
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let addr: SocketAddr = line
        .trim()
        .strip_prefix("READY ")
        .expect("READY line from server")
        .parse()
        .unwrap();
    Some(ServerChild { child, addr })
}

fn build_client(port: u16, extra: Value) -> Arc<dyn Outbound> {
    let mut proxy = json!({
        "name": "ts",
        "type": "tsubasa",
        "server": "127.0.0.1",
        "port": port,
        "password": "test-secret",
        "udp": true,
    });
    if let (Some(base), Some(more)) = (proxy.as_object_mut(), extra.as_object()) {
        base.extend(more.clone());
    }
    let ProxyParse::Ok(def) =
        parse_proxy(proxy.as_object().unwrap(), &Capabilities::full()).unwrap()
    else {
        unreachable!()
    };
    let ProxyKind::Tsubasa(opts) = &def.kind else {
        unreachable!()
    };
    super::build(
        &def,
        opts,
        &BuildCtx::new(
            TrustStore::new(b"", Vec::new()),
            crate::testing::test_tasks(),
        ),
    )
    .unwrap()
}

async fn tcp_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

async fn udp_echo_server() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        while let Ok((n, from)) = sock.recv_from(&mut buf).await {
            let _ = sock.send_to(&buf[..n], from).await;
        }
    });
    addr
}

async fn verify_tcp_and_udp(
    outbound: &Arc<dyn Outbound>,
    tcp_echo: SocketAddr,
    udp_echo: SocketAddr,
) {
    let env = test_env();
    let cx = DialCx::new(&env, Initiator::Direct, None);

    let stream = outbound
        .connect(&cx, &Address::Socket(tcp_echo))
        .await
        .expect("tsubasa tcp connect");
    let payload: Vec<u8> = (0..131_072usize)
        .map(|i| (i.wrapping_mul(31) & 0xff) as u8)
        .collect();
    let write_payload = payload.clone();
    let (mut rd, mut wr) = stream.into_split();
    let writer = tokio::spawn(async move {
        wr.write_all(&write_payload).await.unwrap();
        wr.shutdown().await.unwrap();
    });
    let mut got = Vec::with_capacity(payload.len());
    rd.read_to_end(&mut got).await.unwrap();
    writer.await.unwrap();
    assert_eq!(got, payload, "tcp echo payload mismatch");

    let session = outbound
        .associate(&cx, &Address::Socket(udp_echo))
        .await
        .expect("tsubasa udp associate");
    for msg in [
        b"ping-1".as_slice(),
        b"ping-2-longer-udp-datagram".as_slice(),
    ] {
        let mut pkt = PacketBuf::from_slice(msg);
        let mut ticket = Ticket::default();
        poll_fn(|cx| {
            session.poll_send_with(cx, Some(&mut ticket), &mut pkt, &Address::Socket(udp_echo))
        })
        .await
        .expect("udp send");
        let mut rbuf = PacketBuf::take();
        let from = tokio::time::timeout(
            Duration::from_secs(5),
            poll_fn(|cx| session.poll_recv(cx, &mut rbuf)),
        )
        .await
        .expect("udp recv timeout")
        .expect("udp recv");
        assert_eq!(from, Address::Socket(udp_echo));
        assert_eq!(rbuf.as_slice(), msg);
    }
    session.close();
}

#[tokio::test]
async fn interop_all_modes_against_upstream_server() {
    let cases: &[(&str, &[&str], Value)] = &[
        ("plain-pq", &["-password", "test-secret"], json!({})),
        (
            "plain-no-pq",
            &["-password", "test-secret"],
            json!({"pq": false}),
        ),
        (
            "obfs-tls",
            &["-password", "test-secret", "-obfs"],
            json!({"obfs": "tls"}),
        ),
        (
            "obfs-plain",
            &["-password", "test-secret", "-obfs"],
            json!({"obfs": "plain"}),
        ),
        (
            "quic-look",
            &["-password", "test-secret", "-look", "quic"],
            json!({"look": "quic", "sni": "example.com"}),
        ),
        (
            "quic-look-browser",
            &["-password", "test-secret", "-look", "quic"],
            json!({"look": "quic", "sni": "example.com", "hello": "browser"}),
        ),
    ];
    let tcp_echo = tcp_echo_server().await;
    let udp_echo = udp_echo_server().await;
    for (name, srv_args, opts) in cases {
        let Some(srv) = spawn_test_server(srv_args) else {
            return;
        };
        let client = build_client(srv.addr.port(), opts.clone());
        tokio::time::timeout(
            Duration::from_secs(15),
            verify_tcp_and_udp(&client, tcp_echo, udp_echo),
        )
        .await
        .unwrap_or_else(|_| panic!("mode {name} timed out"));
    }
}
