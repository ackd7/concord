use super::*;

pub(super) fn parse(f: &mut Fields<'_>) -> R<TsubasaOpts> {
    let (server, port) = server_port(f)?;
    let password = f.req_string("password")?;
    if password.is_empty() {
        return Err(Fail::Hard(ConfigError::new(
            "'password': tsubasa password must not be empty",
        )));
    }
    let transport = f.string("transport")?.to_ascii_lowercase();
    match transport.as_str() {
        "" | "udp" => {}
        "faketcp" | "faketcp-auto" => {
            return quarantine(format!(
                "tsubasa transport '{transport}' is not supported by this core"
            ));
        }
        other => {
            return Err(Fail::Hard(ConfigError::new(format!(
                "'transport': unknown tsubasa transport: {other}"
            ))));
        }
    }
    if !f.string("via")?.is_empty() {
        return quarantine("option 'via' is not supported on tsubasa");
    }
    f.ignore("ip", "tsubasa streams do not use a TUN inner IP");
    f.ignore("also", "tsubasa multi-path addresses are not used");
    let obfs_prefix = f.string("obfs-prefix")?.to_ascii_lowercase();
    let obfs_raw = f.string("obfs")?.to_ascii_lowercase();
    let obfs = match obfs_raw.as_str() {
        "" | "none" | "false" => TsubasaObfs::None,
        "plain" => TsubasaObfs::Plain,
        "tls" => TsubasaObfs::Tls,
        "true" => match obfs_prefix.as_str() {
            "" | "none" | "plain" => TsubasaObfs::Plain,
            "tls" => TsubasaObfs::Tls,
            other => {
                return Err(Fail::Hard(ConfigError::new(format!(
                    "'obfs-prefix': unknown tsubasa obfs-prefix: {other}"
                ))));
            }
        },
        other => {
            return Err(Fail::Hard(ConfigError::new(format!(
                "'obfs': unknown tsubasa obfs mode: {other}"
            ))));
        }
    };
    let look_raw = f.string("look")?.to_ascii_lowercase();
    let look = match look_raw.as_str() {
        "" | "none" => TsubasaLook::None,
        "quic" => TsubasaLook::Quic,
        "tls" => {
            return quarantine("tsubasa look 'tls' requires faketcp and is not supported");
        }
        other => {
            return Err(Fail::Hard(ConfigError::new(format!(
                "'look': unknown tsubasa look mode: {other}"
            ))));
        }
    };
    if look != TsubasaLook::None && obfs != TsubasaObfs::None {
        return Err(Fail::Hard(ConfigError::new(
            "'look': tsubasa look replaces obfs; do not set both",
        )));
    }
    let sni = match f.string("sni")? {
        s if !s.is_empty() => s,
        _ => f.string("look-name")?,
    };
    let hello_browser = match f.string("hello")?.to_ascii_lowercase().as_str() {
        "" => false,
        "browser" => true,
        other => {
            return Err(Fail::Hard(ConfigError::new(format!(
                "'hello': unknown tsubasa hello mode: {other}"
            ))));
        }
    };
    let keepalive = f.u32("keepalive")?;
    let mtu = f.u16("mtu")?;
    let pq = f.opt_bool("pq")?.unwrap_or(true);
    Ok(TsubasaOpts {
        server,
        port,
        password,
        obfs,
        look,
        sni,
        hello_browser,
        keepalive,
        mtu,
        pq,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use serde_json::{Value, json};

    use crate::proxy::{ProxyKind, ProxyParse, TsubasaLook, TsubasaObfs, TsubasaOpts};
    use crate::{Capabilities, parse_proxy};

    fn parse(extra: Value) -> crate::Result<ProxyParse> {
        let mut raw = json!({
            "name": "t", "type": "tsubasa", "server": "a.example.com", "port": 15300,
            "password": "secret",
        });
        raw.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        parse_proxy(raw.as_object().unwrap(), &Capabilities::full())
    }

    fn opts(extra: Value) -> TsubasaOpts {
        let ProxyParse::Ok(def) = parse(extra).unwrap() else {
            panic!("tsubasa was set aside");
        };
        let ProxyKind::Tsubasa(opts) = def.kind else {
            panic!("not tsubasa");
        };
        *opts
    }

    #[test]
    fn parses_defaults_and_modes() {
        let d = opts(json!({}));
        assert_eq!((d.server.as_str(), d.port), ("a.example.com", 15300));
        assert_eq!(d.password, "secret");
        assert_eq!(d.obfs, TsubasaObfs::None);
        assert_eq!(d.look, TsubasaLook::None);
        assert!(d.pq);

        let o = opts(json!({"obfs": "tls", "keepalive": 20, "mtu": 1400, "pq": false}));
        assert_eq!(o.obfs, TsubasaObfs::Tls);
        assert_eq!((o.keepalive, o.mtu, o.pq), (20, 1400, false));

        let q = opts(json!({"look": "quic", "sni": "example.com", "hello": "browser"}));
        assert_eq!(q.look, TsubasaLook::Quic);
        assert_eq!(q.sni, "example.com");
        assert!(q.hello_browser);
    }

    #[test]
    fn rejects_look_with_obfs_and_quarantines_faketcp() {
        assert!(parse(json!({"obfs": "tls", "look": "quic"})).is_err());
        assert!(matches!(
            parse(json!({"transport": "faketcp"})).unwrap(),
            ProxyParse::Quarantined { .. }
        ));
    }
}
