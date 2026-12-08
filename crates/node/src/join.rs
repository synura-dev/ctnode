//! Join: one HTTPS POST `<server>/join` (JoinReq -> JoinResp), creds saved 0600 in the state dir.
//! `--server` is the node endpoint base (public_url + node_ws_path, e.g. https://host/node).
use anyhow::{anyhow, bail, Context, Result};
use ctcommon::proto::{JoinReq, JoinResp};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use url::Url;

#[derive(Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeCreds {
    pub server: Url,
    pub node_id: String,
    pub node_token: String,
    pub server_secret: String,
}

// never print secrets
impl std::fmt::Debug for NodeCreds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeCreds")
            .field("server", &self.server.as_str())
            .field("node_id", &self.node_id)
            .finish_non_exhaustive()
    }
}

const CREDS: &str = "creds.json";

impl NodeCreds {
    pub fn save(&self, state_dir: &Path) -> Result<()> {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        std::fs::create_dir_all(state_dir)?;
        let p = state_dir.join(CREDS);
        let tmp = state_dir.join("creds.json.tmp");
        let _ = std::fs::remove_file(&tmp);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(serde_json::to_string(self)?.as_bytes())?;
        f.sync_all()?;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
        std::fs::rename(&tmp, &p)?;
        Ok(())
    }
    pub fn load(state_dir: &Path) -> Result<Self> {
        let s = std::fs::read_to_string(state_dir.join(CREDS))
            .context("read creds (run `ctnode join` first)")?;
        Ok(serde_json::from_str(&s)?)
    }
}

fn is_loopback(u: &Url) -> bool {
    match u.host() {
        Some(url::Host::Ipv4(a)) => a.is_loopback(),
        Some(url::Host::Ipv6(a)) => a.is_loopback(),
        Some(url::Host::Domain(d)) => d == "localhost",
        None => false,
    }
}

/// https only, except for loopback hosts (tests / tunnel).
pub fn check_scheme(server: &Url) -> Result<()> {
    match server.scheme() {
        "https" => Ok(()),
        "http" if is_loopback(server) => Ok(()),
        s => bail!("refusing to join over {s}: https required (http only for loopback)"),
    }
}

/// `--dial`: where the node connects (never who it is). Loopback IP literal only (no DNS), http/ws only
/// (TLS to a loopback IP would verify the cert against the wrong host), path exactly /node.
pub fn check_dial(d: &Url) -> Result<()> {
    if !matches!(d.scheme(), "http" | "ws") {
        bail!("--dial: scheme {} not allowed (http/ws only; TLS to loopback cannot verify the cert host)", d.scheme());
    }
    if !d.username().is_empty() || d.password().is_some() {
        bail!("--dial: userinfo not allowed");
    }
    if d.fragment().is_some() || d.query().is_some() {
        bail!("--dial: no query or fragment allowed");
    }
    let ok = match d.host() {
        Some(url::Host::Ipv4(a)) => a.is_loopback(),
        Some(url::Host::Ipv6(a)) => a.is_loopback(),
        _ => false,
    };
    if !ok {
        bail!("--dial: host must be a loopback IP literal (127.0.0.0/8 or [::1]), no names resolved; use 127.0.0.1 (got {})", d.host_str().unwrap_or("?"));
    }
    if d.path().trim_end_matches('/') != "/node" {
        bail!("--dial: path must be /node");
    }
    Ok(())
}

/// Parse CTNODE_DIAL (already read): empty -> None, bad -> clear error.
pub fn dial_from_env(v: Option<String>) -> Result<Option<Url>> {
    match v.filter(|v| !v.is_empty()) {
        Some(v) => Ok(Some(
            v.parse::<Url>()
                .map_err(|_| anyhow!("CTNODE_DIAL is not a valid URL"))?,
        )),
        None => Ok(None),
    }
}

/// Log-safe form: scheme://host:port/path only.
pub fn dial_display(d: &Url) -> String {
    format!(
        "{}://{}{}{}",
        d.scheme(),
        d.host_str().unwrap_or("?"),
        d.port().map(|p| format!(":{p}")).unwrap_or_default(),
        d.path()
    )
}

const MAX_RESP: u64 = 1 << 16;

/// TLS server name: DNS name or IP literal (bracketed IPv6 hosts included).
pub fn server_name(u: &Url) -> Result<rustls::pki_types::ServerName<'static>> {
    use rustls::pki_types::ServerName;
    Ok(match u.host().ok_or_else(|| anyhow!("no host"))? {
        url::Host::Domain(d) => ServerName::try_from(d.to_string())?,
        url::Host::Ipv4(a) => ServerName::IpAddress(std::net::IpAddr::V4(a).into()),
        url::Host::Ipv6(a) => ServerName::IpAddress(std::net::IpAddr::V6(a).into()),
    })
}

pub async fn join(server: &Url, token: &str, name: &str, state_dir: &Path) -> Result<NodeCreds> {
    check_scheme(server)?;
    let body = ctcommon::proto::encode(&JoinReq {
        join_token: token.into(),
        node_name: name.into(),
    })?;
    let mut base = server.clone();
    base.set_query(None);
    base.set_fragment(None);
    let mut path = base.path().trim_end_matches('/').to_string();
    path.push_str("/join");
    let host = server
        .host_str()
        .ok_or_else(|| anyhow!("no host"))?
        .to_string();
    let port = server
        .port_or_known_default()
        .ok_or_else(|| anyhow!("no port"))?;
    let hostport = if server.port().is_some() {
        format!("{host}:{port}")
    } else {
        host.clone()
    };
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {hostport}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let tcp = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        tokio::net::TcpStream::connect((host.trim_matches(['[', ']']), port)),
    )
    .await
    .context("connect timeout")??;
    let mut raw = Vec::new();
    let io = async {
        if server.scheme() == "https" {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
            let mut tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
                .connect(server_name(server)?, tcp)
                .await?;
            tls.write_all(req.as_bytes()).await?;
            match (&mut tls).take(MAX_RESP).read_to_end(&mut raw).await {
                Ok(_) => {}
                // peers that close without close_notify after a complete response; incomplete is caught below
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !raw.is_empty() => {}
                Err(e) => return Err(e).context("read join response"),
            }
        } else {
            let mut tcp = tcp;
            tcp.write_all(req.as_bytes()).await?;
            (&mut tcp).take(MAX_RESP).read_to_end(&mut raw).await?;
        }
        anyhow::Ok(())
    };
    tokio::time::timeout(std::time::Duration::from_secs(30), io)
        .await
        .context("join timeout")??;
    if raw.len() as u64 >= MAX_RESP {
        bail!("join response too large");
    }
    let text = String::from_utf8_lossy(&raw);
    let (head, rest) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| anyhow!("bad join response"))?;
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow!("bad status"))?;
    if status != 200 {
        bail!("join refused (HTTP {status})"); // body not echoed
    }
    let resp: JoinResp =
        ctcommon::proto::decode(rest.trim()).map_err(|e| anyhow!("bad join body: {e}"))?;
    let creds = NodeCreds {
        server: server.clone(),
        node_id: resp.node_id,
        node_token: resp.node_token,
        server_secret: resp.server_secret,
    };
    creds.save(state_dir)?;
    Ok(creds)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn dial_accepts_loopback_node_path_only() {
        for ok in [
            "http://127.0.0.1:8080/node",
            "http://127.5.5.5/node/",
            "http://127.0.0.2/node",
            "http://[::1]:1/node",
            "ws://127.0.0.1:2/node",
        ] {
            assert!(check_dial(&ok.parse().unwrap()).is_ok(), "{ok}");
        }
        for bad in [
            "http://localhost/node",
            "http://localhost./node",
            "http://localhost.evil.com/node",
            "http://[::ffff:127.0.0.1]/node",
            "http://u:p@127.0.0.1/node",
            "http://u@127.0.0.1/node",
            "http://127.0.0.1/node#f",
            "https://127.0.0.1/node",
            "wss://127.0.0.1/node",
            "http://10.0.0.1/node",
            "https://sandbox.example.com/node",
            "http://127.0.0.1.evil.com/node",
            "http://0.0.0.0/node",
            "http://127.0.0.1/other",
            "http://127.0.0.1/",
            "http://127.0.0.1/node/x",
            "http://127.0.0.1/node?a=1",
            "ftp://127.0.0.1/node",
        ] {
            assert!(check_dial(&bad.parse().unwrap()).is_err(), "{bad}");
        }
        let e = check_dial(&"http://localhost/node".parse().unwrap())
            .unwrap_err()
            .to_string();
        assert!(e.contains("use 127.0.0.1"), "{e}");
    }

    #[test]
    fn dial_env_and_display() {
        assert!(dial_from_env(None).unwrap().is_none());
        assert!(dial_from_env(Some(String::new())).unwrap().is_none());
        assert!(dial_from_env(Some("not a url".into()))
            .unwrap_err()
            .to_string()
            .contains("CTNODE_DIAL"));
        let u = dial_from_env(Some("http://127.0.0.1:9/node".into()))
            .unwrap()
            .unwrap();
        assert_eq!(dial_display(&u), "http://127.0.0.1:9/node");
        assert_eq!(
            dial_display(&"http://u:p@127.0.0.1:9/node?q#f".parse().unwrap()),
            "http://127.0.0.1:9/node"
        );
    }

    fn creds() -> NodeCreds {
        NodeCreds {
            server: "https://x/node".parse().unwrap(),
            node_id: "n".into(),
            node_token: "t".into(),
            server_secret: "s".into(),
        }
    }

    #[test]
    fn creds_file_mode_0600() {
        let d = tempfile::tempdir().unwrap();
        creds().save(d.path()).unwrap();
        let m = std::fs::metadata(d.path().join("creds.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(m, 0o600);
        assert_eq!(NodeCreds::load(d.path()).unwrap(), creds());
        creds().save(d.path()).unwrap(); // overwrite keeps mode
        assert_eq!(
            std::fs::metadata(d.path().join("creds.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        {
            let d = format!("{:?}", creds());
            assert!(!d.contains("node_token") && !d.contains("server_secret"));
        }
    }

    #[test]
    fn server_name_handles_ipv6_and_dns() {
        assert!(matches!(
            server_name(&"https://[::1]:8443/node".parse().unwrap()).unwrap(),
            rustls::pki_types::ServerName::IpAddress(_)
        ));
        assert!(matches!(
            server_name(&"https://h.example/node".parse().unwrap()).unwrap(),
            rustls::pki_types::ServerName::DnsName(_)
        ));
    }

    #[tokio::test]
    async fn join_refuses_plain_http_non_loopback() {
        let d = tempfile::tempdir().unwrap();
        let e = join(
            &"http://example.com/node".parse().unwrap(),
            "j",
            "n",
            d.path(),
        )
        .await
        .unwrap_err();
        assert!(e.to_string().contains("https required"), "{e}");
        assert!(!d.path().join("creds.json").exists());
        assert!(check_scheme(&"http://127.0.0.1:1/node".parse().unwrap()).is_ok());
        assert!(check_scheme(&"http://localhost/node".parse().unwrap()).is_ok());
        assert!(check_scheme(&"ftp://localhost/node".parse().unwrap()).is_err());
    }
}
