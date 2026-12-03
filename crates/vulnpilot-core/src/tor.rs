//! Tor mode. When on, EVERY outbound connection VulnPilot makes goes through Tor and nothing else:
//! scan and recon requests, feed fetches (OSV, CISA KEV, EPSS, registries), alert webhooks, and DNS
//! lookups (ownership proof, recon, email checks), which are sent as DNS-over-HTTPS through Tor rather than
//! to the system resolver.
//!
//! How it is made hard to get wrong:
//! * One process-wide switch ([`set_state`]). Every HTTP client is built through [`apply`], which either adds the
//!   `socks5h://` proxy (the `h` = the hostname is resolved by Tor, so no local DNS lookup happens), or, when Tor
//!   mode is on but Tor is not ready, REFUSES to build a client. There is no direct-connection fallback.
//! * Two ways to get a Tor SOCKS endpoint: [`EmbeddedTor`] runs the Tor protocol inside this process (arti, no tor
//!   binary needed) behind a loopback SOCKS5 server protected by a random password; or [`external_route`] uses a
//!   Tor you already run (`127.0.0.1:9050`, Tor Browser's `127.0.0.1:9150`), loopback only.
//! * Targets that cannot be reached over Tor (localhost, private IPs) are skipped with a reason.
//!
//! Tor hides your IP address from the target. It does not make scanning anonymous in other ways: the scope check,
//! ownership proof, rate limit and audit log all still apply, and exit nodes are often blocked or rate-limited by sites.

use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::dns::Dns;

// ---- the process-wide switch -------------------------------------------------------------------------------

#[derive(Clone)]
pub struct TorRoute {
    /// `socks5h://[user:pass@]127.0.0.1:port`. Contains a password for the embedded proxy: never log it.
    url: String,
}

impl std::fmt::Debug for TorRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TorRoute({})", self.display())
    }
}

impl TorRoute {
    /// Same endpoint without credentials, for display.
    pub fn display(&self) -> String {
        match url::Url::parse(&self.url) {
            Ok(u) => format!("socks5h://{}:{}", u.host_str().unwrap_or("?"), u.port().unwrap_or(0)),
            Err(_) => "socks5h://?".into(),
        }
    }
    /// The SOCKS endpoint and credentials, for code that opens raw TCP streams through Tor (the Traffic proxy).
    pub fn socks_endpoint(&self) -> Option<(SocketAddr, Option<(String, String)>)> {
        let u = url::Url::parse(&self.url).ok()?;
        let addr: SocketAddr = format!("{}:{}", u.host_str()?, u.port()?).parse().ok()?;
        let creds = (!u.username().is_empty()).then(|| (u.username().to_string(), u.password().unwrap_or("").to_string()));
        Some((addr, creds))
    }

    fn proxy(&self) -> Result<reqwest::Proxy> {
        reqwest::Proxy::all(&self.url).context("invalid Tor proxy address")
    }
}

/// A Tor SOCKS5 endpoint the user already runs. Loopback only: a remote SOCKS server is not necessarily Tor.
pub fn external_route(addr: &str) -> Result<TorRoute> {
    let sock: SocketAddr = addr.trim().parse().with_context(|| format!("`{addr}` is not an address like 127.0.0.1:9050"))?;
    if !sock.ip().is_loopback() {
        bail!("the external Tor SOCKS address must be on this machine (127.0.0.1 or ::1), not {}", sock.ip());
    }
    Ok(TorRoute { url: format!("socks5h://{sock}") })
}

#[derive(Clone, Debug)]
pub enum State {
    Direct,
    /// Tor mode is on but there is no usable Tor yet (connecting, or failed). Nothing may be sent.
    Blocked(String),
    Tor(TorRoute),
}

static STATE: RwLock<State> = RwLock::new(State::Direct);

pub fn set_state(s: State) {
    *STATE.write().unwrap_or_else(|e| e.into_inner()) = s;
}

pub fn state() -> State {
    STATE.read().unwrap_or_else(|e| e.into_inner()).clone()
}

pub fn is_on() -> bool {
    !matches!(state(), State::Direct)
}

/// The route requests must take: `Ok(None)` = Tor mode off, `Ok(Some)` = use Tor, `Err` = Tor mode on but not ready.
pub fn route() -> Result<Option<TorRoute>> {
    match state() {
        State::Direct => Ok(None),
        State::Tor(r) => Ok(Some(r)),
        State::Blocked(why) => bail!("Tor mode is on but Tor is not connected ({why}); nothing was sent"),
    }
}

/// Every HTTP client builder in the program passes through here.
pub fn apply(b: reqwest::ClientBuilder) -> Result<reqwest::ClientBuilder> {
    Ok(match route()? {
        None => b,
        // `no_proxy` first: HTTP(S)_PROXY from the environment must never be used in Tor mode
        Some(r) => b.no_proxy().proxy(r.proxy()?),
    })
}

/// Why this target cannot be reached through Tor (exit nodes cannot see this machine's network).
pub fn unreachable_reason(hostname: &str) -> Option<String> {
    let h = hostname.trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
    let private = match h.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified(),
        Ok(IpAddr::V6(v6)) => v6.is_loopback() || v6.is_unspecified() || (v6.segments()[0] & 0xfe00) == 0xfc00,
        Err(_) => h == "localhost" || h.ends_with(".localhost") || h.ends_with(".local") || h.ends_with(".internal"),
    };
    private.then(|| format!("{hostname} is a local/private address: Tor exit nodes cannot reach it. Turn Tor mode off to test it"))
}

// ---- status for the UI / CLI ------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct TorStatus {
    pub enabled: bool,
    /// `embedded` or `external`.
    pub mode: String,
    /// `off`, `connecting`, `ready` or `error`.
    pub state: String,
    /// 0.0 - 1.0 while connecting.
    pub progress: f32,
    pub message: String,
    /// The local SOCKS endpoint in use (no credentials).
    pub socks: Option<String>,
}

impl TorStatus {
    pub fn off() -> Self {
        TorStatus { enabled: false, mode: "embedded".into(), state: "off".into(), progress: 0.0, message: "Tor mode is off: traffic goes directly".into(), socks: None }
    }
}

// ---- SOCKS5 server (loopback, password protected) in front of any connector ---------------------------------

pub trait Duplex: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Duplex for T {}

#[async_trait]
pub trait Connector: Send + Sync + 'static {
    async fn connect(&self, host: &str, port: u16) -> std::io::Result<Box<dyn Duplex>>;
}

const SOCKS_TIMEOUT: Duration = Duration::from_secs(30);

async fn socks_handshake<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S, password: &str) -> Result<(String, u16)> {
    // greeting: VER NMETHODS METHODS...
    let mut head = [0u8; 2];
    s.read_exact(&mut head).await?;
    if head[0] != 5 {
        bail!("not SOCKS5");
    }
    let mut methods = vec![0u8; head[1] as usize];
    s.read_exact(&mut methods).await?;
    if !methods.contains(&2) {
        s.write_all(&[5, 0xff]).await?; // no acceptable method: this proxy requires user/password
        bail!("client did not offer username/password auth");
    }
    s.write_all(&[5, 2]).await?;
    // RFC 1929: VER ULEN UNAME PLEN PASSWD
    let mut v = [0u8; 2];
    s.read_exact(&mut v).await?;
    let mut user = vec![0u8; v[1] as usize];
    s.read_exact(&mut user).await?;
    let mut plen = [0u8; 1];
    s.read_exact(&mut plen).await?;
    let mut pass = vec![0u8; plen[0] as usize];
    s.read_exact(&mut pass).await?;
    if pass != password.as_bytes() {
        s.write_all(&[1, 1]).await?;
        bail!("wrong proxy password");
    }
    s.write_all(&[1, 0]).await?;
    // request: VER CMD RSV ATYP ADDR PORT
    let mut r = [0u8; 4];
    s.read_exact(&mut r).await?;
    if r[0] != 5 || r[1] != 1 {
        s.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?; // command not supported (only CONNECT)
        bail!("only CONNECT is supported");
    }
    let host = match r[3] {
        1 => {
            let mut a = [0u8; 4];
            s.read_exact(&mut a).await?;
            IpAddr::from(a).to_string()
        }
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await?;
            let mut name = vec![0u8; l[0] as usize];
            s.read_exact(&mut name).await?;
            String::from_utf8(name).context("non-UTF-8 host name")?
        }
        4 => {
            let mut a = [0u8; 16];
            s.read_exact(&mut a).await?;
            IpAddr::from(a).to_string()
        }
        _ => {
            s.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            bail!("unsupported address type");
        }
    };
    let mut p = [0u8; 2];
    s.read_exact(&mut p).await?;
    Ok((host, u16::from_be_bytes(p)))
}

async fn serve_one(mut s: TcpStream, connector: Arc<dyn Connector>, password: Arc<String>) -> Result<()> {
    let (host, port) = tokio::time::timeout(SOCKS_TIMEOUT, socks_handshake(&mut s, &password)).await.context("SOCKS handshake timed out")??;
    match connector.connect(&host, port).await {
        Ok(mut upstream) => {
            s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            let _ = tokio::io::copy_bidirectional(&mut s, &mut upstream).await;
            Ok(())
        }
        Err(e) => {
            s.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await?; // connection refused
            Err(e.into())
        }
    }
}

/// Start a loopback SOCKS5 server that forwards every CONNECT through `connector`. Returns the route clients must use.
pub async fn serve_socks(connector: Arc<dyn Connector>) -> Result<(TorRoute, tokio::task::JoinHandle<()>)> {
    use rand::RngCore;
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.context("cannot open the local Tor proxy port")?;
    let port = listener.local_addr()?.port();
    let mut raw = [0u8; 16];
    rand::rng().fill_bytes(&mut raw);
    let password: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    let pw = Arc::new(password.clone());
    let task = tokio::spawn(async move {
        loop {
            let Ok((sock, peer)) = listener.accept().await else { break };
            if !peer.ip().is_loopback() {
                continue;
            }
            let (c, p) = (connector.clone(), pw.clone());
            tokio::spawn(async move {
                let _ = serve_one(sock, c, p).await;
            });
        }
    });
    Ok((TorRoute { url: format!("socks5h://vulnpilot:{password}@127.0.0.1:{port}") }, task))
}

// ---- the embedded Tor client (arti) ---------------------------------------------------------------------------

type ConnectFut = std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<Box<dyn Duplex>>> + Send>>;

struct FnConnector(Box<dyn Fn(String, u16) -> ConnectFut + Send + Sync>);

#[async_trait]
impl Connector for FnConnector {
    async fn connect(&self, host: &str, port: u16) -> std::io::Result<Box<dyn Duplex>> {
        (self.0)(host.to_string(), port).await
    }
}

/// Tor running inside this process. Dropping it stops the local proxy and the Tor client.
pub struct EmbeddedTor {
    route: TorRoute,
    server: tokio::task::JoinHandle<()>,
    boot: tokio::task::JoinHandle<()>,
}

impl EmbeddedTor {
    /// Start Tor and begin connecting. `on_progress(fraction, message)` is called as it bootstraps; `Ready` (fraction 1.0)
    /// means circuits can be built. The returned route is only valid for use once `ready` has fired.
    pub async fn start(state_dir: &Path, on_progress: impl Fn(f32, String) + Send + Sync + 'static) -> Result<EmbeddedTor> {
        use futures::StreamExt;
        use tokio_util::compat::FuturesAsyncReadCompatExt;

        std::fs::create_dir_all(state_dir).with_context(|| format!("cannot create {}", state_dir.display()))?;
        let cfg = arti_client::config::TorClientConfigBuilder::from_directories(state_dir.join("state"), state_dir.join("cache"))
            .build()
            .map_err(|e| anyhow!("Tor configuration error: {e}"))?;
        let client = arti_client::TorClient::builder().config(cfg).create_unbootstrapped().map_err(|e| anyhow!("cannot start Tor: {e}"))?;

        let c2 = client.clone();
        let connector = Arc::new(FnConnector(Box::new(move |host, port| {
            let c = c2.clone();
            Box::pin(async move {
                let stream = c.connect((host.as_str(), port)).await.map_err(|e| std::io::Error::other(e.to_string()))?;
                Ok(Box::new(stream.compat()) as Box<dyn Duplex>)
            })
        })));
        let (route, server) = serve_socks(connector).await?;

        let on_progress = Arc::new(on_progress);
        let mut events = client.bootstrap_events();
        let p2 = on_progress.clone();
        let watcher = tokio::spawn(async move {
            while let Some(st) = events.next().await {
                let msg = match st.blocked() {
                    Some(b) => format!("Tor is blocked: {b}"),
                    None => format!("connecting to the Tor network: {:.0}%", st.as_frac() * 100.0),
                };
                p2(st.as_frac(), msg);
                if st.ready_for_traffic() {
                    break;
                }
            }
        });
        let boot = tokio::spawn(async move {
            match client.bootstrap().await {
                Ok(()) => on_progress(1.0, "connected to the Tor network".into()),
                Err(e) => on_progress(-1.0, format!("could not connect to Tor: {e}")),
            }
            watcher.abort();
            // keep `client` alive for as long as this task (and so the proxy) is wanted
            std::future::pending::<()>().await;
        });
        Ok(EmbeddedTor { route, server, boot })
    }

    pub fn route(&self) -> TorRoute {
        self.route.clone()
    }
}

impl Drop for EmbeddedTor {
    fn drop(&mut self) {
        self.server.abort();
        self.boot.abort();
    }
}

// ---- DNS over HTTPS through Tor ----------------------------------------------------------------------------------

/// Resolver used in Tor mode: queries go to a DoH service as ordinary HTTPS requests THROUGH Tor, never to the system
/// resolver. (Scope still applies: it is only ever wrapped in `ScopedDns`, which refuses names outside the scope file.)
pub struct DohDns {
    http: reqwest::Client,
    base: String,
}

pub const DOH_URL: &str = "https://cloudflare-dns.com/dns-query";

impl DohDns {
    pub fn new() -> Result<DohDns> {
        Self::with_base(DOH_URL)
    }
    pub fn with_base(base: &str) -> Result<DohDns> {
        let b = reqwest::Client::builder().user_agent("vulnpilot-dns").timeout(Duration::from_secs(30)).redirect(reqwest::redirect::Policy::none());
        // refuses to build unless Tor is ready, exactly like every other client
        let http = apply(b.no_proxy())?.build()?;
        Ok(DohDns { http, base: base.to_string() })
    }

    async fn query(&self, name: &str, rtype: &str) -> Result<Vec<(u16, String)>> {
        let resp = self.http.get(&self.base).query(&[("name", name.trim_end_matches('.')), ("type", rtype)]).header("accept", "application/dns-json").send().await.context("DNS-over-HTTPS request failed")?;
        if !resp.status().is_success() {
            bail!("DNS-over-HTTPS service answered {}", resp.status());
        }
        let body = resp.text().await?;
        parse_doh(&body)
    }
}

/// `(record type number, data)` pairs from a DoH JSON answer. NXDOMAIN and empty answers are `Ok(vec![])`.
pub fn parse_doh(body: &str) -> Result<Vec<(u16, String)>> {
    let v: serde_json::Value = serde_json::from_str(body).context("unreadable DNS-over-HTTPS answer")?;
    match v.get("Status").and_then(|s| s.as_u64()) {
        Some(0) | Some(3) => {}
        other => bail!("DNS error status {other:?}"),
    }
    Ok(v.get("Answer")
        .and_then(|a| a.as_array())
        .map(|a| a.iter().filter_map(|r| Some((r.get("type")?.as_u64()? as u16, r.get("data")?.as_str()?.to_string()))).collect())
        .unwrap_or_default())
}

/// TXT data arrives as `"part one" "part two"`: join the quoted chunks.
pub fn unquote_txt(data: &str) -> String {
    let mut out = String::new();
    let mut in_q = false;
    let mut esc = false;
    for c in data.chars() {
        match (in_q, esc, c) {
            (true, true, c) => {
                out.push(c);
                esc = false;
            }
            (true, false, '\\') => esc = true,
            (true, false, '"') => in_q = false,
            (true, false, c) => out.push(c),
            (false, _, '"') => in_q = true,
            _ => {}
        }
    }
    if out.is_empty() && !data.contains('"') { data.to_string() } else { out }
}

#[async_trait]
impl Dns for DohDns {
    async fn txt(&self, name: &str) -> Result<Vec<String>> {
        Ok(self.query(name, "TXT").await?.into_iter().filter(|(t, _)| *t == 16).map(|(_, d)| unquote_txt(&d)).collect())
    }
    async fn ips(&self, name: &str) -> Result<Vec<IpAddr>> {
        let mut out = Vec::new();
        for t in ["A", "AAAA"] {
            for (ty, d) in self.query(name, t).await? {
                if ty == 1 || ty == 28 {
                    if let Ok(ip) = d.parse() {
                        out.push(ip);
                    }
                }
            }
        }
        Ok(out)
    }
    async fn records(&self, name: &str, rtype: &str) -> Result<Vec<String>> {
        let want = match rtype.to_ascii_uppercase().as_str() {
            "MX" => 15,
            "NS" => 2,
            "CNAME" => 5,
            "CAA" => 257,
            "SOA" => 6,
            other => bail!("unsupported record type {other}"),
        };
        Ok(self.query(name, rtype).await?.into_iter().filter(|(t, _)| *t == want).map(|(_, d)| d).collect())
    }
}

/// The resolver to use right now: DNS-over-HTTPS through Tor when Tor mode is on, otherwise the system resolver.
pub fn resolver() -> Result<Arc<dyn Dns>> {
    if is_on() {
        Ok(Arc::new(DohDns::new()?))
    } else {
        Ok(Arc::new(crate::dns::SystemDns::new()?))
    }
}

// ---- runtime manager (used by the desktop app) -----------------------------------------------------------------------

struct ManagerInner {
    status: TorStatus,
    node: Option<EmbeddedTor>,
    generation: u64,
}

/// Owns "is Tor mode on, and is Tor ready" for the app. Turning it on blocks all traffic until Tor is connected;
/// turning it off returns to direct connections; a failure leaves traffic BLOCKED, never direct.
#[derive(Clone)]
pub struct TorManager {
    inner: Arc<RwLock<ManagerInner>>,
}

impl Default for TorManager {
    fn default() -> Self {
        Self::new()
    }
}

impl TorManager {
    pub fn new() -> Self {
        TorManager { inner: Arc::new(RwLock::new(ManagerInner { status: TorStatus::off(), node: None, generation: 0 })) }
    }

    pub fn status(&self) -> TorStatus {
        self.inner.read().unwrap_or_else(|e| e.into_inner()).status.clone()
    }

    fn update(&self, generation: u64, f: impl FnOnce(&mut TorStatus)) -> bool {
        let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if g.generation != generation {
            return false; // a newer request replaced this one
        }
        f(&mut g.status);
        true
    }

    /// Turn Tor mode on (`embedded` or `external` + loopback `socks` address) or off.
    pub async fn set(&self, enabled: bool, mode: &str, socks: Option<String>, state_dir: &Path) -> Result<TorStatus> {
        let generation = {
            let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
            g.generation += 1;
            g.node = None; // stops the previous embedded Tor, if any
            g.generation
        };
        if !enabled {
            set_state(State::Direct);
            self.update(generation, |s| *s = TorStatus { mode: mode.to_string(), ..TorStatus::off() });
            return Ok(self.status());
        }
        // From here until Tor is ready, nothing may be sent.
        set_state(State::Blocked("connecting".into()));
        match mode {
            "external" => {
                let addr = socks.clone().unwrap_or_else(|| "127.0.0.1:9050".into());
                let route = match external_route(&addr) {
                    Ok(r) => r,
                    Err(e) => return Ok(self.fail(generation, mode, format!("{e:#}"))),
                };
                let sock: SocketAddr = addr.trim().parse()?;
                match tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(sock)).await {
                    Ok(Ok(_)) => {
                        set_state(State::Tor(route.clone()));
                        self.update(generation, |s| {
                            *s = TorStatus { enabled: true, mode: "external".into(), state: "ready".into(), progress: 1.0, message: format!("using your Tor at {addr}. All traffic goes through it"), socks: Some(route.display()) }
                        });
                    }
                    _ => return Ok(self.fail(generation, mode, format!("nothing is listening on {addr}. Start Tor (or Tor Browser) first. Traffic stays blocked"))),
                }
            }
            _ => {
                self.update(generation, |s| *s = TorStatus { enabled: true, mode: "embedded".into(), state: "connecting".into(), progress: 0.0, message: "starting Tor ...".into(), socks: None });
                let me = self.clone();
                let route_cell: Arc<std::sync::OnceLock<TorRoute>> = Arc::new(std::sync::OnceLock::new());
                let cell = route_cell.clone();
                let started = EmbeddedTor::start(state_dir, move |f, msg| {
                    if f < 0.0 {
                        me.fail(generation, "embedded", msg);
                    } else if f >= 1.0 {
                        let (me2, cell2) = (me.clone(), cell.clone());
                        tokio::spawn(async move {
                            // the route is stored right after `start` returns; wait for it
                            for _ in 0..200 {
                                if let Some(r) = cell2.get() {
                                    if me2.update(generation, |s| {
                                        *s = TorStatus { enabled: true, mode: "embedded".into(), state: "ready".into(), progress: 1.0, message: "connected to the Tor network. All traffic goes through Tor".into(), socks: Some(r.display()) }
                                    }) {
                                        set_state(State::Tor(r.clone()));
                                    }
                                    return;
                                }
                                tokio::time::sleep(Duration::from_millis(25)).await;
                            }
                        });
                    } else {
                        me.update(generation, |s| {
                            s.progress = f;
                            s.message = msg;
                        });
                    }
                })
                .await;
                match started {
                    Ok(node) => {
                        let _ = route_cell.set(node.route());
                        let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
                        if g.generation == generation {
                            g.node = Some(node);
                        }
                    }
                    Err(e) => return Ok(self.fail(generation, "embedded", format!("{e:#}"))),
                }
            }
        }
        Ok(self.status())
    }

    fn fail(&self, generation: u64, mode: &str, message: String) -> TorStatus {
        if self.update(generation, |s| {
            *s = TorStatus { enabled: true, mode: mode.to_string(), state: "error".into(), progress: 0.0, message: message.clone(), socks: None }
        }) {
            set_state(State::Blocked(message));
        }
        self.status()
    }
}
