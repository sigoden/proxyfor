mod common;

use crate::common::{HELLO_WORLD, WORLD, start_http_server};

use anyhow::{Context, Result, anyhow, bail};
use async_http_proxy::http_connect_tokio;
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http::header::{CONTENT_ENCODING, CONTENT_TYPE};
use proxyfor::server::{CERT_PREFIX, WEB_PREFIX};
use reqwest::redirect::Policy;
use serde_json::Value;
use std::{
    fs,
    net::{IpAddr, SocketAddr, TcpListener},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use tokio_rustls::{
    TlsConnector,
    rustls::{
        ClientConfig, RootCertStore,
        pki_types::{IpAddr as PkiIpAddr, ServerName},
    },
};
use tokio_tungstenite::tungstenite::Message;

const WAIT_TIMEOUT: Duration = Duration::from_secs(10);

static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self> {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("proxyfor-e2e-{prefix}-{}-{id}", std::process::id()));
        if path.exists() {
            fs::remove_dir_all(&path)?;
        }
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct ProxyProcess {
    child: Option<Child>,
    home: TempDir,
    addr: SocketAddr,
    stdout_path: PathBuf,
    stderr_path: PathBuf,
}

impl ProxyProcess {
    fn start(name: &str, extra_args: &[&str]) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        drop(listener);
        let addr = SocketAddr::from(([127, 0, 0, 1], port));

        let home = TempDir::new(name)?;
        let stdout_path = home.path.join("proxyfor.stdout.log");
        let stderr_path = home.path.join("proxyfor.stderr.log");
        let stdout = fs::File::create(&stdout_path)?;
        let stderr = fs::File::create(&stderr_path)?;

        let mut cmd = Command::new(env!("CARGO_BIN_EXE_proxyfor"));
        cmd.arg("-l").arg(addr.to_string());
        cmd.args(extra_args);
        cmd.env("HOME", &home.path);
        cmd.env("USERPROFILE", &home.path);
        cmd.env("PROXYFOR_HOME", &home.path);
        cmd.env_remove("NO_PROXY");
        cmd.env_remove("HTTP_PROXY");
        cmd.env_remove("HTTPS_PROXY");
        cmd.env_remove("ALL_PROXY");
        cmd.env_remove("http_proxy");
        cmd.env_remove("https_proxy");
        cmd.env_remove("all_proxy");
        cmd.stdout(Stdio::from(stdout));
        cmd.stderr(Stdio::from(stderr));

        let mut child = cmd
            .spawn()
            .with_context(|| format!("Failed to spawn {}", env!("CARGO_BIN_EXE_proxyfor")))?;

        let deadline = Instant::now() + WAIT_TIMEOUT;
        loop {
            if let Some(status) = child.try_wait()? {
                let stderr = fs::read_to_string(&stderr_path).unwrap_or_default();
                bail!("proxyfor exited early with {status}\nstderr:\n{stderr}");
            }
            if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(100)).is_ok() {
                break;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                let stderr = fs::read_to_string(&stderr_path).unwrap_or_default();
                bail!("Timed out waiting for proxyfor at {addr}\nstderr:\n{stderr}");
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        Ok(Self {
            child: Some(child),
            home,
            addr,
            stdout_path,
            stderr_path,
        })
    }

    fn proxy_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn ca_cert(&self) -> Result<String> {
        let path = self
            .home
            .path
            .join(".proxyfor")
            .join("proxyfor-ca-cert.cer");
        fs::read_to_string(&path)
            .with_context(|| format!("Failed to read generated CA at '{}'", path.display()))
    }

    fn stdout_path(&self) -> &Path {
        &self.stdout_path
    }

    fn stderr_path(&self) -> &Path {
        &self.stderr_path
    }

    fn logs(&self) -> (String, String) {
        (
            fs::read_to_string(&self.stdout_path).unwrap_or_default(),
            fs::read_to_string(&self.stderr_path).unwrap_or_default(),
        )
    }

    fn stop(mut self) -> Result<(String, String)> {
        self.shutdown();
        let (stdout, stderr) = self.logs();
        Ok((stdout, stderr))
    }

    fn shutdown(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        #[cfg(unix)]
        {
            let _ = Command::new("kill")
                .arg("-INT")
                .arg(child.id().to_string())
                .status();
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => return,
                    Ok(None) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    _ => break,
                }
            }
        }
        let _ = child.kill();
        let _ = child.wait();
    }
}

impl Drop for ProxyProcess {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn direct_client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .build()?)
}

fn proxy_client(proxy: &ProxyProcess) -> Result<reqwest::Client> {
    let ca = proxy.ca_cert()?;
    let cert = reqwest::tls::Certificate::from_pem(ca.as_bytes())?;
    Ok(reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(proxy.proxy_url())?)
        .redirect(Policy::none())
        .add_root_certificate(cert)
        .build()?)
}

async fn response_json(res: reqwest::Response) -> Result<Value> {
    let text = res.text().await?;
    Ok(serde_json::from_str(&text)?)
}

async fn list_traffic_heads(client: &reqwest::Client, proxy: &ProxyProcess) -> Result<Vec<Value>> {
    let res = client
        .get(format!("http://{}{}/traffics", proxy.addr, WEB_PREFIX))
        .send()
        .await?;
    let status = res.status();
    if !status.is_success() {
        bail!("Unexpected status {status} from /traffics");
    }
    let value = response_json(res).await?;
    value
        .as_array()
        .cloned()
        .ok_or_else(|| anyhow!("Expected JSON array from /traffics, got {value}"))
}

async fn wait_until<F, Fut>(label: &str, timeout: Duration, mut f: F) -> Result<()>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<bool>>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if f().await? {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            bail!("Timed out waiting for {label}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_ready_traffic_heads(
    client: &reqwest::Client,
    proxy: &ProxyProcess,
    expected: usize,
) -> Result<Vec<Value>> {
    wait_until(
        &format!("{expected} completed traffics"),
        WAIT_TIMEOUT,
        || {
            let client = client.clone();
            let url = format!("http://{}{}/traffics", proxy.addr, WEB_PREFIX);
            async move {
                let res = client.get(&url).send().await?;
                let heads: Vec<Value> = response_json(res)
                    .await?
                    .as_array()
                    .cloned()
                    .unwrap_or_default();
                Ok(heads.len() == expected
                    && heads.iter().all(|head| {
                        head.get("size").is_some_and(Value::is_number)
                            && head.get("time").is_some_and(Value::is_number)
                    }))
            }
        },
    )
    .await?;
    list_traffic_heads(client, proxy).await
}

async fn fetch_traffic_json(
    client: &reqwest::Client,
    proxy: &ProxyProcess,
    id: usize,
) -> Result<Value> {
    let res = client
        .get(format!(
            "http://{}{}/traffic/{id}?json",
            proxy.addr, WEB_PREFIX
        ))
        .send()
        .await?;
    let status = res.status();
    if !status.is_success() {
        bail!("Unexpected status {status} from /traffic/{id}");
    }
    response_json(res).await
}

async fn wait_traffic<F>(
    client: &reqwest::Client,
    proxy: &ProxyProcess,
    id: usize,
    label: &str,
    mut predicate: F,
) -> Result<Value>
where
    F: FnMut(&Value) -> bool,
{
    let deadline = tokio::time::Instant::now() + WAIT_TIMEOUT;
    loop {
        let value = fetch_traffic_json(client, proxy, id).await?;
        if predicate(&value) {
            return Ok(value);
        }
        if tokio::time::Instant::now() >= deadline {
            bail!("Timed out waiting for {label}, last value: {value}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_file_contains(path: &Path, needle: &str, timeout: Duration) -> Result<String> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Ok(content) = fs::read_to_string(path)
            && content.contains(needle)
        {
            return Ok(content);
        }
        if tokio::time::Instant::now() >= deadline {
            bail!("Timed out waiting for '{needle}' in {}", path.display());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn next_ndjson<S>(stream: &mut S, buf: &mut String, timeout: Duration) -> Result<Value>
where
    S: futures_util::Stream<Item = reqwest::Result<Bytes>> + Unpin,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(pos) = buf.find('\n') {
            let line: String = buf.drain(..=pos).collect();
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            return Ok(serde_json::from_str(line)?);
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            bail!("Timed out waiting for NDJSON line; buffered: {buf}");
        }
        match tokio::time::timeout(remaining, stream.next()).await {
            Ok(Some(chunk)) => buf.push_str(&String::from_utf8_lossy(&chunk?)),
            Ok(None) => bail!("NDJSON stream ended; buffered: {buf}"),
            Err(_) => bail!("Timed out waiting for NDJSON line; buffered: {buf}"),
        }
    }
}

async fn raw_http_request(addr: SocketAddr, request: &str) -> Result<String> {
    let mut stream = TcpStream::connect(addr).await?;
    stream.write_all(request.as_bytes()).await?;
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut buf))
        .await
        .context("Timed out reading raw HTTP response")??;
    Ok(String::from_utf8_lossy(&buf).to_string())
}

fn build_tls_connector(ca_pem: &str) -> Result<TlsConnector> {
    let mut roots = RootCertStore::empty();
    let mut reader = std::io::Cursor::new(ca_pem.as_bytes());
    for cert in rustls_pemfile::certs(&mut reader) {
        roots.add(cert?)?;
    }
    #[allow(deprecated)] // ring is used for portability across cross-compiled targets
    let provider = tokio_rustls::rustls::crypto::ring::default_provider();
    let config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

async fn tls_connect_via_proxy(
    proxy: &ProxyProcess,
    host: &str,
    port: u16,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let connector = build_tls_connector(&proxy.ca_cert()?)?;
    let mut stream = TcpStream::connect(proxy.addr).await?;
    http_connect_tokio(&mut stream, host, port).await?;
    let server_name = match host.parse::<IpAddr>() {
        Ok(ip) => ServerName::IpAddress(PkiIpAddr::from(ip)),
        Err(_) => ServerName::try_from(host.to_string())?,
    };
    Ok(connector.connect(server_name, stream).await?)
}

fn closed_port() -> Result<u16> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    drop(listener);
    Ok(port)
}

#[tokio::test]
async fn test_forward_proxy_and_web_exports() -> Result<()> {
    let proxy = ProxyProcess::start("forward", &["--web"])?;
    let (origin_addr, stop_origin) = start_http_server().await?;
    let origin_url = format!("http://127.0.0.1:{}", origin_addr.port());
    let direct = direct_client()?;
    let client = proxy_client(&proxy)?;

    let res = client.get(format!("{origin_url}/hello")).send().await?;
    assert_eq!(res.status(), 200);
    assert_eq!(res.text().await?, HELLO_WORLD);

    let res = client
        .get(format!("{origin_url}/hello/gzip"))
        .send()
        .await?;
    assert_eq!(res.status(), 200);
    assert_eq!(
        res.headers()
            .get(CONTENT_ENCODING)
            .and_then(|value| value.to_str().ok()),
        Some("gzip")
    );
    assert!(!res.bytes().await?.is_empty());

    let payload = r#"{"a":1}"#;
    let res = client
        .post(format!("{origin_url}/echo"))
        .header(CONTENT_TYPE, "application/json")
        .body(payload)
        .send()
        .await?;
    assert_eq!(res.status(), 200);
    assert!(
        res.headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("application/json"))
    );
    assert_eq!(res.text().await?, payload);

    let heads = wait_ready_traffic_heads(&direct, &proxy, 3).await?;
    assert_eq!(heads[0]["uri"], format!("{origin_url}/hello"));
    assert_eq!(heads[0]["method"], "GET");
    assert_eq!(heads[0]["status"], 200);
    assert_eq!(heads[1]["uri"], format!("{origin_url}/hello/gzip"));
    assert_eq!(heads[1]["status"], 200);
    assert_eq!(heads[2]["uri"], format!("{origin_url}/echo"));
    assert_eq!(heads[2]["method"], "POST");
    assert_eq!(heads[2]["mime"], "application/json");
    assert_eq!(heads[2]["size"], payload.len());

    let json_url = format!("http://{}{}/traffics?json", proxy.addr, WEB_PREFIX);
    let json = response_json(direct.get(&json_url).send().await?).await?;
    assert_eq!(json.as_array().map(Vec::len), Some(3));
    assert_eq!(json[1]["res_body"]["value"], HELLO_WORLD);
    assert_eq!(json[2]["req_body"]["value"], payload);
    assert_eq!(json[2]["res_body"]["value"], payload);

    let markdown = direct
        .get(format!(
            "http://{}{}/traffics?markdown",
            proxy.addr, WEB_PREFIX
        ))
        .send()
        .await?;
    assert_eq!(markdown.status(), 200);
    assert!(
        markdown
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("text/markdown"))
    );
    assert_eq!(
        markdown
            .headers()
            .get("cache-control")
            .and_then(|value| value.to_str().ok()),
        Some("no-cache")
    );
    let markdown = markdown.text().await?;
    assert!(markdown.contains(&format!("# GET {origin_url}/hello 200")));
    assert!(markdown.contains(&format!("# POST {origin_url}/echo 200")));
    assert!(markdown.contains("REQUEST HEADERS"));
    assert!(markdown.contains("RESPONSE BODY"));
    assert!(markdown.contains(HELLO_WORLD));
    assert!(markdown.contains(payload));

    let curl = direct
        .get(format!("http://{}{}/traffics?curl", proxy.addr, WEB_PREFIX))
        .send()
        .await?;
    assert_eq!(curl.status(), 200);
    let curl = curl.text().await?;
    assert!(curl.contains(&format!("curl {origin_url}/hello")));
    assert!(curl.contains(&format!("curl {origin_url}/echo")));
    assert!(curl.contains("-X POST"));
    assert!(curl.contains("content-type: application/json"));
    assert!(curl.contains(payload));

    let har = direct
        .get(format!("http://{}{}/traffics?har", proxy.addr, WEB_PREFIX))
        .send()
        .await?;
    assert_eq!(har.status(), 200);
    let har = response_json(har).await?;
    let entries = har["log"]["entries"]
        .as_array()
        .ok_or_else(|| anyhow!("Missing HAR entries: {har}"))?;
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0]["request"]["url"], format!("{origin_url}/hello"));
    assert_eq!(entries[0]["response"]["status"], 200);
    assert_eq!(entries[2]["request"]["method"], "POST");
    assert_eq!(entries[2]["request"]["postData"]["text"], payload);

    let single = direct
        .get(format!(
            "http://{}{}/traffic/2?markdown",
            proxy.addr, WEB_PREFIX
        ))
        .send()
        .await?;
    assert_eq!(single.status(), 200);
    assert!(single.text().await?.contains(HELLO_WORLD));

    let single = direct
        .get(format!(
            "http://{}{}/traffic/2?res-body",
            proxy.addr, WEB_PREFIX
        ))
        .send()
        .await?;
    assert_eq!(single.status(), 200);
    assert_eq!(single.text().await?, HELLO_WORLD);

    let single = direct
        .get(format!(
            "http://{}{}/traffic/3?req-body",
            proxy.addr, WEB_PREFIX
        ))
        .send()
        .await?;
    assert_eq!(single.status(), 200);
    assert_eq!(single.text().await?, payload);

    let single = direct
        .get(format!(
            "http://{}{}/traffic/3?curl",
            proxy.addr, WEB_PREFIX
        ))
        .send()
        .await?;
    assert_eq!(single.status(), 200);
    let single_curl = single.text().await?;
    assert!(single_curl.contains("-X POST"));
    assert!(single_curl.contains(payload));

    let single = direct
        .get(format!("http://{}{}/traffic/3?har", proxy.addr, WEB_PREFIX))
        .send()
        .await?;
    assert_eq!(single.status(), 200);
    let single_har = response_json(single).await?;
    assert_eq!(
        single_har["log"]["entries"][0]["request"]["url"],
        format!("{origin_url}/echo")
    );

    wait_file_contains(
        proxy.stdout_path(),
        &format!("# GET {origin_url}/hello 200"),
        WAIT_TIMEOUT,
    )
    .await?;

    wait_file_contains(
        proxy.stderr_path(),
        &format!(
            "Web interface accessible at http://{}{}/",
            proxy.addr, WEB_PREFIX
        ),
        WAIT_TIMEOUT,
    )
    .await?;

    let proxy_addr = proxy.addr;
    let (_, stderr) = proxy.stop()?;
    assert!(stderr.contains(&format!("HTTP(S) proxy listening at {proxy_addr}")));
    assert!(!stderr.contains("panicked at"));

    let _ = stop_origin.send(());
    Ok(())
}

#[tokio::test]
async fn test_traffic_subscription() -> Result<()> {
    let proxy = ProxyProcess::start("subscribe-traffics", &["--web"])?;
    let (origin_addr, stop_origin) = start_http_server().await?;
    let origin_url = format!("http://127.0.0.1:{}", origin_addr.port());
    let direct = direct_client()?;
    let client = proxy_client(&proxy)?;

    let res = client.get(format!("{origin_url}/hello")).send().await?;
    assert_eq!(res.status(), 200);
    assert_eq!(res.text().await?, HELLO_WORLD);
    wait_ready_traffic_heads(&direct, &proxy, 1).await?;

    let subscribed = direct
        .get(format!(
            "http://{}{}/subscribe/traffics",
            proxy.addr, WEB_PREFIX
        ))
        .send()
        .await?;
    assert_eq!(subscribed.status(), 200);
    assert!(
        subscribed
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("application/x-ndjson"))
    );
    let mut stream = subscribed.bytes_stream();
    let mut buf = String::new();

    let initial = next_ndjson(&mut stream, &mut buf, WAIT_TIMEOUT).await?;
    assert_eq!(initial["id"], 1);
    assert_eq!(initial["method"], "GET");
    assert_eq!(initial["uri"], format!("{origin_url}/hello"));

    let res = client
        .post(format!("{origin_url}/echo"))
        .header(CONTENT_TYPE, "text/plain")
        .body("live-update")
        .send()
        .await?;
    assert_eq!(res.status(), 200);
    assert_eq!(res.text().await?, "live-update");

    let live = next_ndjson(&mut stream, &mut buf, WAIT_TIMEOUT).await?;
    assert_eq!(live["id"], 2);
    assert_eq!(live["method"], "POST");
    assert_eq!(live["uri"], format!("{origin_url}/echo"));

    proxy.stop()?;
    let _ = stop_origin.send(());
    Ok(())
}

#[tokio::test]
async fn test_websocket_forward_and_subscription() -> Result<()> {
    let proxy = ProxyProcess::start("websocket", &["--web"])?;
    let (origin_addr, stop_origin) = start_http_server().await?;
    let direct = direct_client()?;

    let mut stream = TcpStream::connect(proxy.addr).await?;
    http_connect_tokio(
        &mut stream,
        &origin_addr.ip().to_string(),
        origin_addr.port(),
    )
    .await?;
    let (mut ws, res) =
        tokio_tungstenite::client_async(format!("ws://{origin_addr}"), stream).await?;
    assert_eq!(res.status(), 101);

    ws.send(Message::Text("hello".into())).await?;
    let message = ws
        .next()
        .await
        .and_then(|value| value.ok())
        .map(|value| value.to_string())
        .unwrap_or_default();
    assert_eq!(message, WORLD);

    wait_until("websocket traffic head", WAIT_TIMEOUT, || {
        let client = direct.clone();
        let url = format!("http://{}{}/traffics", proxy.addr, WEB_PREFIX);
        async move {
            let res = client.get(&url).send().await?;
            let heads: Vec<Value> = response_json(res)
                .await?
                .as_array()
                .cloned()
                .unwrap_or_default();
            Ok(heads
                .iter()
                .any(|head| head["websocket_id"] == 1 && head["status"] == 101))
        }
    })
    .await?;

    let subscribed = direct
        .get(format!(
            "http://{}{}/subscribe/websocket/1",
            proxy.addr, WEB_PREFIX
        ))
        .send()
        .await?;
    assert_eq!(subscribed.status(), 200);
    assert!(
        subscribed
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("application/x-ndjson"))
    );
    let mut sub_stream = subscribed.bytes_stream();
    let mut buf = String::new();

    let sent = next_ndjson(&mut sub_stream, &mut buf, WAIT_TIMEOUT).await?;
    assert_eq!(sent["data"]["server_to_client"], false);
    assert_eq!(sent["data"]["body"]["value"], "hello");
    let received = next_ndjson(&mut sub_stream, &mut buf, WAIT_TIMEOUT).await?;
    assert_eq!(received["data"]["server_to_client"], true);
    assert_eq!(received["data"]["body"]["value"], WORLD);

    ws.send(Message::Text("again".into())).await?;
    let message = ws
        .next()
        .await
        .and_then(|value| value.ok())
        .map(|value| value.to_string())
        .unwrap_or_default();
    assert_eq!(message, WORLD);

    let sent = next_ndjson(&mut sub_stream, &mut buf, WAIT_TIMEOUT).await?;
    assert_eq!(sent["data"]["server_to_client"], false);
    assert_eq!(sent["data"]["body"]["value"], "again");
    let received = next_ndjson(&mut sub_stream, &mut buf, WAIT_TIMEOUT).await?;
    assert_eq!(received["data"]["server_to_client"], true);
    assert_eq!(received["data"]["body"]["value"], WORLD);

    let traffic = fetch_traffic_json(&direct, &proxy, 1).await?;
    assert_eq!(traffic["websocket_id"], 1);

    let res = direct
        .get(format!(
            "http://{}{}/subscribe/websocket/not-a-number",
            proxy.addr, WEB_PREFIX
        ))
        .send()
        .await?;
    assert_eq!(res.status(), 400);
    assert_eq!(res.text().await?, "Invalid id");

    let res = direct
        .get(format!(
            "http://{}{}/subscribe/websocket/99",
            proxy.addr, WEB_PREFIX
        ))
        .send()
        .await?;
    assert_eq!(res.status(), 404);
    assert_eq!(res.text().await?, "Not found websocket");

    drop(ws);
    proxy.stop()?;
    let _ = stop_origin.send(());
    Ok(())
}

#[tokio::test]
async fn test_title_and_mime_filters() -> Result<()> {
    let (origin_addr, stop_origin) = start_http_server().await?;
    let origin_url = format!("http://127.0.0.1:{}", origin_addr.port());
    let direct = direct_client()?;

    let proxy = ProxyProcess::start("filter-title", &["--web", "-f", "hello"])?;
    let client = proxy_client(&proxy)?;
    let res = client.get(format!("{origin_url}/hello")).send().await?;
    assert_eq!(res.status(), 200);
    assert_eq!(res.text().await?, HELLO_WORLD);
    let res = client
        .post(format!("{origin_url}/echo"))
        .header(CONTENT_TYPE, "text/plain")
        .body("filtered-out")
        .send()
        .await?;
    assert_eq!(res.status(), 200);
    assert_eq!(res.text().await?, "filtered-out");

    let heads = wait_ready_traffic_heads(&direct, &proxy, 1).await?;
    assert_eq!(heads.len(), 1);
    assert_eq!(heads[0]["uri"], format!("{origin_url}/hello"));
    assert_eq!(heads[0]["method"], "GET");
    proxy.stop()?;

    let proxy = ProxyProcess::start("filter-mime", &["--web", "-m", "application/json"])?;
    let client = proxy_client(&proxy)?;
    let res = client.get(format!("{origin_url}/hello")).send().await?;
    assert_eq!(res.status(), 200);
    assert_eq!(res.text().await?, HELLO_WORLD);
    let res = client
        .post(format!("{origin_url}/echo"))
        .header(CONTENT_TYPE, "application/json")
        .body("{}")
        .send()
        .await?;
    assert_eq!(res.status(), 200);
    assert_eq!(res.text().await?, "{}");

    let heads = wait_ready_traffic_heads(&direct, &proxy, 1).await?;
    assert_eq!(heads.len(), 1);
    assert_eq!(heads[0]["uri"], format!("{origin_url}/echo"));
    assert_eq!(heads[0]["mime"], "application/json");
    proxy.stop()?;

    let _ = stop_origin.send(());
    Ok(())
}

#[tokio::test]
async fn test_reverse_proxy() -> Result<()> {
    let (origin_addr, stop_origin) = start_http_server().await?;
    let reverse_url = format!("http://127.0.0.1:{}", origin_addr.port());
    let proxy = ProxyProcess::start("reverse", &["--web", &reverse_url])?;
    let direct = direct_client()?;

    let res = direct
        .get(format!("http://{}/hello", proxy.addr))
        .send()
        .await?;
    assert_eq!(res.status(), 200);
    assert_eq!(res.text().await?, HELLO_WORLD);

    let payload = r#"{"reverse":true}"#;
    let res = direct
        .post(format!("http://{}/echo", proxy.addr))
        .header(CONTENT_TYPE, "application/json")
        .body(payload)
        .send()
        .await?;
    assert_eq!(res.status(), 200);
    assert_eq!(res.text().await?, payload);

    let (mut ws, res) = tokio_tungstenite::connect_async(format!("ws://{}/ws", proxy.addr)).await?;
    assert_eq!(res.status(), 101);
    ws.send(Message::Text("hello".into())).await?;
    let message = ws
        .next()
        .await
        .and_then(|value| value.ok())
        .map(|value| value.to_string())
        .unwrap_or_default();
    assert_eq!(message, WORLD);
    drop(ws);

    let connect_request = format!(
        "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n",
        port = origin_addr.port()
    );
    let response = raw_http_request(proxy.addr, &connect_request).await?;
    assert!(
        response.starts_with("HTTP/1.1 405"),
        "unexpected CONNECT response: {response}"
    );
    assert!(response.contains("CONNECT is not allowed in reverse proxy mode"));

    let absolute_request = "GET http://example.invalid/hello HTTP/1.1\r\nHost: example.invalid\r\nConnection: close\r\n\r\n";
    let response = raw_http_request(proxy.addr, absolute_request).await?;
    assert!(
        response.starts_with("HTTP/1.1 403"),
        "unexpected absolute-form response: {response}"
    );
    assert!(response.contains("Absolute-form requests must target the reverse proxy origin"));

    let index = direct
        .get(format!("http://{}{}/", proxy.addr, WEB_PREFIX))
        .send()
        .await?;
    assert_eq!(index.status(), 200);
    assert!(index.text().await?.contains("<title>proxyfor</title>"));

    wait_until("reverse traffics", WAIT_TIMEOUT, || {
        let client = direct.clone();
        let url = format!("http://{}{}/traffics", proxy.addr, WEB_PREFIX);
        async move {
            let res = client.get(&url).send().await?;
            let heads: Vec<Value> = response_json(res)
                .await?
                .as_array()
                .cloned()
                .unwrap_or_default();
            Ok(heads.len() >= 3
                && heads
                    .iter()
                    .any(|head| head["method"] == "POST" && head["status"] == 200)
                && heads
                    .iter()
                    .any(|head| head["websocket_id"] == 1 && head["status"] == 101))
        }
    })
    .await?;

    let heads = list_traffic_heads(&direct, &proxy).await?;
    assert!(
        heads
            .iter()
            .any(|head| head["uri"] == format!("{reverse_url}/hello") && head["status"] == 200)
    );
    assert!(
        heads
            .iter()
            .any(|head| head["uri"] == format!("{reverse_url}/echo") && head["method"] == "POST")
    );

    proxy.stop()?;
    let _ = stop_origin.send(());
    Ok(())
}

#[tokio::test]
async fn test_cert_site_and_downloads() -> Result<()> {
    let proxy = ProxyProcess::start("cert", &["--web"])?;
    let direct = direct_client()?;
    let client = proxy_client(&proxy)?;
    let ca = proxy.ca_cert()?;

    let res = client.get(CERT_PREFIX).send().await?;
    assert_eq!(res.status(), 200);
    assert!(
        res.headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("text/html"))
    );
    let page = res.text().await?;
    assert!(page.contains("Install proxyfor"));
    assert!(page.contains("proxyfor-ca-cert.cer"));
    assert!(page.contains("proxyfor-ca-cert.pem"));

    for name in ["proxyfor-ca-cert.cer", "proxyfor-ca-cert.pem"] {
        let res = client.get(format!("{CERT_PREFIX}{name}")).send().await?;
        assert_eq!(res.status(), 200);
        assert_eq!(
            res.headers()
                .get(CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some("application/x-x509-ca-cert")
        );
        assert_eq!(
            res.headers()
                .get("content-disposition")
                .and_then(|value| value.to_str().ok()),
            Some(format!("attachment; filename=\"{name}\"").as_str())
        );
        assert_eq!(res.text().await?, ca);
    }

    let res = client.get(format!("{CERT_PREFIX}missing")).send().await?;
    assert_eq!(res.status(), 404);

    let direct_prefix = format!("http://{}{}/certificate/", proxy.addr, WEB_PREFIX);
    let res = direct.get(&direct_prefix).send().await?;
    assert_eq!(res.status(), 200);
    assert!(res.text().await?.contains("Install proxyfor"));

    let res = direct
        .get(format!("{direct_prefix}proxyfor-ca-cert.cer"))
        .send()
        .await?;
    assert_eq!(res.status(), 200);
    assert_eq!(res.text().await?, ca);

    let res = direct.get(format!("{direct_prefix}missing")).send().await?;
    assert_eq!(res.status(), 404);

    proxy.stop()?;
    Ok(())
}

#[tokio::test]
async fn test_web_disabled_and_request_validation() -> Result<()> {
    let proxy = ProxyProcess::start("web-disabled", &[])?;
    let direct = direct_client()?;

    let res = direct
        .get(format!("http://{}{}/", proxy.addr, WEB_PREFIX))
        .send()
        .await?;
    assert_eq!(res.status(), 400);
    let body = res.text().await?;
    assert!(body.contains("The web interface is disabled"));
    assert!(body.contains("--web"));

    let res = direct
        .get(format!("http://{}{}/traffics", proxy.addr, WEB_PREFIX))
        .send()
        .await?;
    assert_eq!(res.status(), 400);
    assert!(res.text().await?.contains("The web interface is disabled"));
    proxy.stop()?;

    let proxy = ProxyProcess::start("web-validation", &["--web"])?;
    let res = direct
        .get(format!("http://{}{}/", proxy.addr, WEB_PREFIX))
        .send()
        .await?;
    assert_eq!(res.status(), 200);
    assert_eq!(
        res.headers()
            .get("access-control-allow-origin")
            .and_then(|value| value.to_str().ok()),
        Some("*")
    );
    assert_eq!(
        res.headers()
            .get("cache-control")
            .and_then(|value| value.to_str().ok()),
        Some("no-cache")
    );
    assert!(res.text().await?.contains("<title>proxyfor</title>"));

    let res = direct
        .post(format!("http://{}{}/", proxy.addr, WEB_PREFIX))
        .send()
        .await?;
    assert_eq!(res.status(), 405);

    let res = direct
        .put(format!("http://{}{}/traffics", proxy.addr, WEB_PREFIX))
        .send()
        .await?;
    assert_eq!(res.status(), 405);

    let res = direct
        .get(format!("http://{}{}/missing", proxy.addr, WEB_PREFIX))
        .send()
        .await?;
    assert_eq!(res.status(), 404);

    let res = direct
        .get(format!(
            "http://{}{}/traffic/not-a-number",
            proxy.addr, WEB_PREFIX
        ))
        .send()
        .await?;
    assert_eq!(res.status(), 400);
    assert_eq!(res.text().await?, "Invalid id");

    let res = direct
        .get(format!("http://{}{}/traffic/999", proxy.addr, WEB_PREFIX))
        .send()
        .await?;
    assert_eq!(res.status(), 500);
    assert!(res.text().await?.contains("Not found traffic 999"));

    let res = direct
        .get(format!(
            "http://{}{}/traffics?unsupported",
            proxy.addr, WEB_PREFIX
        ))
        .send()
        .await?;
    assert_eq!(res.status(), 500);
    assert!(
        res.text()
            .await?
            .contains("Unsupported format: unsupported")
    );

    proxy.stop()?;
    Ok(())
}

#[tokio::test]
async fn test_https_connect_certificates() -> Result<()> {
    let proxy = ProxyProcess::start("https-mitm", &["--web"])?;

    for host in ["127.0.0.1", "localhost"] {
        let stream = tls_connect_via_proxy(&proxy, host, 9)
            .await
            .with_context(|| format!("TLS handshake through CONNECT failed for {host}"))?;
        drop(stream);
    }

    proxy.stop()?;
    Ok(())
}

#[tokio::test]
async fn test_cli_errors_and_dump_output() -> Result<()> {
    let home = TempDir::new("cli")?;

    let output = Command::new(env!("CARGO_BIN_EXE_proxyfor"))
        .args(["-l", "invalid"])
        .env("HOME", &home.path)
        .env("USERPROFILE", &home.path)
        .env("PROXYFOR_HOME", &home.path)
        .output()?;
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Invalid addr 'invalid'"),
        "stderr: {stderr}"
    );

    let output = Command::new(env!("CARGO_BIN_EXE_proxyfor"))
        .args(["-l", "127.0.0.1:0", "-f", "/[/"])
        .env("HOME", &home.path)
        .env("USERPROFILE", &home.path)
        .env("PROXYFOR_HOME", &home.path)
        .output()?;
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("Invalid filter regex"), "stderr: {stderr}");

    let output = Command::new(env!("CARGO_BIN_EXE_proxyfor"))
        .arg("--version")
        .output()?;
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains(env!("CARGO_PKG_VERSION")));

    let output = Command::new(env!("CARGO_BIN_EXE_proxyfor"))
        .arg("--help")
        .output()?;
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Usage: proxyfor"));
    assert!(stdout.contains("--web"));

    let proxy = ProxyProcess::start("cli-dump", &["--dump"])?;
    let (origin_addr, stop_origin) = start_http_server().await?;
    let origin_url = format!("http://127.0.0.1:{}", origin_addr.port());

    let client = proxy_client(&proxy)?;
    let res = client.get(format!("{origin_url}/hello")).send().await?;
    assert_eq!(res.status(), 200);
    assert_eq!(res.text().await?, HELLO_WORLD);

    let stdout = wait_file_contains(
        proxy.stdout_path(),
        &format!("# GET {origin_url}/hello 200"),
        WAIT_TIMEOUT,
    )
    .await?;
    assert!(stdout.contains("REQUEST HEADERS"));
    assert!(stdout.contains("RESPONSE BODY"));
    assert!(stdout.contains(HELLO_WORLD));

    proxy.stop()?;
    let _ = stop_origin.send(());
    Ok(())
}

#[tokio::test]
async fn test_upstream_error_recorded() -> Result<()> {
    let proxy = ProxyProcess::start("upstream-error", &["--web"])?;
    let direct = direct_client()?;
    let client = proxy_client(&proxy)?;
    let port = closed_port()?;

    let res = client
        .get(format!("http://127.0.0.1:{port}/fail"))
        .send()
        .await?;
    assert_eq!(res.status(), 500);

    let traffic = wait_traffic(&direct, &proxy, 1, "upstream error", |traffic| {
        traffic["error"]
            .as_str()
            .is_some_and(|error| !error.is_empty())
    })
    .await?;
    assert_eq!(traffic["method"], "GET");
    assert_eq!(traffic["uri"], format!("http://127.0.0.1:{port}/fail"));

    let heads = list_traffic_heads(&direct, &proxy).await?;
    assert_eq!(heads.len(), 1);
    assert_eq!(heads[0]["id"], 1);
    assert_eq!(heads[0]["uri"], format!("http://127.0.0.1:{port}/fail"));

    proxy.stop()?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires internet access"]
async fn test_forward_https_online() -> Result<()> {
    let proxy = ProxyProcess::start("https-online", &["--web"])?;
    let direct = direct_client()?;
    let client = proxy_client(&proxy)?;

    let res = client.get("https://example.com/").send().await?;
    assert_eq!(res.status(), 200);
    let body = res.text().await?;
    assert!(body.contains("Example Domain"));

    let heads = wait_ready_traffic_heads(&direct, &proxy, 1).await?;
    assert!(
        heads[0]["uri"]
            .as_str()
            .is_some_and(|uri| uri.starts_with("https://example.com"))
    );
    assert_eq!(heads[0]["status"], 200);

    let traffic = fetch_traffic_json(&direct, &proxy, 1).await?;
    assert!(
        traffic["uri"]
            .as_str()
            .is_some_and(|uri| uri.starts_with("https://example.com"))
    );
    assert!(
        traffic["res_body"]["value"]
            .as_str()
            .unwrap_or_default()
            .contains("Example Domain")
    );

    proxy.stop()?;
    Ok(())
}
