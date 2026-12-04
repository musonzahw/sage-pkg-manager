use crate::npmrc::NpmrcConfig;
use crate::store::{self, PartialDownloadMeta};
use anyhow::{Context, Result};
use reqwest::header::{
    HeaderMap, HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_LENGTH, CONTENT_RANGE, ETAG, IF_NONE_MATCH,
    IF_RANGE, RANGE, USER_AGENT,
};
use reqwest::{Certificate, Identity, StatusCode};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;

const MAX_NETWORK_RETRIES: u32 = 3;
const DISK_METADATA_TTL_SECS: u64 = 300;

#[derive(Debug, Clone)]
pub struct ResumedDownload {
    pub bytes: Vec<u8>,
    pub resumed_from_bytes: u64,
    pub downloaded_now_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct ResumedDownloadPath {
    pub path: PathBuf,
    pub resumed_from_bytes: u64,
    pub downloaded_now_bytes: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RegistryPackage {
    pub name: String,
    #[serde(rename = "dist-tags", default)]
    pub dist_tags: HashMap<String, String>,
    #[serde(default)]
    pub versions: BTreeMap<String, RegistryVersion>,
    #[serde(default)]
    pub time: HashMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PeerDepMeta {
    #[serde(default)]
    pub optional: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryVersion {
    pub version: String,
    #[serde(default)]
    pub license: Option<serde_json::Value>,
    #[serde(default)]
    pub scripts: BTreeMap<String, String>,
    #[serde(default)]
    pub dependencies: BTreeMap<String, String>,
    #[serde(default)]
    pub optional_dependencies: BTreeMap<String, String>,
    #[serde(default)]
    pub peer_dependencies: BTreeMap<String, String>,
    #[serde(default)]
    pub peer_dependencies_meta: BTreeMap<String, PeerDepMeta>,
    #[serde(default, alias = "bundleDependencies")]
    pub bundled_dependencies: Vec<String>,
    #[serde(default)]
    pub os: Vec<String>,
    #[serde(default)]
    pub cpu: Vec<String>,
    #[serde(default)]
    pub bin: Option<serde_json::Value>,
    pub dist: RegistryDist,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RegistrySignature {
    pub keyid: String,
    pub sig: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RegistryDist {
    pub tarball: String,
    #[serde(default)]
    pub shasum: Option<String>,
    #[serde(default)]
    pub integrity: Option<String>,
    #[serde(rename = "unpackedSize", default)]
    pub unpacked_size: Option<u64>,
    #[serde(default)]
    pub attestations: Option<serde_json::Value>,
    #[serde(default)]
    pub signatures: Option<Vec<RegistrySignature>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NpmSigningKey {
    pub keyid: String,
    pub key: String,
    #[serde(default)]
    pub keytype: Option<String>,
    #[serde(default)]
    pub scheme: Option<String>,
    #[serde(default)]
    pub expires: Option<String>,
}

#[derive(Debug, Deserialize)]
struct NpmKeysResponse {
    #[serde(default)]
    keys: Vec<NpmSigningKey>,
}

#[derive(Debug, Deserialize)]
struct WhoamiResponse {
    username: String,
}

#[derive(Debug, Deserialize)]
struct CouchLoginResponse {
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    token: Option<String>,
}

pub enum PublishPutResult {
    Published,
    OtpRequired(String),
}

#[derive(Debug, Serialize, Deserialize)]
struct DiskCacheMeta {
    #[serde(default)]
    etag: Option<String>,
    fetched_at_secs: u64,
}

#[derive(Clone)]
pub struct RegistryClient {
    http: reqwest::Client,
    npmrc: NpmrcConfig,
    cache: Arc<RwLock<HashMap<String, Arc<RegistryPackage>>>>,
}

impl RegistryClient {
    pub fn with_npmrc(npmrc: NpmrcConfig) -> Result<Self> {
        let mut headers = HeaderMap::new();
        headers.insert(
            ACCEPT,
            HeaderValue::from_static("application/vnd.npm.install-v1+json, application/json"),
        );
        headers.insert(USER_AGENT, HeaderValue::from_static("sage-pm/0.1.0"));

        let mut builder = reqwest::Client::builder()
            .default_headers(headers)
            .connect_timeout(Duration::from_secs(30))
            .timeout(Duration::from_secs(300))
            .pool_max_idle_per_host(32)
            .tcp_nodelay(true);

        if let Some(proxy_url) = npmrc.https_proxy.as_deref().or(npmrc.proxy.as_deref()) {
            let proxy = reqwest::Proxy::all(proxy_url)
                .with_context(|| format!("Invalid proxy URL in .npmrc: {}", proxy_url))?;
            builder = builder.proxy(proxy);
        }

        if let Some(ca_path) = &npmrc.cafile {
            let pem = fs::read(ca_path)
                .with_context(|| format!("Failed reading .npmrc cafile: {}", ca_path))?;
            let cert = Certificate::from_pem(&pem)
                .with_context(|| format!("Invalid PEM certificate in cafile: {}", ca_path))?;
            builder = builder.add_root_certificate(cert);
        }

        if let (Some(cert_path), Some(key_path)) = (&npmrc.cert, &npmrc.key) {
            let mut combined = fs::read(cert_path)
                .with_context(|| format!("Failed reading .npmrc cert: {}", cert_path))?;
            combined.push(b'\n');
            let key_bytes = fs::read(key_path)
                .with_context(|| format!("Failed reading .npmrc key: {}", key_path))?;
            combined.extend_from_slice(&key_bytes);
            let identity = Identity::from_pem(&combined)
                .context("Invalid mTLS client certificate/key pair in .npmrc")?;
            builder = builder.identity(identity);
        }

        let http = builder
            .build()
            .context("Failed to initialize HTTP client")?;

        Ok(Self {
            http,
            npmrc,
            cache: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    pub fn new() -> Result<Self> {
        Self::with_npmrc(NpmrcConfig::default())
    }

    pub fn npmrc(&self) -> &NpmrcConfig {
        &self.npmrc
    }

    async fn send_with_retry<F>(&self, build_req: F) -> Result<reqwest::Response>
    where
        F: Fn() -> reqwest::RequestBuilder,
    {
        for retry in 0..=MAX_NETWORK_RETRIES {
            match build_req().send().await {
                Ok(resp) => {
                    let status = resp.status();
                    if (status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error())
                        && retry < MAX_NETWORK_RETRIES
                    {
                        let delay_ms = 500 * (1u64 << retry);
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        continue;
                    }
                    return Ok(resp);
                }
                Err(err) => {
                    if retry >= MAX_NETWORK_RETRIES {
                        return Err(err.into());
                    }
                    let delay_ms = 500 * (1u64 << retry);
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
            }
        }
        unreachable!()
    }

    fn disk_cache_paths(
        &self,
        registry_base: &str,
        name: &str,
        require_full: bool,
    ) -> Option<(PathBuf, PathBuf)> {
        let dir = store::metadata_cache_dir().ok()?;
        let host = registry_base
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .replace(['/', ':'], "_");
        let safe_pkg = name.replace('/', "+");
        let prefix = if require_full { "full__" } else { "" };
        let base = format!("{}{}__{}", prefix, host, safe_pkg);
        Some((
            dir.join(format!("{}.packument.json", base)),
            dir.join(format!("{}.meta.json", base)),
        ))
    }

    pub async fn fetch_package(&self, name: &str) -> Result<Arc<RegistryPackage>> {
        self.fetch_package_with_mode(name, false).await
    }

    pub async fn fetch_package_full(&self, name: &str) -> Result<Arc<RegistryPackage>> {
        self.fetch_package_with_mode(name, true).await
    }

    pub async fn fetch_package_with_mode(
        &self,
        name: &str,
        require_full: bool,
    ) -> Result<Arc<RegistryPackage>> {
        let mem_key = if require_full {
            format!("full::{}", name)
        } else {
            name.to_string()
        };
        if let Some(cached) = self.cache.read().await.get(&mem_key) {
            return Ok(Arc::clone(cached));
        }

        let registry_base = self.npmrc.registry_for(name);
        let encoded = encode_package_name(name);
        let url = format!("{}/{}", registry_base, encoded);
        let auth = self.npmrc.auth_header_for_url(&url);

        let cache_paths = self.disk_cache_paths(registry_base, name, require_full);
        let mut cached_etag: Option<String> = None;
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        if let Some((ref data_path, ref meta_path)) = cache_paths {
            if data_path.exists() && meta_path.exists() {
                if let (Ok(meta_raw), Ok(data_raw)) =
                    (fs::read_to_string(meta_path), fs::read(data_path))
                {
                    if let Ok(meta) = serde_json::from_str::<DiskCacheMeta>(&meta_raw) {
                        cached_etag = meta.etag.clone();
                        if now_secs.saturating_sub(meta.fetched_at_secs) < DISK_METADATA_TTL_SECS {
                            if let Ok(pkg) = serde_json::from_slice::<RegistryPackage>(&data_raw) {
                                let arc_pkg = Arc::new(pkg);
                                self.cache
                                    .write()
                                    .await
                                    .insert(mem_key.clone(), Arc::clone(&arc_pkg));
                                return Ok(arc_pkg);
                            }
                        }
                    }
                }
            }
        }

        let resp = self
            .send_with_retry(|| {
                let mut req = self.http.get(&url);
                if require_full {
                    req = req.header(ACCEPT, HeaderValue::from_static("application/json"));
                }
                if let Some(ref a) = auth {
                    if let Ok(val) = HeaderValue::from_str(a) {
                        req = req.header(AUTHORIZATION, val);
                    }
                }
                if let Some(ref etag) = cached_etag {
                    if let Ok(val) = HeaderValue::from_str(etag) {
                        req = req.header(IF_NONE_MATCH, val);
                    }
                }
                req
            })
            .await
            .with_context(|| format!("Network error fetching {}", name))?;

        if resp.status() == StatusCode::NOT_MODIFIED {
            if let Some((ref data_path, ref meta_path)) = cache_paths {
                if let Ok(data_raw) = fs::read(data_path) {
                    if let Ok(pkg) = serde_json::from_slice::<RegistryPackage>(&data_raw) {
                        let refreshed = DiskCacheMeta {
                            etag: cached_etag,
                            fetched_at_secs: now_secs,
                        };
                        if let Ok(m) = serde_json::to_string(&refreshed) {
                            let _ = fs::write(meta_path, m);
                        }
                        let arc_pkg = Arc::new(pkg);
                        self.cache
                            .write()
                            .await
                            .insert(mem_key.clone(), Arc::clone(&arc_pkg));
                        return Ok(arc_pkg);
                    }
                }
            }
        }

        if !resp.status().is_success() {
            anyhow::bail!("Registry returned {} for package '{}'", resp.status(), name);
        }

        let resp_etag = resp
            .headers()
            .get(ETAG)
            .and_then(|h| h.to_str().ok())
            .map(|s| s.to_string());
        let body_bytes = resp
            .bytes()
            .await
            .with_context(|| format!("Failed reading registry payload for {}", name))?;

        let pkg: RegistryPackage = serde_json::from_slice(&body_bytes)
            .with_context(|| format!("Failed to parse registry metadata for {}", name))?;

        if let Some((ref data_path, ref meta_path)) = cache_paths {
            let _ = fs::write(data_path, &body_bytes);
            let meta = DiskCacheMeta {
                etag: resp_etag,
                fetched_at_secs: now_secs,
            };
            if let Ok(m) = serde_json::to_string(&meta) {
                let _ = fs::write(meta_path, m);
            }
        }

        let arc_pkg = Arc::new(pkg);
        self.cache
            .write()
            .await
            .insert(mem_key, Arc::clone(&arc_pkg));

        Ok(arc_pkg)
    }

    pub async fn fetch_package_full_version(
        &self,
        name: &str,
        version: &str,
    ) -> Result<RegistryVersion> {
        let registry_base = self.npmrc.registry_for(name);
        let encoded = encode_package_name(name);
        let url = format!("{}/{}/{}", registry_base, encoded, version);
        let auth = self.npmrc.auth_header_for_url(&url);

        let resp = self
            .send_with_retry(|| {
                let mut req = self
                    .http
                    .get(&url)
                    .header(ACCEPT, HeaderValue::from_static("application/json"));
                if let Some(ref a) = auth {
                    if let Ok(val) = HeaderValue::from_str(a) {
                        req = req.header(AUTHORIZATION, val);
                    }
                }
                req
            })
            .await?;

        if !resp.status().is_success() {
            anyhow::bail!(
                "Registry returned {} for {}@{}",
                resp.status(),
                name,
                version
            );
        }
        Ok(resp.json().await?)
    }

    pub async fn fetch_npm_keys(&self, registry_base: &str) -> Result<Vec<NpmSigningKey>> {
        let url = format!("{}/-/npm/v1/keys", registry_base.trim_end_matches('/'));
        let resp = self
            .send_with_retry(|| {
                self.http
                    .get(&url)
                    .header(ACCEPT, HeaderValue::from_static("application/json"))
            })
            .await?;
        if !resp.status().is_success() {
            anyhow::bail!("Keys endpoint returned {} for {}", resp.status(), url);
        }
        let parsed: NpmKeysResponse = resp.json().await?;
        Ok(parsed.keys)
    }

    pub async fn fetch_json_url<R: DeserializeOwned>(&self, url: &str) -> Result<R> {
        let auth = self.npmrc.auth_header_for_url(url);
        let resp = self
            .send_with_retry(|| {
                let mut req = self
                    .http
                    .get(url)
                    .header(ACCEPT, HeaderValue::from_static("application/json"));
                if let Some(ref a) = auth {
                    if let Ok(val) = HeaderValue::from_str(a) {
                        req = req.header(AUTHORIZATION, val);
                    }
                }
                req
            })
            .await?;
        if !resp.status().is_success() {
            anyhow::bail!("GET {} returned {}", url, resp.status());
        }
        Ok(resp.json().await?)
    }

    pub async fn whoami(&self, registry_base: &str) -> Result<String> {
        let url = format!("{}/-/whoami", registry_base.trim_end_matches('/'));
        let auth = self
            .npmrc
            .auth_header_for_url(&url)
            .context("Not logged in (no _authToken configured for this registry in ~/.npmrc)")?;
        let resp = self
            .http
            .get(&url)
            .header(AUTHORIZATION, auth)
            .send()
            .await?;
        if !resp.status().is_success() {
            anyhow::bail!(
                "Registry authentication check failed ({}) for {}",
                resp.status(),
                registry_base
            );
        }
        let parsed: WhoamiResponse = resp.json().await?;
        Ok(parsed.username)
    }

    pub async fn login_couchdb(
        &self,
        registry_base: &str,
        username: &str,
        password: &str,
        otp: Option<&str>,
    ) -> Result<String> {
        let url = format!(
            "{}/-/user/org.couchdb.user:{}",
            registry_base.trim_end_matches('/'),
            username.trim()
        );
        let body = serde_json::json!({
            "_id": format!("org.couchdb.user:{}", username.trim()),
            "name": username.trim(),
            "password": password,
            "type": "user",
            "roles": [],
            "date": format!("{}Z", SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs())
        });
        let mut req = self.http.put(&url).json(&body);
        if let Some(code) = otp {
            if let Ok(hv) = HeaderValue::from_str(code.trim()) {
                req = req.header("npm-otp", hv);
            }
        }
        let resp = req.send().await?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if status == StatusCode::UNAUTHORIZED && text.to_lowercase().contains("otp") {
            anyhow::bail!("EOTP: Two-factor authentication OTP required (pass --otp <code>)");
        }
        if !status.is_success() {
            anyhow::bail!("Login failed ({}): {}", status, text);
        }
        let parsed: CouchLoginResponse = serde_json::from_str(&text)
            .context("Registry login succeeded but returned unexpected response")?;
        if !parsed.ok {
            anyhow::bail!("Registry rejected login");
        }
        parsed
            .token
            .ok_or_else(|| anyhow::anyhow!("Registry did not return an auth token"))
    }

    pub async fn download_tarball(&self, url: &str) -> Result<Vec<u8>> {
        let auth = self.npmrc.auth_header_for_url(url);
        let resp = self
            .send_with_retry(|| {
                let mut req = self.http.get(url);
                if let Some(ref a) = auth {
                    if let Ok(val) = HeaderValue::from_str(a) {
                        req = req.header(AUTHORIZATION, val);
                    }
                }
                req
            })
            .await
            .with_context(|| format!("Failed to download tarball {}", url))?;

        if !resp.status().is_success() {
            anyhow::bail!("Tarball download failed with status {} for {}", resp.status(), url);
        }

        let bytes = resp.bytes().await?;
        Ok(bytes.to_vec())
    }

    /// Streams tarball chunks to `part_path` on disk, retrying up to 3 times on
    /// network outage and resuming via HTTP `Range` from whatever bytes were already saved.
    pub async fn download_tarball_resumable_to_path(
        &self,
        url: &str,
        part_path: &Path,
        meta_path: &Path,
    ) -> Result<ResumedDownloadPath> {
        if let Some(parent) = part_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let mut meta = load_partial_meta(meta_path);
        if let Some(ref m) = meta {
            if m.url != url {
                store::cleanup_partial(part_path, meta_path);
                meta = None;
            }
        }

        let initial_offset = fs::metadata(part_path).map(|m| m.len()).unwrap_or(0);
        if initial_offset > 0 {
            if let Some(ref m) = meta {
                if m.total_bytes == Some(initial_offset) {
                    return Ok(ResumedDownloadPath {
                        path: part_path.to_path_buf(),
                        resumed_from_bytes: initial_offset,
                        downloaded_now_bytes: 0,
                    });
                }
            }
        }

        let auth = self.npmrc.auth_header_for_url(url);
        let mut downloaded_now_bytes = 0u64;

        for retry in 0..=MAX_NETWORK_RETRIES {
            let offset = fs::metadata(part_path).map(|m| m.len()).unwrap_or(0);
            let mut req = self.http.get(url);
            if let Some(ref a) = auth {
                if let Ok(val) = HeaderValue::from_str(a) {
                    req = req.header(AUTHORIZATION, val);
                }
            }
            if offset > 0 {
                let range_val = format!("bytes={}-", offset);
                if let Ok(hv) = HeaderValue::from_str(&range_val) {
                    req = req.header(RANGE, hv);
                }
                if let Some(ref m) = meta {
                    if let Some(ref etag) = m.etag {
                        if let Ok(hv) = HeaderValue::from_str(etag) {
                            req = req.header(IF_RANGE, hv);
                        }
                    }
                }
            }

            let mut resp = match req.send().await {
                Ok(r) => r,
                Err(err) => {
                    if retry < MAX_NETWORK_RETRIES {
                        tokio::time::sleep(Duration::from_millis(500 * (1u64 << retry))).await;
                        continue;
                    }
                    return Err(err).with_context(|| {
                        format!(
                            "Network outage downloading {} (partial progress saved at {})",
                            url,
                            part_path.display()
                        )
                    });
                }
            };

            let status = resp.status();
            if (status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error())
                && retry < MAX_NETWORK_RETRIES
            {
                tokio::time::sleep(Duration::from_millis(500 * (1u64 << retry))).await;
                continue;
            }

            if status == StatusCode::RANGE_NOT_SATISFIABLE {
                let total_from_cr = resp
                    .headers()
                    .get(CONTENT_RANGE)
                    .and_then(|h| h.to_str().ok())
                    .and_then(parse_content_range_total);
                if total_from_cr == Some(offset) && offset > 0 {
                    return Ok(ResumedDownloadPath {
                        path: part_path.to_path_buf(),
                        resumed_from_bytes: initial_offset,
                        downloaded_now_bytes,
                    });
                }
                store::cleanup_partial(part_path, meta_path);
                meta = None;
                if retry < MAX_NETWORK_RETRIES {
                    continue;
                }
                anyhow::bail!("Range request failed (416) for {}", url);
            }

            if !status.is_success() {
                anyhow::bail!("Tarball download failed with status {} for {}", status, url);
            }

            let resp_etag = resp
                .headers()
                .get(ETAG)
                .and_then(|h| h.to_str().ok())
                .map(|s| s.to_string());

            let append_mode = status == StatusCode::PARTIAL_CONTENT && offset > 0;
            let expected_total = if append_mode {
                resp.headers()
                    .get(CONTENT_RANGE)
                    .and_then(|h| h.to_str().ok())
                    .and_then(parse_content_range_total)
            } else {
                resp.headers()
                    .get(CONTENT_LENGTH)
                    .and_then(|h| h.to_str().ok())
                    .and_then(|s| s.parse::<u64>().ok())
            };

            let updated_meta = PartialDownloadMeta {
                url: url.to_string(),
                etag: resp_etag.or_else(|| meta.as_ref().and_then(|m| m.etag.clone())),
                total_bytes: expected_total.or_else(|| meta.as_ref().and_then(|m| m.total_bytes)),
            };
            save_partial_meta(meta_path, &updated_meta);
            meta = Some(updated_meta);

            let mut file = if append_mode {
                OpenOptions::new().create(true).append(true).open(part_path)?
            } else {
                downloaded_now_bytes = 0;
                OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(part_path)?
            };

            let mut stream_err: Option<anyhow::Error> = None;
            loop {
                match resp.chunk().await {
                    Ok(Some(chunk)) => {
                        file.write_all(&chunk)?;
                        downloaded_now_bytes += chunk.len() as u64;
                    }
                    Ok(None) => break,
                    Err(err) => {
                        stream_err = Some(err.into());
                        break;
                    }
                }
            }
            let _ = file.flush();

            if let Some(err) = stream_err {
                if retry < MAX_NETWORK_RETRIES {
                    tokio::time::sleep(Duration::from_millis(500 * (1u64 << retry))).await;
                    continue;
                }
                return Err(err).with_context(|| {
                    format!(
                        "Connection interrupted downloading {} (saved partial chunk at {})",
                        url,
                        part_path.display()
                    )
                });
            }

            let final_len = fs::metadata(part_path).map(|m| m.len()).unwrap_or(0);
            if let Some(total) = expected_total {
                if final_len < total {
                    if retry < MAX_NETWORK_RETRIES {
                        tokio::time::sleep(Duration::from_millis(500 * (1u64 << retry))).await;
                        continue;
                    }
                    anyhow::bail!(
                        "Incomplete download for {} ({}/{} bytes saved in {})",
                        url,
                        final_len,
                        total,
                        part_path.display()
                    );
                }
            }

            let resumed_from = if append_mode { initial_offset } else { 0 };
            return Ok(ResumedDownloadPath {
                path: part_path.to_path_buf(),
                resumed_from_bytes: resumed_from,
                downloaded_now_bytes,
            });
        }

        unreachable!()
    }

    pub async fn download_tarball_resumable(
        &self,
        url: &str,
        part_path: &Path,
        meta_path: &Path,
    ) -> Result<ResumedDownload> {
        let dl = self
            .download_tarball_resumable_to_path(url, part_path, meta_path)
            .await?;
        let bytes = fs::read(&dl.path)?;
        Ok(ResumedDownload {
            bytes,
            resumed_from_bytes: dl.resumed_from_bytes,
            downloaded_now_bytes: dl.downloaded_now_bytes,
        })
    }

    pub async fn post_json<B: Serialize, R: DeserializeOwned>(&self, url: &str, body: &B) -> Result<R> {
        let auth = self.npmrc.auth_header_for_url(url);
        let mut req = self.http.post(url).json(body);
        if let Some(ref a) = auth {
            if let Ok(val) = HeaderValue::from_str(a) {
                req = req.header(AUTHORIZATION, val);
            }
        }
        let resp = req
            .send()
            .await
            .with_context(|| format!("POST failed for {}", url))?;

        if !resp.status().is_success() {
            anyhow::bail!("Request failed with status {} for {}", resp.status(), url);
        }

        Ok(resp.json().await?)
    }

    pub async fn put_json_with_otp<B: Serialize>(
        &self,
        url: &str,
        body: &B,
        otp: Option<&str>,
    ) -> Result<PublishPutResult> {
        let auth = self.npmrc.auth_header_for_url(url);
        let mut req = self.http.put(url).json(body);
        if let Some(ref a) = auth {
            if let Ok(val) = HeaderValue::from_str(a) {
                req = req.header(AUTHORIZATION, val);
            }
        }
        if let Some(code) = otp {
            if let Ok(val) = HeaderValue::from_str(code.trim()) {
                req = req.header("npm-otp", val);
            }
        }
        let resp = req
            .send()
            .await
            .with_context(|| format!("PUT failed for {}", url))?;

        let status = resp.status();
        let www_auth = resp
            .headers()
            .get("www-authenticate")
            .and_then(|h| h.to_str().ok())
            .unwrap_or("")
            .to_lowercase();
        let text = resp.text().await.unwrap_or_default();

        if status == StatusCode::UNAUTHORIZED
            && (www_auth.contains("otp") || text.to_lowercase().contains("eotp") || text.to_lowercase().contains("one-time pass"))
        {
            return Ok(PublishPutResult::OtpRequired(text));
        }

        if !status.is_success() {
            anyhow::bail!("Publish failed with status {} for {}: {}", status, url, text);
        }

        Ok(PublishPutResult::Published)
    }

    pub async fn fetch_git_tarball(&self, git_spec: &str) -> Result<Vec<u8>> {
        if let Some(codeload_url) = github_tarball_url(git_spec) {
            if let Ok(bytes) = self.download_tarball(&codeload_url).await {
                return Ok(bytes);
            }
        }
        clone_git_to_tgz(git_spec)
    }
}

pub fn is_git_spec(spec: &str) -> bool {
    let s = spec.trim();
    s.starts_with("github:")
        || s.starts_with("gitlab:")
        || s.starts_with("bitbucket:")
        || s.starts_with("git+https://")
        || s.starts_with("git+http://")
        || s.starts_with("git+ssh://")
        || s.starts_with("git+file://")
        || s.starts_with("ssh://")
        || s.starts_with("git://")
        || (s.starts_with("https://")
            && (s.contains(".git")
                || s.contains("github.com/")
                || s.contains("gitlab.com/")
                || s.contains("bitbucket.org/")))
}

fn is_safe_git_segment(seg: &str) -> bool {
    !seg.is_empty()
        && !seg.starts_with('.')
        && !seg.starts_with('-')
        && !seg.contains("..")
        && !seg.contains('?')
        && !seg.contains('&')
        && !seg.contains('\\')
        && seg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/'))
}

pub fn github_tarball_url(spec: &str) -> Option<String> {
    let s = spec.trim();
    let (path_part, git_ref) = match s.split_once('#') {
        Some((base, r)) if !r.trim().is_empty() => (base.trim(), r.trim()),
        _ => (s, "HEAD"),
    };
    if !is_safe_git_segment(git_ref) {
        return None;
    }

    let owner_repo = if let Some(rest) = path_part.strip_prefix("github:") {
        rest.trim_end_matches(".git").trim_matches('/')
    } else if let Some(rest) = path_part
        .strip_prefix("git+https://github.com/")
        .or_else(|| path_part.strip_prefix("https://github.com/"))
        .or_else(|| path_part.strip_prefix("git+ssh://git@github.com/"))
        .or_else(|| path_part.strip_prefix("git+ssh://git@github.com:"))
        .or_else(|| path_part.strip_prefix("ssh://git@github.com/"))
        .or_else(|| path_part.strip_prefix("git://github.com/"))
    {
        rest.trim_end_matches(".git").trim_matches('/')
    } else {
        return None;
    };

    let mut parts = owner_repo.split('/');
    let owner = parts.next()?;
    let repo = parts.next()?;
    if owner.is_empty()
        || repo.is_empty()
        || parts.next().is_some()
        || !is_safe_git_segment(owner)
        || !is_safe_git_segment(repo)
    {
        return None;
    }

    Some(format!(
        "https://codeload.github.com/{}/{}/tar.gz/{}",
        owner, repo, git_ref
    ))
}

fn clone_git_to_tgz(spec: &str) -> Result<Vec<u8>> {
    let trimmed = spec.trim();
    if trimmed.starts_with('-') {
        anyhow::bail!("Unsafe git specifier starting with '-': {}", trimmed);
    }
    let (raw_url, git_ref) = match trimmed.split_once('#') {
        Some((u, r)) if !r.trim().is_empty() => (u.trim(), Some(r.trim())),
        _ => (trimmed, None),
    };
    if let Some(r) = git_ref {
        if !is_safe_git_segment(r) {
            anyhow::bail!("Unsafe git ref specifier '{}'", r);
        }
    }

    let clean_url = if let Some(rest) = raw_url.strip_prefix("github:") {
        let cleaned = rest.trim_end_matches(".git").trim_matches('/');
        if !is_safe_git_segment(cleaned) {
            anyhow::bail!("Unsafe github repository specifier: {}", raw_url);
        }
        format!("https://github.com/{}.git", cleaned)
    } else if let Some(rest) = raw_url.strip_prefix("gitlab:") {
        let cleaned = rest.trim_end_matches(".git").trim_matches('/');
        if !is_safe_git_segment(cleaned) {
            anyhow::bail!("Unsafe gitlab repository specifier: {}", raw_url);
        }
        format!("https://gitlab.com/{}.git", cleaned)
    } else if let Some(rest) = raw_url.strip_prefix("bitbucket:") {
        let cleaned = rest.trim_end_matches(".git").trim_matches('/');
        if !is_safe_git_segment(cleaned) {
            anyhow::bail!("Unsafe bitbucket repository specifier: {}", raw_url);
        }
        format!("https://bitbucket.org/{}.git", cleaned)
    } else {
        let stripped = raw_url.strip_prefix("git+").unwrap_or(raw_url);
        if !(stripped.starts_with("https://")
            || stripped.starts_with("http://")
            || stripped.starts_with("ssh://")
            || stripped.starts_with("git://")
            || stripped.starts_with("file://"))
            || stripped.starts_with('-')
        {
            anyhow::bail!("Unsupported or unsafe git dependency URL scheme: {}", raw_url);
        }
        stripped.to_string()
    };

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_dir = std::env::temp_dir().join(format!("sage-git-{}-{}", std::process::id(), nanos));
    if tmp_dir.exists() {
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    let status = std::process::Command::new("git")
        .env("GIT_TERMINAL_PROMPT", "0")
        .arg("clone")
        .arg("--depth")
        .arg("1")
        .arg("--")
        .arg(&clean_url)
        .arg(&tmp_dir)
        .status()
        .with_context(|| format!("Failed invoking `git` to clone {}", clean_url))?;

    if !status.success() {
        let _ = fs::remove_dir_all(&tmp_dir);
        if clean_url.starts_with("ssh://") {
            anyhow::bail!(
                "`git clone {}` failed (status {}). Verify SSH deploy keys / ssh-agent are configured or use `--offline` with a pre-warmed store.",
                clean_url,
                status
            );
        }
        anyhow::bail!("`git clone {}` failed with status {}", clean_url, status);
    }

    if let Some(target_ref) = git_ref {
        let _ = std::process::Command::new("git")
            .env("GIT_TERMINAL_PROMPT", "0")
            .args(["fetch", "--depth", "1", "origin", "--", target_ref])
            .current_dir(&tmp_dir)
            .status();
        let checkout = std::process::Command::new("git")
            .env("GIT_TERMINAL_PROMPT", "0")
            .args(["checkout", target_ref])
            .current_dir(&tmp_dir)
            .status()?;
        if !checkout.success() {
            let _ = fs::remove_dir_all(&tmp_dir);
            anyhow::bail!("`git checkout {}` failed for {}", target_ref, clean_url);
        }
    }

    let tgz_res = store::create_tgz_from_dir(&tmp_dir);
    let _ = fs::remove_dir_all(&tmp_dir);
    tgz_res
}

pub fn encode_package_name(name: &str) -> String {
    if name.starts_with('@') {
        name.replace('/', "%2f")
    } else {
        name.to_string()
    }
}

fn parse_content_range_total(header_val: &str) -> Option<u64> {
    let (_, total_str) = header_val.split_once('/')?;
    let trimmed = total_str.trim();
    if trimmed == "*" {
        return None;
    }
    trimmed.parse::<u64>().ok()
}

fn load_partial_meta(meta_path: &Path) -> Option<PartialDownloadMeta> {
    let raw = fs::read_to_string(meta_path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn save_partial_meta(meta_path: &Path, meta: &PartialDownloadMeta) {
    if let Ok(json) = serde_json::to_string(meta) {
        let _ = fs::write(meta_path, json);
    }
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

pub fn parse_iso8601_unix_secs(ts: &str) -> Option<u64> {
    let t = ts.trim();
    let (date_part, time_raw) = t.split_once('T')?;
    let mut d_parts = date_part.split('-');
    let year: i64 = d_parts.next()?.parse().ok()?;
    let month: i64 = d_parts.next()?.parse().ok()?;
    let day: i64 = d_parts.next()?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }

    let time_clean = time_raw
        .trim_end_matches('Z')
        .split('+')
        .next()
        .unwrap_or(time_raw)
        .split('.')
        .next()
        .unwrap_or(time_raw);
    let mut t_parts = time_clean.split(':');
    let hour: i64 = t_parts.next()?.parse().ok()?;
    let min: i64 = t_parts.next()?.parse().ok()?;
    let sec: i64 = t_parts.next().unwrap_or("0").parse().ok()?;

    let days = days_from_civil(year, month, day);
    let secs = days * 86400 + hour * 3600 + min * 60 + sec;
    u64::try_from(secs).ok()
}

pub fn is_version_older_than_cooldown(
    meta: &RegistryPackage,
    version: &str,
    min_age_minutes: u64,
    now_secs: Option<u64>,
) -> bool {
    if min_age_minutes == 0 {
        return true;
    }
    let Some(published_raw) = meta.time.get(version) else {
        return true;
    };
    let Some(published_secs) = parse_iso8601_unix_secs(published_raw) else {
        return true;
    };
    let current_secs = now_secs.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    });
    current_secs >= published_secs.saturating_add(min_age_minutes.saturating_mul(60))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_http_content_range_total() {
        assert_eq!(parse_content_range_total("bytes 4194304-5242879/5242880"), Some(5242880));
        assert_eq!(parse_content_range_total("bytes */5242880"), Some(5242880));
        assert_eq!(parse_content_range_total("bytes 0-99/*"), None);
    }

    #[test]
    fn resolves_github_archive_urls_and_rejects_traversal() {
        assert_eq!(
            github_tarball_url("github:chalk/chalk#v5.3.0").as_deref(),
            Some("https://codeload.github.com/chalk/chalk/tar.gz/v5.3.0")
        );
        assert_eq!(
            github_tarball_url("git+https://github.com/colinhacks/zod.git").as_deref(),
            Some("https://codeload.github.com/colinhacks/zod/tar.gz/HEAD")
        );
        assert_eq!(
            github_tarball_url("git+ssh://git@github.com/sage-pm/demo.git#main").as_deref(),
            Some("https://codeload.github.com/sage-pm/demo/tar.gz/main")
        );
        assert!(github_tarball_url("github:chalk/chalk#../../etc/passwd").is_none());
        assert!(github_tarball_url("git+ssh://git@private.internal/team/repo.git").is_none());
        assert!(is_git_spec("git+ssh://git@private.internal/team/repo.git#v1.0.0"));
        assert!(is_git_spec("gitlab:group/sub/repo#v2.0.0"));
        assert!(is_git_spec("bitbucket:team/widget#main"));
        assert!(is_git_spec("git+file:///tmp/bare-repo.git#main"));
    }

    #[test]
    fn evaluates_minimum_release_age_cooldown_and_bundled_deps_alias() {
        assert_eq!(parse_iso8601_unix_secs("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_iso8601_unix_secs("2024-01-01T00:00:00.123Z"),
            Some(1704067200)
        );

        let raw = r#"{
            "name": "demo",
            "dist-tags": { "latest": "1.1.0" },
            "time": {
                "1.0.0": "2024-01-01T00:00:00Z",
                "1.1.0": "2024-01-02T00:00:00Z"
            },
            "versions": {
                "1.0.0": {
                    "version": "1.0.0",
                    "bundleDependencies": ["bundled-a"],
                    "dist": { "tarball": "https://registry.npmjs.org/demo/-/demo-1.0.0.tgz" }
                },
                "1.1.0": {
                    "version": "1.1.0",
                    "bundledDependencies": ["bundled-b"],
                    "dist": { "tarball": "https://registry.npmjs.org/demo/-/demo-1.1.0.tgz" }
                }
            }
        }"#;
        let pkg: RegistryPackage = serde_json::from_str(raw).unwrap();
        assert_eq!(pkg.versions["1.0.0"].bundled_dependencies, vec!["bundled-a"]);
        assert_eq!(pkg.versions["1.1.0"].bundled_dependencies, vec!["bundled-b"]);

        // 2024-01-02T01:00:00Z => 1.1.0 is 60 min old, 1.0.0 is 1500 min old
        let now = parse_iso8601_unix_secs("2024-01-02T01:00:00Z");
        assert!(is_version_older_than_cooldown(&pkg, "1.0.0", 1440, now));
        assert!(!is_version_older_than_cooldown(&pkg, "1.1.0", 1440, now));
    }
}
