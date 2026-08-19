//! `GET {connect_url}` — the discovery step. Confirmed live against a
//! real SafeConsole cloud instance this session; field names match the
//! real, production `safeconsole-sdk` Rust crate (`safepoint/crates/safeconsole-sdk`)
//! exactly — that crate's `ServerInfo`/`RestRoot` types are the
//! authoritative reference now, superseding the earlier `@dlsecure/safeconsole-sdk`
//! JS-based guess this module started from.

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct RestRoot {
    pub external: Option<String>,
    pub internal: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ConnectInfo {
    pub node: String,
    pub licensee: String,
    #[serde(rename = "restRoot")]
    pub rest_root: Option<RestRoot>,
    /// Flat list of parameter names the server wants included in the
    /// registration POST — e.g. `"password"`, `"email"`, `"token"`,
    /// `"bypassOwnership"`. The real SDK never forwards these as generic
    /// `"true"` values (`bypassOwnership` in particular is only ever
    /// read, never sent) — it just forwards whichever of
    /// `email`/`password`/`activation_code` show up here, same as this
    /// client does.
    #[serde(rename = "additionalRegistrationParameters", default)]
    pub additional_registration_parameters: Vec<String>,
    pub build: String,
    pub license_id: String,
    pub dbt: i64,
    pub version: String,
    pub plan: String,
    pub info: String,

    /// The literal `connect_url` this was fetched from — not part of the
    /// server's JSON response. The real SDK's `session_url` (the base URL
    /// every subsequent call, including registration, is built against)
    /// is `rest_root.internal`, falling back to this raw connect URL when
    /// `rest_root` is absent — see `session_url()` below. It is NOT
    /// `rest_root.external`, which an earlier version of this module
    /// used and which is very likely why registration was 500ing.
    #[serde(skip)]
    pub connect_url: String,

    /// Present as a response *header*, not a JSON field — populated by
    /// `discover()` after parsing the body. See this module's doc
    /// comment: no confirmed reference client uses this in the
    /// registration POST that follows.
    #[serde(skip)]
    pub nonce: Option<String>,
}

impl ConnectInfo {
    /// The base URL to register/authenticate against — mirrors the real
    /// SDK's `SafeConsoleClient::from_connect_url` session-URL selection
    /// exactly: prefer `rest_root.internal`, else fall back to the raw
    /// `connect_url` itself.
    pub fn session_url(&self) -> &str {
        self.rest_root
            .as_ref()
            .and_then(|r| r.internal.as_deref())
            .unwrap_or(&self.connect_url)
    }
}

/// Hits the SafeConsole "connect" discovery URL (what a `--connection-token`
/// value actually is) and returns the server's self-description, including
/// the real API root (`rest_root`) to register against.
pub fn discover(connect_url: &str) -> Result<ConnectInfo, String> {
    let started = std::time::Instant::now();
    tracing::debug!(url = %connect_url, "GET /connect");

    let resp = ureq::get(connect_url).call().inspect_err(|e| {
        tracing::debug!(url = %connect_url, elapsed_ms = started.elapsed().as_millis(), error = %e, "GET /connect failed");
    }).map_err(|e| format!("connect request failed: {e}"))?;

    tracing::debug!(
        url = %connect_url,
        status = resp.status(),
        elapsed_ms = started.elapsed().as_millis(),
        "GET /connect ok"
    );

    let nonce = resp.header("nonce").map(|s| s.to_string());

    let mut info: ConnectInfo = resp
        .into_json()
        .map_err(|e| format!("failed to parse /connect response: {e}"))?;
    info.nonce = nonce;
    info.connect_url = connect_url.to_string();

    Ok(info)
}
