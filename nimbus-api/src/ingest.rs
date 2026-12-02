// =============================================================================
// Client query ingest (POST /api/ingest/client-queries)
// =============================================================================
// Receives batches of client queries from a collector running on another
// resolver (e.g. Windows AD DNS forwarding to NimbusDNS). Authenticated with
// a dedicated key (NIMBUS_INGEST_KEY), never with the admin session, so a
// collector credential cannot read or change anything else.
//
// Request:
//   Authorization: Bearer <key>
//   { "source": "DC01",
//     "events": [ { "id": "DC01|Microsoft-Windows-DNSServer/Analytical|1234|639...",
//                   "time": "2026-12-01T18:10:05.1234567Z",
//                   "client": "192.0.2.54", "qname": "www.mynet.com.", "qtype": 1,
//                   "rcode": 0, "zone": "..Cache", "packet": "0004818000..." } ] }
// `rcode`, `zone` and `packet` (the DNS response in hex) are optional; they
// give the row its status (answered / blocked / nxdomain / error / local).
// Response:
//   { "data": { "received": n, "inserted": n, "duplicates": n, "rejected": n,
//               "skipped": n } }
//
// Re-sending a batch is safe: `id` is stored with a UNIQUE constraint and
// duplicates are skipped. Malformed events are counted as `rejected` and
// skipped so one bad record cannot block the pipeline.

use std::net::IpAddr;

use axum::http::{HeaderMap, StatusCode};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use nimbus_core::database::client_queries::{answer_status, NewClientQuery};

/// Environment variable holding the ingest key.
pub const INGEST_KEY_ENV: &str = "NIMBUS_INGEST_KEY";
/// Minimum accepted key length; shorter keys disable the endpoint.
pub const MIN_KEY_LEN: usize = 32;
/// Maximum events accepted in one request.
pub const MAX_EVENTS_PER_BATCH: usize = 5000;

const MAX_EVENT_ID_LEN: usize = 200;
const MAX_SOURCE_LEN: usize = 64;
const MAX_DOMAIN_LEN: usize = 253;
/// Longer packets are ignored for status (status falls back to rcode/zone).
const MAX_PACKET_HEX_LEN: usize = 8192;
/// Events stamped further in the future than this are rejected (clock skew).
const MAX_FUTURE_SKEW_SECS: i64 = 86_400;

#[derive(Debug, Deserialize)]
pub struct IngestBatch {
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub events: Vec<IngestEvent>,
}

#[derive(Debug, Deserialize)]
pub struct IngestEvent {
    pub id: String,
    pub time: String,
    pub client: String,
    pub qname: String,
    pub qtype: u16,
    #[serde(default)]
    pub rcode: Option<u16>,
    #[serde(default)]
    pub zone: Option<String>,
    #[serde(default)]
    pub packet: Option<String>,
}

/// Read the ingest key from the environment. Returns None (endpoint disabled)
/// when unset or too short.
pub fn key_from_env() -> Option<String> {
    let key = std::env::var(INGEST_KEY_ENV).ok()?.trim().to_string();
    if key.is_empty() {
        return None;
    }
    if key.len() < MIN_KEY_LEN {
        tracing::error!(
            "{} is shorter than {} characters; client query ingest is disabled",
            INGEST_KEY_ENV,
            MIN_KEY_LEN
        );
        return None;
    }
    tracing::info!("Client query ingest enabled (POST /api/ingest/client-queries)");
    Some(key)
}

/// Check the `Authorization: Bearer <key>` header against the configured key.
/// The comparison is constant-time over SHA-256 digests.
pub fn check_key(headers: &HeaderMap, configured: Option<&str>) -> Result<(), (StatusCode, &'static str)> {
    let Some(expected) = configured else {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "Client query ingest is disabled (NIMBUS_INGEST_KEY is not set)",
        ));
    };
    let presented = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .unwrap_or("");
    if presented.is_empty() {
        return Err((StatusCode::UNAUTHORIZED, "Missing ingest key"));
    }
    let a = Sha256::digest(presented.as_bytes());
    let b = Sha256::digest(expected.as_bytes());
    let diff = a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    if diff != 0 {
        return Err((StatusCode::UNAUTHORIZED, "Invalid ingest key"));
    }
    Ok(())
}

/// Normalise the batch-level source name.
pub fn clean_source(source: Option<&str>) -> Option<String> {
    let s = source?.trim();
    if s.is_empty() || s.len() > MAX_SOURCE_LEN || s.chars().any(char::is_control) {
        return None;
    }
    Some(s.to_string())
}

/// Validate and normalise one event. `now` is the current Unix time.
pub fn validate_event(e: &IngestEvent, source: Option<&str>, now: i64) -> Result<NewClientQuery, &'static str> {
    let id = e.id.trim();
    if id.is_empty() || id.len() > MAX_EVENT_ID_LEN || id.chars().any(char::is_control) {
        return Err("invalid id");
    }

    let timestamp = chrono::DateTime::parse_from_rfc3339(e.time.trim())
        .map_err(|_| "invalid time")?
        .timestamp();
    if timestamp <= 0 || timestamp > now + MAX_FUTURE_SKEW_SECS {
        return Err("time out of range");
    }

    let client = parse_client(&e.client).ok_or("invalid client")?;

    let qname = e.qname.trim();
    let domain = if qname == "." {
        ".".to_string()
    } else {
        qname.trim_end_matches('.').to_ascii_lowercase()
    };
    if domain.is_empty()
        || domain.len() > MAX_DOMAIN_LEN
        || domain.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("invalid qname");
    }

    Ok(NewClientQuery {
        event_key: id.to_string(),
        timestamp,
        client,
        domain,
        query_type: i32::from(e.qtype),
        source: source.map(str::to_string),
        status: answer_status(
            e.rcode,
            e.zone.as_deref(),
            e.packet.as_deref().filter(|p| p.len() <= MAX_PACKET_HEX_LEN),
        )
        .map(str::to_string),
    })
}

/// True when the query came from the DNS server machine itself (`::1`,
/// `127.x`), e.g. an agent on the domain controller. Such queries say nothing
/// about real clients, so ingest drops them.
pub fn is_own_query(client: &str) -> bool {
    client.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Parse a client address. Accepts a bare IP, and tolerates an `ip:port` or
/// `[v6]:port` form. IPv4-mapped IPv6 is reported as IPv4.
fn parse_client(raw: &str) -> Option<String> {
    let raw = raw.trim();
    let ip = raw
        .parse::<IpAddr>()
        .ok()
        .or_else(|| raw.parse::<std::net::SocketAddr>().ok().map(|s| s.ip()))?;
    Some(ip.to_canonical().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "0123456789abcdef0123456789abcdef";
    /// One hour after the fixture events (2026-12-01T18:10:05Z = 1_796_148_605).
    const NOW: i64 = 1_796_152_205;

    fn ev(id: &str, client: &str, qname: &str) -> IngestEvent {
        IngestEvent {
            id: id.into(),
            time: "2026-12-01T18:10:05.1234567Z".into(),
            client: client.into(),
            qname: qname.into(),
            qtype: 1,
            rcode: None,
            zone: None,
            packet: None,
        }
    }

    fn headers(auth: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        if let Some(a) = auth {
            h.insert(axum::http::header::AUTHORIZATION, a.parse().unwrap());
        }
        h
    }

    #[test]
    fn valid_key_is_accepted() {
        assert!(check_key(&headers(Some(format!("Bearer {KEY}").as_str())), Some(KEY)).is_ok());
    }

    #[test]
    fn wrong_or_missing_key_is_rejected() {
        let wrong = check_key(&headers(Some("Bearer not-the-key-not-the-key-not-the-key")), Some(KEY));
        assert_eq!(wrong.unwrap_err().0, StatusCode::UNAUTHORIZED);
        assert_eq!(check_key(&headers(None), Some(KEY)).unwrap_err().0, StatusCode::UNAUTHORIZED);
        // Prefix of the right key is still wrong
        let prefix = check_key(&headers(Some(format!("Bearer {}", &KEY[..31]).as_str())), Some(KEY));
        assert_eq!(prefix.unwrap_err().0, StatusCode::UNAUTHORIZED);
        // Session-style header is not an ingest key
        let mut h = HeaderMap::new();
        h.insert("X-API-Key", KEY.parse().unwrap());
        assert_eq!(check_key(&h, Some(KEY)).unwrap_err().0, StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn unconfigured_key_disables_endpoint() {
        let r = check_key(&headers(Some(format!("Bearer {KEY}").as_str())), None);
        assert_eq!(r.unwrap_err().0, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn event_is_normalised() {
        let q = validate_event(&ev(" DC01|1 ", "192.0.2.54", "WWW.MyNet.com."), Some("DC01"), NOW).unwrap();
        assert_eq!(q.event_key, "DC01|1");
        assert_eq!(q.client, "192.0.2.54");
        assert_eq!(q.domain, "www.mynet.com");
        assert_eq!(q.query_type, 1);
        assert_eq!(q.source.as_deref(), Some("DC01"));
        // Time comes from the event, not from the server clock
        assert_eq!(q.timestamp, 1_796_148_605);
    }

    #[test]
    fn status_comes_from_the_answer() {
        let mut e = ev("k", "192.0.2.54", "doubleclick.net.");
        assert_eq!(validate_event(&e, None, NOW).unwrap().status, None, "old collector: unknown");
        e.rcode = Some(0);
        e.zone = Some("..Cache".into());
        e.packet = Some("0004818000010001000000000B646F75626C65636C69636B036E65740000010001C00C0001000100000002000400000000".into());
        assert_eq!(validate_event(&e, None, NOW).unwrap().status.as_deref(), Some("blocked"));
        e.packet = Some("0".repeat(MAX_PACKET_HEX_LEN + 2));
        assert_eq!(validate_event(&e, None, NOW).unwrap().status.as_deref(), Some("answered"));
        e.rcode = Some(3);
        assert_eq!(validate_event(&e, None, NOW).unwrap().status.as_deref(), Some("nxdomain"));
    }

    #[test]
    fn client_forms() {
        assert_eq!(parse_client("::ffff:192.0.2.54").as_deref(), Some("192.0.2.54"));
        assert_eq!(parse_client("192.0.2.54:53211").as_deref(), Some("192.0.2.54"));
        assert_eq!(parse_client("[fe80::1]:53").as_deref(), Some("fe80::1"));
        assert_eq!(parse_client("2001:db8::5").as_deref(), Some("2001:db8::5"));
        assert!(parse_client("not-an-ip").is_none());
    }

    #[test]
    fn own_queries_are_detected() {
        assert!(is_own_query("::1"));
        assert!(is_own_query("127.0.0.1"));
        assert!(is_own_query(&parse_client("::ffff:127.0.0.1").unwrap()));
        assert!(!is_own_query("192.0.2.54"));
        assert!(!is_own_query("fe80::1"));
    }

    #[test]
    fn invalid_events_are_rejected() {
        assert!(validate_event(&ev("", "10.0.0.1", "a.com"), None, NOW).is_err());
        assert!(validate_event(&ev("k", "nope", "a.com"), None, NOW).is_err());
        assert!(validate_event(&ev("k", "10.0.0.1", ""), None, NOW).is_err());
        assert!(validate_event(&ev("k", "10.0.0.1", "bad name.com"), None, NOW).is_err());
        let mut bad_time = ev("k", "10.0.0.1", "a.com");
        bad_time.time = "yesterday".into();
        assert!(validate_event(&bad_time, None, NOW).is_err());
        let mut future = ev("k", "10.0.0.1", "a.com");
        future.time = "2099-01-01T00:00:00Z".into();
        assert!(validate_event(&future, None, NOW).is_err());
    }

    #[test]
    fn root_query_is_kept() {
        assert_eq!(validate_event(&ev("k", "10.0.0.1", "."), None, NOW).unwrap().domain, ".");
    }

    #[test]
    fn source_is_cleaned() {
        assert_eq!(clean_source(Some(" DC01 ")).as_deref(), Some("DC01"));
        assert!(clean_source(Some("")).is_none());
        assert!(clean_source(Some("x".repeat(65).as_str())).is_none());
        assert!(clean_source(None).is_none());
    }
}
