// =============================================================================
// Client queries imported from an upstream resolver
// =============================================================================
// When clients use another DNS server (e.g. Windows AD DNS) that forwards to
// NimbusDNS, the native query log only ever sees that server's address. A
// collector on the resolver reads its own logs (who asked what, when) and
// posts them here. These rows are kept apart from `queries` on purpose:
//   - they are never matched to native queries by domain + time (guesswork);
//     their status comes only from the answer the resolver itself gave the
//     client (see `answer_status`), and
//   - they must not change the native statistics or blocking behaviour.

use std::net::IpAddr;

use rusqlite::params;
use serde::Serialize;
use tracing::{debug, info};

use super::{DatabaseError, QueryDb};

/// A client query ready to be stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewClientQuery {
    /// Stable identifier of the source event (dedup key).
    pub event_key: String,
    /// When the resolver answered, Unix seconds (taken from the source event).
    pub timestamp: i64,
    /// Client IP address (canonical text form).
    pub client: String,
    /// Queried name, lower-case, without the trailing dot.
    pub domain: String,
    /// DNS query type (1 = A, 28 = AAAA, ...).
    pub query_type: i32,
    /// Name of the resolver that answered (e.g. the DC host name).
    pub source: Option<String>,
    /// Status of the resolver's answer (see `answer_status`); None if unknown.
    pub status: Option<String>,
}

/// A stored client query, as returned to the API.
#[derive(Debug, Clone, Serialize)]
pub struct ClientQueryEntry {
    pub id: i64,
    pub timestamp: i64,
    pub client: String,
    pub domain: String,
    pub query_type: i32,
    pub source: Option<String>,
    pub status: Option<String>,
}

/// Answer statuses stored in `client_queries.status`.
pub const STATUS_ANSWERED: &str = "answered";
pub const STATUS_BLOCKED: &str = "blocked";
pub const STATUS_NXDOMAIN: &str = "nxdomain";
pub const STATUS_ERROR: &str = "error";
pub const STATUS_LOCAL: &str = "local";
pub const STATUSES: [&str; 5] = [STATUS_ANSWERED, STATUS_BLOCKED, STATUS_NXDOMAIN, STATUS_ERROR, STATUS_LOCAL];

/// Classify the answer a resolver gave its client, from that answer alone:
/// - `rcode` 3 → nxdomain; any other non-zero rcode → error
/// - every A/AAAA record in the answer is 0.0.0.0 / :: → blocked (what
///   NimbusDNS returns for a blocked name in NULL mode, passed on by the DC)
/// - answered from one of the resolver's own zones (`zone` not "..Cache") → local
/// - otherwise → answered
///
/// `packet_hex` is the DNS response in hex (Windows `PacketData`). Returns
/// None when the rcode is unknown (older collectors).
pub fn answer_status(rcode: Option<u16>, zone: Option<&str>, packet_hex: Option<&str>) -> Option<&'static str> {
    match rcode? {
        0 => {}
        3 => return Some(STATUS_NXDOMAIN),
        _ => return Some(STATUS_ERROR),
    }
    if packet_hex.and_then(decode_hex).and_then(|p| null_address_answer(&p)) == Some(true) {
        return Some(STATUS_BLOCKED);
    }
    match zone.map(str::trim) {
        Some(z) if !z.is_empty() && !z.starts_with("..") => Some(STATUS_LOCAL),
        _ => Some(STATUS_ANSWERED),
    }
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    let (pairs, rest) = s.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}

/// Offset just past a (possibly compressed) DNS name starting at `pos`.
fn skip_name(p: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *p.get(pos)? as usize;
        match len & 0xC0 {
            0xC0 => return Some(pos + 2),
            0 if len == 0 => return Some(pos + 1),
            0 => pos += 1 + len,
            _ => return None,
        }
    }
}

fn read_u16(p: &[u8], pos: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*p.get(pos)?, *p.get(pos + 1)?]))
}

/// Some(true) if the answer section has A/AAAA records and all of them are
/// the unspecified address; Some(false) if any is a real address; None if
/// there are none or the packet cannot be parsed.
fn null_address_answer(p: &[u8]) -> Option<bool> {
    let qdcount = read_u16(p, 4)?;
    let ancount = read_u16(p, 6)?;
    let mut pos = 12;
    for _ in 0..qdcount {
        pos = skip_name(p, pos)? + 4;
    }
    let mut seen = false;
    for _ in 0..ancount {
        pos = skip_name(p, pos)?;
        let rtype = read_u16(p, pos)?;
        let rdlen = read_u16(p, pos + 8)? as usize;
        let rdata = p.get(pos + 10..pos + 10 + rdlen)?;
        pos += 10 + rdlen;
        if (rtype == 1 && rdlen == 4) || (rtype == 28 && rdlen == 16) {
            if rdata.iter().any(|&b| b != 0) {
                return Some(false);
            }
            seen = true;
        }
    }
    seen.then_some(true)
}

/// Filters for listing client queries.
#[derive(Debug, Default, Clone)]
pub struct ClientQueryFilter {
    /// A full IP matches exactly; anything else is a prefix match ("192.0.2.").
    pub client: Option<String>,
    /// Substring match on the domain.
    pub domain: Option<String>,
    pub query_type: Option<i32>,
    /// One of `STATUSES`; anything else is ignored.
    pub status: Option<String>,
    pub from: Option<i64>,
    pub until: Option<i64>,
    pub limit: i64,
    pub offset: i64,
}

/// Escape `%`, `_` and `\` for a LIKE pattern used with `ESCAPE '\'`.
/// `_` is common in DNS names (`_ldap._tcp`), so it must match literally.
fn escape_like(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

impl QueryDb {
    /// Insert client queries in one transaction. Rows whose `event_key` is
    /// already stored are skipped, so a re-sent batch never creates duplicates.
    /// Returns the number of rows actually inserted.
    pub fn insert_client_queries(&self, rows: &[NewClientQuery]) -> Result<usize, DatabaseError> {
        if rows.is_empty() {
            return Ok(0);
        }
        let now = chrono::Utc::now().timestamp();
        self.conn.with_conn(|conn| {
            let txn = conn.transaction()?;
            let mut inserted = 0usize;
            {
                let mut stmt = txn.prepare(
                    "INSERT OR IGNORE INTO client_queries
                     (event_key, timestamp, client, domain, query_type, source, received_at, status)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                )?;
                for r in rows {
                    inserted += stmt.execute(params![
                        r.event_key,
                        r.timestamp,
                        r.client,
                        r.domain,
                        r.query_type,
                        r.source,
                        now,
                        r.status,
                    ])?;
                }
            }
            txn.commit()?;
            Ok(inserted)
        })
    }

    /// List client queries, newest first. Returns (entries, total matching).
    pub fn get_client_queries(
        &self,
        filter: &ClientQueryFilter,
    ) -> Result<(Vec<ClientQueryEntry>, i64), DatabaseError> {
        let mut conditions: Vec<String> = Vec::new();
        let mut values: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();

        if let Some(client) = filter.client.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            if let Ok(ip) = client.parse::<IpAddr>() {
                conditions.push(format!("client = ?{}", values.len() + 1));
                values.push(Box::new(ip.to_canonical().to_string()));
            } else {
                conditions.push(format!("client LIKE ?{} ESCAPE '\\'", values.len() + 1));
                values.push(Box::new(format!("{}%", escape_like(client))));
            }
        }
        if let Some(domain) = filter.domain.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let domain = domain.trim_end_matches('.').to_ascii_lowercase();
            conditions.push(format!("domain LIKE ?{} ESCAPE '\\'", values.len() + 1));
            values.push(Box::new(format!("%{}%", escape_like(&domain))));
        }
        if let Some(t) = filter.query_type {
            conditions.push(format!("query_type = ?{}", values.len() + 1));
            values.push(Box::new(t));
        }
        if let Some(s) = filter.status.as_deref().and_then(|s| STATUSES.iter().find(|k| **k == s)) {
            conditions.push(format!("status = ?{}", values.len() + 1));
            values.push(Box::new(*s));
        }
        if let Some(from) = filter.from {
            conditions.push(format!("timestamp >= ?{}", values.len() + 1));
            values.push(Box::new(from));
        }
        if let Some(until) = filter.until {
            conditions.push(format!("timestamp <= ?{}", values.len() + 1));
            values.push(Box::new(until));
        }

        let where_clause = if conditions.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", conditions.join(" AND "))
        };

        self.conn.with_conn(|conn| {
            let refs: Vec<&dyn rusqlite::types::ToSql> = values.iter().map(|v| v.as_ref()).collect();
            let total: i64 = conn.query_row(
                &format!("SELECT COUNT(*) FROM client_queries {where_clause}"),
                refs.as_slice(),
                |row| row.get(0),
            )?;

            let sql = format!(
                "SELECT id, timestamp, client, domain, query_type, source, status FROM client_queries {} \
                 ORDER BY timestamp DESC, id DESC LIMIT ?{} OFFSET ?{}",
                where_clause,
                values.len() + 1,
                values.len() + 2,
            );
            let mut stmt = conn.prepare(&sql)?;
            let mut all = refs.clone();
            all.push(&filter.limit);
            all.push(&filter.offset);
            let rows = stmt.query_map(all.as_slice(), |row| {
                Ok(ClientQueryEntry {
                    id: row.get(0)?,
                    timestamp: row.get(1)?,
                    client: row.get(2)?,
                    domain: row.get(3)?,
                    query_type: row.get(4)?,
                    source: row.get(5)?,
                    status: row.get(6)?,
                })
            })?;
            let mut entries = Vec::new();
            for row in rows {
                entries.push(row?);
            }
            Ok((entries, total))
        })
    }

    /// Most active clients since `since` (Unix seconds), by query count.
    pub fn get_top_client_query_clients(
        &self,
        since: i64,
        limit: usize,
    ) -> Result<Vec<super::queries::CountedItem>, DatabaseError> {
        self.conn.with_conn(|conn| {
            let mut stmt = conn.prepare(
                // `+client` keeps SQLite on the timestamp index; grouping via
                // the client index would read every stored row.
                "SELECT client, COUNT(*) AS cnt FROM client_queries \
                 WHERE timestamp >= ?1 GROUP BY +client ORDER BY cnt DESC, client ASC LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![since, limit as i64], |row| {
                Ok(super::queries::CountedItem { name: row.get(0)?, count: row.get(1)? })
            })?;
            let mut result = Vec::new();
            for row in rows {
                result.push(row?);
            }
            Ok(result)
        })
    }

    /// Delete client queries older than `max_age_secs`. Returns rows deleted.
    pub fn delete_old_client_queries(&self, max_age_secs: i64) -> Result<i64, DatabaseError> {
        let cutoff = chrono::Utc::now().timestamp() - max_age_secs;
        self.conn.with_conn(|conn| {
            let count = conn.execute("DELETE FROM client_queries WHERE timestamp < ?1", params![cutoff])?;
            if count > 0 {
                info!("Deleted {} old client queries (cutoff: {})", count, cutoff);
            } else {
                debug!("No client queries older than cutoff {} to delete", cutoff);
            }
            Ok(count as i64)
        })
    }

    /// Delete queries the DNS server made to itself (loopback client), stored
    /// before ingest started dropping them. Returns rows deleted.
    pub fn delete_loopback_client_queries(&self) -> Result<i64, DatabaseError> {
        self.conn.with_conn(|conn| {
            let count = conn.execute(
                "DELETE FROM client_queries WHERE client = '::1' OR client LIKE '127.%'",
                [],
            )?;
            if count > 0 {
                info!("Deleted {} loopback client queries", count);
            }
            Ok(count as i64)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_db() -> QueryDb {
        QueryDb::open(std::path::Path::new(":memory:"), 1000).unwrap()
    }

    fn row(key: &str, ts: i64, client: &str, domain: &str) -> NewClientQuery {
        NewClientQuery {
            event_key: key.to_string(),
            timestamp: ts,
            client: client.to_string(),
            domain: domain.to_string(),
            query_type: 1,
            source: Some("DC01".to_string()),
            status: None,
        }
    }

    // Real Event 257 PacketData captured on a Windows Server DNS forwarding
    // to NimbusDNS (blocking mode NULL).
    const BLOCKED_A: &str = "0004818000010001000000000B646F75626C65636C69636B036E65740000010001C00C0001000100000002000400000000";
    const BLOCKED_AAAA: &str = "0005818000010001000000000B646F75626C65636C69636B036E657400001C0001C00C001C000100000002001000000000000000000000000000000000";
    const REAL_A: &str = "BD9B81800001000100000000066576656E747303676665066E766964696103636F6D0000010001C00C0001000100000258000412C6E931";
    const CNAME_THEN_A: &str = "5F5781800001000300000000156578616D706C652D63646E2D686F73742D6E616D650A6578616D706C6563646E03636F6D0000010001C00C00050001000002EE002A0D77696C64636172642D647361310A6578616D706C6563646E03636F6D07656467656B6579036E657400C0420005000100002FDD001805653239303304647363620A616B616D616965646765C067C078000100010000001400040214189A";
    const REAL_AAAA: &str = "63578180000100020000000005653239303304647363620A616B616D616965646765036E657400001C0001C00C001C00010000001400102A0103584040008C0000000000000B57C00C001C00010000001400102A010358404000830000000000000B57";

    #[test]
    fn status_from_real_answers() {
        assert_eq!(answer_status(Some(0), Some("..Cache"), Some(BLOCKED_A)), Some(STATUS_BLOCKED));
        assert_eq!(answer_status(Some(0), Some("..Cache"), Some(BLOCKED_AAAA)), Some(STATUS_BLOCKED));
        assert_eq!(answer_status(Some(0), Some("..Cache"), Some(REAL_A)), Some(STATUS_ANSWERED));
        assert_eq!(answer_status(Some(0), Some("..Cache"), Some(CNAME_THEN_A)), Some(STATUS_ANSWERED));
        assert_eq!(answer_status(Some(0), Some("..Cache"), Some(REAL_AAAA)), Some(STATUS_ANSWERED));
        assert_eq!(answer_status(Some(3), Some("CORP.LOCAL"), None), Some(STATUS_NXDOMAIN));
        assert_eq!(answer_status(Some(2), None, None), Some(STATUS_ERROR));
        assert_eq!(answer_status(Some(0), Some("CORP.LOCAL"), None), Some(STATUS_LOCAL));
        // Old collector, unknown status; broken packet falls back safely
        assert_eq!(answer_status(None, Some("..Cache"), Some(BLOCKED_A)), None);
        assert_eq!(answer_status(Some(0), Some("..Cache"), Some("0xZZ")), Some(STATUS_ANSWERED));
        assert_eq!(answer_status(Some(0), None, Some("00048180")), Some(STATUS_ANSWERED));
    }

    #[test]
    fn status_is_stored_and_filterable() {
        let db = test_db();
        let mut blocked = row("b", 2, "10.0.0.1", "doubleclick.net");
        blocked.status = Some(STATUS_BLOCKED.into());
        db.insert_client_queries(&[blocked, row("a", 1, "10.0.0.2", "a.com")]).unwrap();
        let (e, total) = db
            .get_client_queries(&ClientQueryFilter { status: Some("blocked".into()), limit: 10, ..Default::default() })
            .unwrap();
        assert_eq!(total, 1);
        assert_eq!(e[0].status.as_deref(), Some(STATUS_BLOCKED));
        // Unknown status values are ignored, not an error
        let (_, total) = db
            .get_client_queries(&ClientQueryFilter { status: Some("x' OR 1=1".into()), limit: 10, ..Default::default() })
            .unwrap();
        assert_eq!(total, 2);
    }

    fn all(db: &QueryDb) -> (Vec<ClientQueryEntry>, i64) {
        db.get_client_queries(&ClientQueryFilter { limit: 100, ..Default::default() }).unwrap()
    }

    #[test]
    fn two_devices_same_domain_are_two_rows() {
        let db = test_db();
        let n = db
            .insert_client_queries(&[
                row("dc01|1", 1000, "192.0.2.54", "www.mynet.com"),
                row("dc01|2", 1001, "192.0.2.61", "www.mynet.com"),
            ])
            .unwrap();
        assert_eq!(n, 2);
        let (entries, total) = all(&db);
        assert_eq!(total, 2);
        let mut clients: Vec<_> = entries.iter().map(|e| e.client.as_str()).collect();
        clients.sort_unstable();
        assert_eq!(clients, ["192.0.2.54", "192.0.2.61"]);
    }

    #[test]
    fn resent_batch_is_not_duplicated() {
        let db = test_db();
        let batch = [row("dc01|1", 1000, "192.0.2.54", "a.com"), row("dc01|2", 1001, "192.0.2.54", "b.com")];
        assert_eq!(db.insert_client_queries(&batch).unwrap(), 2);
        // Collector restarted before saving its bookmark: same batch again,
        // plus one new event.
        let again = [batch[0].clone(), batch[1].clone(), row("dc01|3", 1002, "192.0.2.54", "c.com")];
        assert_eq!(db.insert_client_queries(&again).unwrap(), 1);
        assert_eq!(all(&db).1, 3);
    }

    #[test]
    fn same_client_same_domain_distinct_events_are_kept() {
        // A cache-answered repeat is a separate event with its own key.
        let db = test_db();
        let n = db
            .insert_client_queries(&[
                row("dc01|10", 2000, "192.0.2.54", "www.mynet.com"),
                row("dc01|11", 2000, "192.0.2.54", "www.mynet.com"),
            ])
            .unwrap();
        assert_eq!(n, 2);
    }

    #[test]
    fn filter_by_exact_ip_and_prefix() {
        let db = test_db();
        db.insert_client_queries(&[
            row("k1", 1, "192.0.2.5", "a.com"),
            row("k2", 2, "192.0.2.54", "a.com"),
            row("k3", 3, "10.19.0.1", "a.com"),
        ])
        .unwrap();
        let exact = db
            .get_client_queries(&ClientQueryFilter { client: Some("192.0.2.5".into()), limit: 10, ..Default::default() })
            .unwrap();
        assert_eq!(exact.1, 1, "a full IP must not match 192.0.2.54");
        let prefix = db
            .get_client_queries(&ClientQueryFilter { client: Some("192.0.".into()), limit: 10, ..Default::default() })
            .unwrap();
        assert_eq!(prefix.1, 2);
    }

    #[test]
    fn filter_by_domain_substring_and_literal_underscore() {
        let db = test_db();
        db.insert_client_queries(&[
            row("k1", 1, "10.0.0.1", "www.mynet.com"),
            row("k2", 2, "10.0.0.1", "_ldap._tcp.corp.local"),
            row("k3", 3, "10.0.0.1", "xldapxtcp.corp.local"),
        ])
        .unwrap();
        let f = |d: &str| {
            db.get_client_queries(&ClientQueryFilter { domain: Some(d.into()), limit: 10, ..Default::default() })
                .unwrap()
                .1
        };
        assert_eq!(f("MYNET"), 1, "domain filter is case-insensitive");
        assert_eq!(f("www.mynet.com."), 1, "trailing dot is ignored");
        assert_eq!(f("_ldap._tcp"), 1, "underscore must match literally");
    }

    #[test]
    fn newest_first_and_pagination() {
        let db = test_db();
        let rows: Vec<_> = (0..5).map(|i| row(&format!("k{i}"), 100 + i, "10.0.0.1", "a.com")).collect();
        db.insert_client_queries(&rows).unwrap();
        let (page, total) = db
            .get_client_queries(&ClientQueryFilter { limit: 2, offset: 1, ..Default::default() })
            .unwrap();
        assert_eq!(total, 5);
        assert_eq!(page.iter().map(|e| e.timestamp).collect::<Vec<_>>(), [103, 102]);
    }

    #[test]
    fn top_clients_counts_recent_rows_only() {
        let db = test_db();
        db.insert_client_queries(&[
            row("k1", 1000, "10.0.0.5", "a.com"),
            row("k2", 1001, "10.0.0.5", "b.com"),
            row("k3", 1002, "10.0.0.9", "a.com"),
            row("k4", 10, "10.0.0.7", "old.com"),
        ])
        .unwrap();
        let top = db.get_top_client_query_clients(500, 10).unwrap();
        assert_eq!(top.len(), 2, "rows before `since` are ignored");
        assert_eq!((top[0].name.as_str(), top[0].count), ("10.0.0.5", 2));
        assert_eq!((top[1].name.as_str(), top[1].count), ("10.0.0.9", 1));
        assert_eq!(db.get_top_client_query_clients(500, 1).unwrap().len(), 1, "limit applies");
    }

    #[test]
    fn retention_deletes_only_old_rows() {
        let db = test_db();
        let now = chrono::Utc::now().timestamp();
        db.insert_client_queries(&[row("new", now, "10.0.0.1", "a.com"), row("old", now - 100_000, "10.0.0.1", "b.com")])
            .unwrap();
        assert_eq!(db.delete_old_client_queries(3600).unwrap(), 1);
        assert_eq!(all(&db).1, 1);
    }

    #[test]
    fn loopback_rows_are_deleted() {
        let db = test_db();
        db.insert_client_queries(&[
            row("a", 1, "::1", "1.1.18.10.in-addr.arpa"),
            row("b", 1, "127.0.0.1", "x.com"),
            row("c", 1, "10.0.0.1", "a.com"),
        ])
        .unwrap();
        assert_eq!(db.delete_loopback_client_queries().unwrap(), 2);
        assert_eq!(all(&db).1, 1);
    }

    #[test]
    fn native_query_log_is_untouched() {
        let db = test_db();
        db.insert_client_queries(&[row("k1", 1, "10.0.0.1", "a.com")]).unwrap();
        assert_eq!(db.get_stats().unwrap().total, 0, "client queries must not count as native queries");
    }

    #[test]
    fn escape_like_escapes_wildcards() {
        assert_eq!(escape_like("a_b%c\\d"), "a\\_b\\%c\\\\d");
    }
}
