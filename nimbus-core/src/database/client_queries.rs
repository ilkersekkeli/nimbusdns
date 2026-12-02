// =============================================================================
// Client queries imported from an upstream resolver
// =============================================================================
// When clients use another DNS server (e.g. Windows AD DNS) that forwards to
// NimbusDNS, the native query log only ever sees that server's address. A
// collector on the resolver reads its own logs (who asked what, when) and
// posts them here. These rows are kept apart from `queries` on purpose:
//   - they carry no NimbusDNS verdict (blocked/cached/forwarded) — matching
//     them to native queries by domain + time would be guesswork, and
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
}

/// Filters for listing client queries.
#[derive(Debug, Default, Clone)]
pub struct ClientQueryFilter {
    /// A full IP matches exactly; anything else is a prefix match ("192.0.2.").
    pub client: Option<String>,
    /// Substring match on the domain.
    pub domain: Option<String>,
    pub query_type: Option<i32>,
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
                     (event_key, timestamp, client, domain, query_type, source, received_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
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
                "SELECT id, timestamp, client, domain, query_type, source FROM client_queries {} \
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
                "SELECT client, COUNT(*) AS cnt FROM client_queries \
                 WHERE timestamp >= ?1 GROUP BY client ORDER BY cnt DESC, client ASC LIMIT ?2",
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
        }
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
