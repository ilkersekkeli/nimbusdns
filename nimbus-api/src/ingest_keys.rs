// =============================================================================
// Ingest key management, pairing codes and ingest rate limit
// =============================================================================
// The collector key comes from NIMBUS_INGEST_KEY when set (operator-managed),
// otherwise NimbusDNS creates one on first use and keeps it in the data
// directory (`ingest.key`, mode 0600). The key itself is never shown in the
// panel: an admin creates a single-use pairing code (10 minutes) that the
// collector installer exchanges for the key over HTTPS with a pinned
// certificate. Codes are 122-bit random values, so guessing is not feasible.

use std::path::PathBuf;
use std::sync::Arc;

use parking_lot::{Mutex, RwLock};

/// Name of the key file in the data directory.
pub const KEY_FILE_NAME: &str = "ingest.key";
/// Pairing code lifetime.
pub const PAIRING_TTL_SECS: i64 = 600;
/// At most this many unexpired pairing codes at a time.
const MAX_ACTIVE_CODES: usize = 5;
/// Ingest rate limit: events accepted per minute (≈2000 queries/s sustained).
/// Over the limit the collector gets 429, keeps its bookmark and retries.
pub const MAX_EVENTS_PER_MINUTE: u64 = 120_000;

pub struct IngestKeys {
    key: RwLock<Option<Arc<str>>>,
    from_env: bool,
    file: Option<PathBuf>,
    codes: Mutex<Vec<(String, i64)>>,
    rate: Mutex<(i64, u64)>,
}

/// 64 hex characters from two random UUIDv4 (244 random bits).
fn random_hex64() -> String {
    format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple())
}

impl IngestKeys {
    /// `env_key`: a valid NIMBUS_INGEST_KEY (wins over the file).
    /// `file`: where a generated key is stored; an existing valid file is loaded.
    pub fn load(env_key: Option<String>, file: Option<PathBuf>) -> Self {
        let from_env = env_key.is_some();
        let key = env_key.or_else(|| {
            let path = file.as_ref()?;
            let k = std::fs::read_to_string(path).ok()?.trim().to_string();
            if k.len() >= super::ingest::MIN_KEY_LEN {
                tracing::info!("Client query ingest key loaded from {}", path.display());
                Some(k)
            } else {
                None
            }
        });
        Self {
            key: RwLock::new(key.map(Arc::from)),
            from_env,
            file,
            codes: Mutex::new(Vec::new()),
            rate: Mutex::new((0, 0)),
        }
    }

    /// The current key, if ingest is enabled.
    pub fn current(&self) -> Option<Arc<str>> {
        self.key.read().clone()
    }

    /// True when the key comes from NIMBUS_INGEST_KEY (cannot be rotated here).
    pub fn is_from_env(&self) -> bool {
        self.from_env
    }

    /// Return the key, creating and persisting one if none exists yet.
    pub fn ensure(&self) -> Result<Arc<str>, String> {
        if let Some(k) = self.current() {
            return Ok(k);
        }
        self.replace_key()
    }

    /// Replace the key. Old collectors stop working until paired again.
    pub fn rotate(&self) -> Result<Arc<str>, String> {
        if self.from_env {
            return Err("The key is set with NIMBUS_INGEST_KEY; change it there".into());
        }
        let key = self.replace_key()?;
        self.codes.lock().clear();
        Ok(key)
    }

    fn replace_key(&self) -> Result<Arc<str>, String> {
        let key = random_hex64();
        if let Some(path) = &self.file {
            write_private(path, &key)?;
        }
        let key: Arc<str> = Arc::from(key);
        *self.key.write() = Some(key.clone());
        tracing::info!("Client query ingest key created");
        Ok(key)
    }

    /// Create a single-use pairing code valid for PAIRING_TTL_SECS.
    pub fn new_pairing_code(&self, now: i64) -> (String, i64) {
        let code = uuid::Uuid::new_v4().simple().to_string();
        let expires = now + PAIRING_TTL_SECS;
        let mut codes = self.codes.lock();
        codes.retain(|(_, exp)| *exp > now);
        if codes.len() >= MAX_ACTIVE_CODES {
            codes.remove(0);
        }
        codes.push((code.clone(), expires));
        (code, expires)
    }

    /// Exchange a pairing code for the key. The code is consumed.
    pub fn redeem(&self, code: &str, now: i64) -> Option<Arc<str>> {
        let code = code.trim();
        let mut codes = self.codes.lock();
        codes.retain(|(_, exp)| *exp > now);
        let pos = codes.iter().position(|(c, _)| constant_time_eq(c.as_bytes(), code.as_bytes()))?;
        codes.remove(pos);
        drop(codes);
        self.current()
    }

    /// Account `n` events against the per-minute limit.
    pub fn allow_events(&self, n: u64, now: i64) -> bool {
        let minute = now / 60;
        let mut rate = self.rate.lock();
        if rate.0 != minute {
            *rate = (minute, 0);
        }
        if rate.1 + n > MAX_EVENTS_PER_MINUTE {
            return false;
        }
        rate.1 += n;
        true
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Write a secret file readable only by the owner (atomic replace).
fn write_private(path: &std::path::Path, contents: &str) -> Result<(), String> {
    use std::io::Write;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {}", dir.display(), e))?;
    }
    let tmp = path.with_extension("tmp");
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp).map_err(|e| format!("{}: {}", tmp.display(), e))?;
    f.write_all(contents.as_bytes()).map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
    drop(f);
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {}", path.display(), e))
}

/// Host part of a Host header ("10.0.0.5:8443" -> "10.0.0.5", "[fe80::1]:8443" -> "fe80::1").
/// Returns None for anything that is not a plain host name or address.
pub fn host_from_header(host: &str) -> Option<String> {
    let host = host.trim();
    let h = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next()?
    } else {
        host.rsplit_once(':').map_or(host, |(h, _)| h)
    };
    let ok = !h.is_empty()
        && h.len() <= 253
        && h.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'));
    ok.then(|| h.to_string())
}

/// The one-line PowerShell command shown in the panel. `git_ref` pins the
/// downloaded installer to the commit this NimbusDNS was built from.
pub fn collector_command(repo: &str, git_ref: &str, host: &str, port: u16, fingerprint: &str, code: &str) -> String {
    format!(
        "& ([scriptblock]::Create((irm https://raw.githubusercontent.com/{repo}/{git_ref}/collector/windows/kur.ps1))) \
         -Server {host} -Port {port} -Thumbprint {fingerprint} -PairingCode {code} -Ref {git_ref}"
    )
}

/// Repository and git ref the collector installer is downloaded from.
/// Build-time values (set by the image workflow) can be overridden at runtime.
pub fn collector_source() -> (String, String) {
    let pick = |runtime: &str, build: Option<&'static str>, default: &str| {
        std::env::var(runtime)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| build.filter(|v| !v.is_empty()).map(str::to_string))
            .unwrap_or_else(|| default.to_string())
    };
    (
        pick("NIMBUS_COLLECTOR_REPO", option_env!("NIMBUS_GIT_REPO"), "ilkersekkeli/nimbusdns"),
        pick("NIMBUS_COLLECTOR_REF", option_env!("NIMBUS_GIT_SHA"), "feature/client-queries"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_file(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("nimbus-ingest-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join(KEY_FILE_NAME)
    }

    #[test]
    fn env_key_wins_and_cannot_be_rotated() {
        let file = temp_file("env");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, "f".repeat(64)).unwrap();
        let keys = IngestKeys::load(Some("e".repeat(40)), Some(file));
        assert_eq!(keys.current().as_deref(), Some("e".repeat(40).as_str()));
        assert!(keys.is_from_env());
        assert!(keys.rotate().is_err());
    }

    #[test]
    fn generated_key_is_persisted_and_reloaded() {
        let file = temp_file("gen");
        let keys = IngestKeys::load(None, Some(file.clone()));
        assert!(keys.current().is_none(), "no key until first use");
        let k = keys.ensure().unwrap();
        assert_eq!(k.len(), 64);
        assert!(k.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(keys.ensure().unwrap(), k, "ensure keeps the existing key");
        let reloaded = IngestKeys::load(None, Some(file.clone()));
        assert_eq!(reloaded.current(), Some(k));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn rotate_replaces_key_and_drops_codes() {
        let keys = IngestKeys::load(None, Some(temp_file("rot")));
        let old = keys.ensure().unwrap();
        let (code, _) = keys.new_pairing_code(1000);
        let new = keys.rotate().unwrap();
        assert_ne!(old, new);
        assert!(keys.redeem(&code, 1001).is_none(), "codes issued before rotation are void");
    }

    #[test]
    fn pairing_code_is_single_use_and_expires() {
        let keys = IngestKeys::load(None, Some(temp_file("pair")));
        let key = keys.ensure().unwrap();
        let (code, expires) = keys.new_pairing_code(1000);
        assert_eq!(expires, 1000 + PAIRING_TTL_SECS);
        assert_eq!(keys.redeem("wrong", 1001), None);
        assert_eq!(keys.redeem(&code, 1001), Some(key));
        assert_eq!(keys.redeem(&code, 1002), None, "second use fails");
        let (late, _) = keys.new_pairing_code(2000);
        assert_eq!(keys.redeem(&late, 2000 + PAIRING_TTL_SECS + 1), None, "expired code fails");
    }

    #[test]
    fn active_codes_are_capped() {
        let keys = IngestKeys::load(None, None);
        keys.ensure().unwrap();
        let first = keys.new_pairing_code(10).0;
        for _ in 0..MAX_ACTIVE_CODES {
            keys.new_pairing_code(10);
        }
        assert!(keys.redeem(&first, 11).is_none(), "oldest code is dropped when over the cap");
    }

    #[test]
    fn rate_limit_resets_each_minute() {
        let keys = IngestKeys::load(None, None);
        assert!(keys.allow_events(MAX_EVENTS_PER_MINUTE, 60));
        assert!(!keys.allow_events(1, 61));
        assert!(keys.allow_events(1, 120));
    }

    #[test]
    fn host_header_parsing() {
        assert_eq!(host_from_header("192.0.2.56:8443").as_deref(), Some("192.0.2.56"));
        assert_eq!(host_from_header("nimbus.corp.local").as_deref(), Some("nimbus.corp.local"));
        assert_eq!(host_from_header("[fe80::1]:8443").as_deref(), Some("fe80::1"));
        assert!(host_from_header("evil.com/`;calc").is_none());
        assert!(host_from_header("a b").is_none());
        assert!(host_from_header("").is_none());
    }

    #[test]
    fn command_contains_pinned_values() {
        let c = collector_command("owner/repo", "abc123", "192.0.2.56", 8443, "AB12", "code1");
        assert!(c.contains("raw.githubusercontent.com/owner/repo/abc123/collector/windows/kur.ps1"));
        assert!(c.contains("-Server 192.0.2.56 -Port 8443 -Thumbprint AB12 -PairingCode code1 -Ref abc123"));
    }
}
