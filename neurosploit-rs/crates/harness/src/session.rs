//! Authenticated session for the target under test.
//!
//! Operators supply one credential (HTTP basic, a bearer/JWT, a cookie, or a
//! raw header). [`sync`] installs it once per engagement. The harness HTTP
//! client ([`crate::probe::http_client`]) and child `curl` processes then send
//! it on every request, so authenticated surfaces are actually requested — not
//! only described to the model.
//!
//! The secret itself is never written to the console. Logs get [`describe_line`]
//! ("bearer token", "HTTP basic (user alice)", "cookie (session)"). The curl
//! config that holds the raw header is created mode `0600` outside the run
//! directory and removed when the session is cleared.

use std::path::PathBuf;
use std::sync::Mutex;

use base64::Engine;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TargetSession {
    /// Header name/value pairs already split (`Authorization` / `Bearer …`).
    pub headers: Vec<(String, String)>,
}

struct State {
    session: Option<TargetSession>,
    /// Directory whose `.curlrc` curl reads. `None` when no session is installed.
    curl_home: Option<PathBuf>,
    /// Previous `CURL_HOME`, saved so a later engagement in this process (the
    /// REPL runs several) does not keep another target's credential.
    prev_curl_home: Option<Option<String>>,
}

static STATE: Mutex<State> = Mutex::new(State {
    session: None,
    curl_home: None,
    prev_curl_home: None,
});

fn lock() -> std::sync::MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

/// What the operator passed on the CLI (not the environment — that is a
/// separate, lower-priority source so a `creds.yaml` still wins over ambient
/// env vars).
pub struct AuthInputs<'a> {
    pub auth: Option<&'a str>,
    pub bearer: Option<&'a str>,
    pub cookie: Option<&'a str>,
    pub basic_user: Option<&'a str>,
    pub basic_pass: Option<&'a str>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AuthPick {
    /// A ready-to-store header line (`Name: value`).
    Header(String),
    /// A username or a password was supplied, but not both.
    IncompleteBasic,
    None,
}

fn nonempty(v: Option<&str>) -> Option<&str> {
    v.map(str::trim).filter(|s| !s.is_empty())
}

/// `Authorization: Basic <base64(user:pass)>`.
pub fn basic_authorization(user: &str, pass: &str) -> String {
    let token = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
    format!("Authorization: Basic {token}")
}

/// Resolve one header line from explicit inputs. Precedence: raw `--auth`,
/// then bearer, then cookie, then HTTP basic.
pub fn pick_auth(i: AuthInputs<'_>) -> AuthPick {
    if let Some(a) = nonempty(i.auth) {
        return AuthPick::Header(normalize_line(a));
    }
    if let Some(b) = nonempty(i.bearer) {
        return AuthPick::Header(bearer_line(b));
    }
    if let Some(c) = nonempty(i.cookie) {
        return AuthPick::Header(cookie_line(c));
    }
    match (nonempty(i.basic_user), nonempty(i.basic_pass)) {
        (Some(u), Some(p)) => AuthPick::Header(basic_authorization(u, p)),
        (Some(_), None) | (None, Some(_)) => AuthPick::IncompleteBasic,
        (None, None) => AuthPick::None,
    }
}

/// Same precedence as [`pick_auth`], from the process environment.
/// `NEUROSPLOIT_AUTH`, `NEUROSPLOIT_BEARER`, `NEUROSPLOIT_COOKIE`,
/// `NEUROSPLOIT_BASIC_USER` + `NEUROSPLOIT_BASIC_PASSWORD`.
pub fn pick_auth_env() -> AuthPick {
    let auth = std::env::var("NEUROSPLOIT_AUTH").ok();
    let bearer = std::env::var("NEUROSPLOIT_BEARER").ok();
    let cookie = std::env::var("NEUROSPLOIT_COOKIE").ok();
    let user = std::env::var("NEUROSPLOIT_BASIC_USER").ok();
    let pass = std::env::var("NEUROSPLOIT_BASIC_PASSWORD").ok();
    pick_auth(AuthInputs {
        auth: auth.as_deref(),
        bearer: bearer.as_deref(),
        cookie: cookie.as_deref(),
        basic_user: user.as_deref(),
        basic_pass: pass.as_deref(),
    })
}

/// A bare token (no `:`) is a bearer token. Anything with a colon is a header line.
pub fn normalize_line(v: &str) -> String {
    let v = v.trim();
    if v.contains(':') {
        v.to_string()
    } else {
        format!("Authorization: Bearer {v}")
    }
}

pub fn bearer_line(token: &str) -> String {
    let t = token.trim();
    let t = t.strip_prefix("Bearer ").or_else(|| t.strip_prefix("bearer ")).unwrap_or(t).trim();
    format!("Authorization: Bearer {t}")
}

pub fn cookie_line(cookie: &str) -> String {
    let c = cookie.trim();
    if c.to_ascii_lowercase().starts_with("cookie:") {
        // Preserve the operator's casing of the name; only the prefix is skipped.
        let rest = c.split_once(':').map(|(_, r)| r.trim()).unwrap_or("");
        format!("Cookie: {rest}")
    } else {
        format!("Cookie: {c}")
    }
}

/// Split `Name: value` on the first colon. Rejects CR/LF so a credential cannot
/// smuggle a second header.
pub fn split_header(line: &str) -> Option<(String, String)> {
    let line = line.trim();
    if line.chars().any(|c| c == '\r' || c == '\n' || c == '\0') {
        return None;
    }
    let (n, v) = line.split_once(':')?;
    let n = n.trim();
    let v = v.trim();
    if n.is_empty() || v.is_empty() || n.chars().any(|c| c.is_whitespace()) {
        return None;
    }
    Some((n.to_string(), v.to_string()))
}

pub fn from_line(line: &str) -> Option<TargetSession> {
    let (n, v) = split_header(line)?;
    Some(TargetSession { headers: vec![(n, v)] })
}

/// Non-secret description for logs and the live feed.
pub fn describe_line(line: &str) -> String {
    let Some((name, value)) = split_header(line) else {
        return "unusable auth header".into();
    };
    match name.to_ascii_lowercase().as_str() {
        "authorization" => {
            let v = value.trim();
            if v.len() > 7 && v[..7].eq_ignore_ascii_case("bearer ") {
                "bearer token".into()
            } else if v.len() > 6 && v[..6].eq_ignore_ascii_case("basic ") {
                match basic_username(v[6..].trim()) {
                    Some(u) => format!("HTTP basic (user {u})"),
                    None => "HTTP basic".into(),
                }
            } else {
                "authorization header".into()
            }
        }
        "cookie" => {
            let names: Vec<&str> = value
                .split(';')
                .filter_map(|p| {
                    let n = p.split('=').next().unwrap_or("").trim();
                    if n.is_empty() { None } else { Some(n) }
                })
                .take(6)
                .collect();
            if names.is_empty() {
                "session cookie".into()
            } else {
                format!("cookie ({})", names.join(", "))
            }
        }
        other => format!("header {other}"),
    }
}

fn basic_username(token: &str) -> Option<String> {
    let raw = base64::engine::general_purpose::STANDARD.decode(token.trim()).ok()?;
    let s = String::from_utf8(raw).ok()?;
    let (user, _) = s.split_once(':')?;
    if user.is_empty() { None } else { Some(user.to_string()) }
}

/// Install `line` for this process, or clear the session when it is empty.
/// The error string never contains the credential.
pub fn sync(line: Option<&str>) -> Result<(), String> {
    match line.map(str::trim).filter(|s| !s.is_empty()) {
        None => {
            clear();
            Ok(())
        }
        Some(line) => install_line(line),
    }
}

fn install_line(line: &str) -> Result<(), String> {
    let Some(session) = from_line(line) else {
        clear();
        return Err("auth header is empty or contains a line break".into());
    };
    let dir = std::env::temp_dir().join(format!("neurosploit-curl-{}", std::process::id()));
    if let Err(e) = write_curlrc(&dir, &session) {
        clear();
        return Err(format!("could not install the curl session ({e})"));
    }
    let mut st = lock();
    if st.prev_curl_home.is_none() {
        st.prev_curl_home = Some(std::env::var("CURL_HOME").ok());
    }
    std::env::set_var("CURL_HOME", &dir);
    st.curl_home = Some(dir);
    st.session = Some(session);
    Ok(())
}

/// Drop the session and restore the previous `CURL_HOME`. The curl config file
/// (which holds the secret) is removed.
pub fn clear() {
    let mut st = lock();
    if let Some(dir) = st.curl_home.take() {
        let _ = std::fs::remove_file(dir.join(".curlrc"));
        let _ = std::fs::remove_dir(&dir);
    }
    if let Some(prev) = st.prev_curl_home.take() {
        match prev {
            Some(v) => std::env::set_var("CURL_HOME", v),
            None => std::env::remove_var("CURL_HOME"),
        }
    }
    st.session = None;
}

pub fn current() -> Option<TargetSession> {
    lock().session.clone()
}

pub fn summary() -> Option<String> {
    let st = lock();
    let session = st.session.as_ref()?;
    let line = session.headers.iter().map(|(k, v)| format!("{k}: {v}")).next()?;
    Some(describe_line(&line))
}

/// Host path of the curl config directory, when a session is installed.
/// Mounted into the sandbox at the same path so `CURL_HOME` is valid there too.
pub fn curl_home() -> Option<String> {
    lock().curl_home.as_ref().map(|p| p.display().to_string())
}

/// curl config body. One `header = "Name: value"` line per session header.
pub fn curlrc_body(headers: &[(String, String)]) -> String {
    let mut s = String::from("# NeuroSploit target session. Do not commit.\n");
    for (n, v) in headers {
        let v = v.replace('\\', "\\\\").replace('"', "\\\"");
        s.push_str(&format!("header = \"{n}: {v}\"\n"));
    }
    s
}

fn write_curlrc(dir: &std::path::Path, session: &TargetSession) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    let path = dir.join(".curlrc");
    std::fs::write(&path, curlrc_body(&session.headers)).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// Header map merged into the harness HTTP client. Empty when no session is installed.
pub fn header_map() -> reqwest::header::HeaderMap {
    let mut map = reqwest::header::HeaderMap::new();
    let Some(session) = current() else { return map };
    for (k, v) in &session.headers {
        if let (Ok(name), Ok(val)) = (
            reqwest::header::HeaderName::try_from(k.as_str()),
            reqwest::header::HeaderValue::try_from(v.as_str()),
        ) {
            map.insert(name, val);
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The installed session is process-global. Tests that call [`sync`] take this
    /// so they don't clear each other's curl config.
    fn lock_session() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn precedence_is_raw_then_bearer_then_cookie_then_basic() {
        let both = pick_auth(AuthInputs {
            auth: Some("X-Api-Key: abc"),
            bearer: Some("jwt"),
            cookie: None,
            basic_user: Some("a"),
            basic_pass: Some("b"),
        });
        assert_eq!(both, AuthPick::Header("X-Api-Key: abc".into()));

        let bearer = pick_auth(AuthInputs {
            auth: None,
            bearer: Some("Bearer eyJ.payload.sig"),
            cookie: Some("sid=1"),
            basic_user: Some("a"),
            basic_pass: Some("b"),
        });
        assert_eq!(bearer, AuthPick::Header("Authorization: Bearer eyJ.payload.sig".into()));

        let cookie = pick_auth(AuthInputs {
            auth: None,
            bearer: None,
            cookie: Some("session=abc"),
            basic_user: Some("a"),
            basic_pass: Some("b"),
        });
        assert_eq!(cookie, AuthPick::Header("Cookie: session=abc".into()));
    }

    #[test]
    fn bare_token_is_a_bearer_and_basic_encodes_user_colon_pass() {
        assert_eq!(normalize_line("eyJhbGci"), "Authorization: Bearer eyJhbGci");
        let h = basic_authorization("alice", "s3cr3t:with-colon");
        let decoded = basic_username(h.trim_start_matches("Authorization: Basic ")).unwrap();
        assert_eq!(decoded, "alice");
        let raw = base64::engine::general_purpose::STANDARD
            .decode(h.trim_start_matches("Authorization: Basic "))
            .unwrap();
        assert_eq!(String::from_utf8(raw).unwrap(), "alice:s3cr3t:with-colon");
    }

    #[test]
    fn incomplete_basic_is_not_a_header() {
        assert_eq!(
            pick_auth(AuthInputs { auth: None, bearer: None, cookie: None, basic_user: Some("alice"), basic_pass: None }),
            AuthPick::IncompleteBasic
        );
    }

    #[test]
    fn describe_hides_bearer_cookie_and_password() {
        let bearer = describe_line("Authorization: Bearer supersecret-token-value");
        assert_eq!(bearer, "bearer token");
        assert!(!bearer.contains("supersecret"));

        let cookie = describe_line("Cookie: session=deadbeefsecret; role=admin");
        assert_eq!(cookie, "cookie (session, role)");
        assert!(!cookie.contains("deadbeef"));

        let basic = describe_line(&basic_authorization("alice", "s3cr3t-unique"));
        assert_eq!(basic, "HTTP basic (user alice)");
        assert!(!basic.contains("s3cr3t"));
    }

    #[test]
    fn line_breaks_are_rejected() {
        assert!(split_header("Authorization: Bearer good").is_some());
        assert!(split_header("Authorization: Bearer bad\r\nX-Injected: 1").is_none());
        assert!(from_line("Cookie: session=abc").unwrap().headers[0].0 == "Cookie");
    }

    #[test]
    fn curlrc_quotes_the_header_and_not_the_password_in_a_comment() {
        let body = curlrc_body(&[("Authorization".into(), "Bearer tok\"en".into())]);
        assert!(body.contains("header = \"Authorization: Bearer tok\\\"en\""));
        assert!(!body.contains("password"));
    }

    #[test]
    fn sync_installs_a_private_curlrc_and_clear_removes_it() {
        let _guard = lock_session();
        let line = basic_authorization("alice", "s3cr3t-sync");
        sync(Some(&line)).unwrap();
        let home = curl_home().expect("curl home");
        let rc = std::path::PathBuf::from(&home).join(".curlrc");
        let text = std::fs::read_to_string(&rc).unwrap();
        assert!(text.contains("Authorization: Basic "));
        assert!(!text.contains("s3cr3t-sync"), "curlrc stores the header, not a password= line");
        assert_eq!(std::env::var("CURL_HOME").unwrap(), home);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&rc).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "curlrc must not be world-readable");
        }
        let summary = summary().unwrap();
        assert!(summary.contains("alice"));
        assert!(!summary.contains("s3cr3t"));
        clear();
        assert!(current().is_none());
        assert!(!rc.exists(), "the secret file is removed when the session is cleared");
    }

    #[tokio::test]
    async fn the_harness_client_sends_the_installed_session() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let _guard = lock_session();
        let line = "Authorization: Bearer session-token-not-logged";
        sync(Some(line)).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let _ = sock.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
            String::from_utf8_lossy(&buf[..n]).to_string()
        });
        let _ = crate::probe::http_client().get(format!("http://{addr}/private")).send().await;
        let req = server.await.unwrap();
        clear();
        let auth = req.lines().find(|l| l.to_ascii_lowercase().starts_with("authorization:")).unwrap_or("").to_ascii_lowercase();
        assert_eq!(auth, "authorization: bearer session-token-not-logged", "request was:\n{req}");
    }

    #[tokio::test]
    async fn an_explicit_authorization_replaces_the_session_on_the_wire() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let _guard = lock_session();
        sync(Some("Authorization: Bearer session-token")).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let _ = sock.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
            String::from_utf8_lossy(&buf[..n]).to_string()
        });
        let _ = crate::probe::http_client()
            .get(format!("http://{addr}/as-other"))
            .header("authorization", "Bearer other-identity")
            .send()
            .await;
        let req = server.await.unwrap();
        clear();
        let auths: Vec<_> = req
            .lines()
            .filter(|l| l.to_ascii_lowercase().starts_with("authorization:"))
            .map(|l| l.to_ascii_lowercase())
            .collect();
        assert_eq!(auths, vec!["authorization: bearer other-identity"], "request was:\n{req}");
    }
}
