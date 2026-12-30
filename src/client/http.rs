//! The one HTTP client the bridge uses, with HTTP Digest authentication, which most cameras want
//! for snapshots and vendor APIs.

use std::time::Duration;

use md5::{Digest, Md5};
use reqwest::{Method, StatusCode, header};

use crate::config::Secret;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("request failed")]
    Request(#[from] reqwest::Error),
    #[error("{url}: HTTP {status}")]
    Status { url: String, status: StatusCode },
    #[error("{url}: unsupported authentication challenge {challenge:?}")]
    Challenge { url: String, challenge: String },
}

/// Builds the shared client. Cameras answer on the LAN, so timeouts are short.
pub fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(70))
        .user_agent(concat!("hksv-bridge/", env!("CARGO_PKG_VERSION")))
        // Cameras commonly use self-signed certificates.
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap_or_default()
}

/// A login for HTTP Digest or Basic authentication.
#[derive(Clone, Debug)]
pub struct Login {
    pub username: String,
    pub password: Secret,
}

/// Sends a request, answering a 401 Digest (or Basic) challenge with `login`, and returns the
/// response if it succeeded.
pub async fn send_ok(
    client: &reqwest::Client,
    method: Method,
    url: &str,
    login: Option<&Login>,
    content_type: Option<&str>,
    body: Option<Vec<u8>>,
) -> Result<reqwest::Response, Error> {
    let resp = send(client, method, url, login, content_type, body).await?;
    if !resp.status().is_success() {
        return Err(Error::Status {
            url: crate::redact::url(url),
            status: resp.status(),
        });
    }
    Ok(resp)
}

/// Sends a request, answering a 401 Digest (or Basic) challenge with `login`, and returns the
/// response whatever its status.
pub async fn send(
    client: &reqwest::Client,
    method: Method,
    url: &str,
    login: Option<&Login>,
    content_type: Option<&str>,
    body: Option<Vec<u8>>,
) -> Result<reqwest::Response, Error> {
    let build = |auth: Option<String>| {
        let mut req = client.request(method.clone(), url);
        if let Some(ct) = content_type {
            req = req.header(header::CONTENT_TYPE, ct);
        }
        if let Some(b) = &body {
            req = req.body(b.clone());
        }
        if let Some(a) = auth {
            req = req.header(header::AUTHORIZATION, a);
        }
        req
    };

    let resp = build(None).send().await?;
    let resp = match (resp.status(), login) {
        (StatusCode::UNAUTHORIZED, Some(login)) => {
            let challenge = resp
                .headers()
                .get_all(header::WWW_AUTHENTICATE)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .map(str::to_string)
                .collect::<Vec<_>>();
            let auth =
                authorization(&method, url, login, &challenge).ok_or_else(|| Error::Challenge {
                    url: crate::redact::url(url),
                    challenge: challenge.join(", "),
                })?;
            build(Some(auth)).send().await?
        }
        _ => resp,
    };
    Ok(resp)
}

/// The `Authorization` header answering one of `challenges`, preferring Digest.
fn authorization(
    method: &Method,
    url: &str,
    login: &Login,
    challenges: &[String],
) -> Option<String> {
    if let Some(digest) = challenges.iter().find_map(|c| {
        c.strip_prefix("Digest ")
            .or_else(|| c.strip_prefix("digest "))
    }) {
        let params = parse_params(digest);
        let get = |k: &str| {
            params
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(k))
                .map(|(_, v)| v.as_str())
        };
        let realm = get("realm")?;
        let nonce = get("nonce")?;
        let algorithm = get("algorithm").unwrap_or("MD5");
        if !algorithm.eq_ignore_ascii_case("MD5") {
            return None;
        }
        let uri = request_uri(url);
        let qop = get("qop").map(|q| q.split(',').map(str::trim).any(|q| q == "auth"));
        let mut header = format!(
            "Digest username=\"{}\", realm=\"{realm}\", nonce=\"{nonce}\", uri=\"{uri}\", algorithm=MD5",
            login.username
        );
        let creds = (login.username.as_str(), login.password.expose());
        let response = if qop == Some(true) {
            let cnonce = hex(&crate::random::bytes::<8>());
            let nc = "00000001";
            header.push_str(&format!(", qop=auth, nc={nc}, cnonce=\"{cnonce}\""));
            digest_response(
                creds,
                realm,
                method.as_str(),
                &uri,
                nonce,
                Some((nc, &cnonce)),
            )
        } else {
            digest_response(creds, realm, method.as_str(), &uri, nonce, None)
        };
        header.push_str(&format!(", response=\"{response}\""));
        if let Some(opaque) = get("opaque") {
            header.push_str(&format!(", opaque=\"{opaque}\""));
        }
        return Some(header);
    }
    if challenges
        .iter()
        .any(|c| c.to_ascii_lowercase().starts_with("basic"))
    {
        use base64::Engine;
        let token = base64::engine::general_purpose::STANDARD.encode(format!(
            "{}:{}",
            login.username,
            login.password.expose()
        ));
        return Some(format!("Basic {token}"));
    }
    None
}

/// The path and query of `url`, as Digest's `uri` wants them.
fn request_uri(url: &str) -> String {
    match url::Url::parse(url) {
        Ok(u) => match u.query() {
            Some(q) => format!("{}?{q}", u.path()),
            None => u.path().to_string(),
        },
        Err(_) => "/".to_string(),
    }
}

/// Parses `a="b", c=d` into pairs.
fn parse_params(s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = s.trim();
    while !rest.is_empty() {
        let Some(eq) = rest.find('=') else { break };
        let key = rest[..eq].trim().to_string();
        rest = rest[eq + 1..].trim_start();
        let value;
        if let Some(stripped) = rest.strip_prefix('"') {
            let end = stripped.find('"').unwrap_or(stripped.len());
            value = stripped[..end].to_string();
            rest = stripped.get(end + 1..).unwrap_or("");
        } else {
            let end = rest.find(',').unwrap_or(rest.len());
            value = rest[..end].trim().to_string();
            rest = &rest[end..];
        }
        out.push((key, value));
        rest = rest.trim_start().trim_start_matches(',').trim_start();
    }
    out
}

/// RFC 2617's `response`: with `qop=auth` when `nc_cnonce` is given, else RFC 2069's form.
fn digest_response(
    (username, password): (&str, &str),
    realm: &str,
    method: &str,
    uri: &str,
    nonce: &str,
    nc_cnonce: Option<(&str, &str)>,
) -> String {
    let ha1 = md5_hex(&format!("{username}:{realm}:{password}"));
    let ha2 = md5_hex(&format!("{method}:{uri}"));
    match nc_cnonce {
        Some((nc, cnonce)) => md5_hex(&format!("{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}")),
        None => md5_hex(&format!("{ha1}:{nonce}:{ha2}")),
    }
}

fn md5_hex(s: &str) -> String {
    hex(&Md5::digest(s.as_bytes()))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use googletest::prelude::*;

    use super::*;

    #[gtest]
    fn matches_rfc2617_example() {
        // RFC 2617 section 3.5.
        let response = digest_response(
            ("Mufasa", "Circle Of Life"),
            "testrealm@host.com",
            "GET",
            "/dir/index.html",
            "dcd98b7102dd2f0e8b11d0f600bfb0c093",
            Some(("00000001", "0a4f113b")),
        );
        expect_that!(response, eq("6629fae49393a05397450978507c4ef1"));
    }

    #[gtest]
    fn answers_a_digest_challenge() -> Result<()> {
        let login = Login {
            username: "Mufasa".into(),
            password: Secret::new("Circle Of Life"),
        };
        let header = authorization(
            &Method::GET,
            "http://www.nowhere.org/dir/index.html?a=1",
            &login,
            &[r#"Digest realm="testrealm@host.com", qop="auth,auth-int", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", opaque="5ccc069c403ebaf9f0171e9517f40e41""#.into()],
        )
        .or_fail()?;

        expect_that!(header, starts_with("Digest username=\"Mufasa\""));
        expect_that!(header, contains_substring("uri=\"/dir/index.html?a=1\""));
        expect_that!(header, contains_substring("qop=auth, nc=00000001"));
        expect_that!(
            header,
            contains_substring("opaque=\"5ccc069c403ebaf9f0171e9517f40e41\"")
        );
        expect_that!(header, not(contains_substring("Circle Of Life")));
        Ok(())
    }

    #[gtest]
    fn parses_challenge_params() {
        expect_that!(
            parse_params(r#"qop="auth", realm="IP Camera(C1234)", nonce="abc", stale=FALSE"#),
            elements_are![
                eq(&("qop".to_string(), "auth".to_string())),
                eq(&("realm".to_string(), "IP Camera(C1234)".to_string())),
                eq(&("nonce".to_string(), "abc".to_string())),
                eq(&("stale".to_string(), "FALSE".to_string())),
            ]
        );
    }
}
