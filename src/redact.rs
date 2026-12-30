//! Masks credentials in text that is about to be logged.

/// Masks the password in a URL's userinfo (`rtsp://user:pass@host`) and the values of query or
/// path parameters that commonly carry one (`password=`, `pwd=`, ...).
pub fn url(s: &str) -> String {
    let mut out = s.to_string();
    if let Some(scheme_end) = out.find("://") {
        let rest = scheme_end + 3;
        let authority_end = out[rest..]
            .find(['/', '?', '#'])
            .map_or(out.len(), |i| rest + i);
        if let Some(at) = out[rest..authority_end].rfind('@') {
            let userinfo = &out[rest..rest + at];
            if let Some(colon) = userinfo.find(':') {
                out.replace_range(rest + colon + 1..rest + at, "<redacted>");
            }
        }
    }
    for key in ["password=", "passwd=", "pwd=", "pass="] {
        let mut from = 0;
        while let Some(i) = out[from..].to_ascii_lowercase().find(key) {
            let start = from + i + key.len();
            let end = out[start..]
                .find(['&', ';', '/', '#', ' '])
                .map_or(out.len(), |j| start + j);
            out.replace_range(start..end, "<redacted>");
            from = start + "<redacted>".len();
        }
    }
    out
}

/// Masks credentials in free text, such as a line ffmpeg wrote: every `secret`, as written or as
/// it appears percent-encoded in a URL, and the passwords in any URLs.
pub fn text(s: &str, secrets: &[&str]) -> String {
    let mut out = s.to_string();
    for secret in secrets.iter().filter(|s| !s.is_empty()) {
        out = out.replace(secret, "<redacted>");
        let encoded = percent_encoded(secret);
        if encoded != *secret {
            out = out.replace(&encoded, "<redacted>");
        }
    }
    let delimiter = |c: char| c.is_whitespace() || matches!(c, '\'' | '"' | '<' | '>' | '(' | ')');
    let mut result = String::with_capacity(out.len());
    let mut token = String::new();
    for c in out.chars() {
        if delimiter(c) {
            flush(&mut result, &mut token);
            result.push(c);
        } else {
            token.push(c);
        }
    }
    flush(&mut result, &mut token);
    result
}

fn flush(result: &mut String, token: &mut String) {
    if token.contains("://") {
        result.push_str(&url(token));
    } else {
        result.push_str(token);
    }
    token.clear();
}

/// `secret` as a URL's userinfo carries it.
fn percent_encoded(secret: &str) -> String {
    let Ok(mut u) = url::Url::parse("rtsp://user@host") else {
        return secret.to_string();
    };
    if u.set_password(Some(secret)).is_err() {
        return secret.to_string();
    }
    u.password().unwrap_or(secret).to_string()
}

#[cfg(test)]
mod tests {
    use googletest::prelude::*;

    use super::*;

    #[gtest]
    fn masks_credentials() {
        let cases = [
            (
                "rtsp://admin:s3cr@t@10.0.0.2:554/Streaming/Channels/101",
                "rtsp://admin:<redacted>@10.0.0.2:554/Streaming/Channels/101",
            ),
            ("rtsp://10.0.0.2/live", "rtsp://10.0.0.2/live"),
            ("rtsp://admin@10.0.0.2/live", "rtsp://admin@10.0.0.2/live"),
            (
                "rtsp://10.0.0.2:554/user=admin&password=abc&channel=1",
                "rtsp://10.0.0.2:554/user=admin&password=<redacted>&channel=1",
            ),
            (
                "http://h/snap.cgi?user=a&pwd=x",
                "http://h/snap.cgi?user=a&pwd=<redacted>",
            ),
        ];
        for (input, want) in cases {
            expect_that!(url(input), eq(want), "input {input:?}");
        }
    }

    #[gtest]
    fn masks_credentials_in_text() {
        let line = "[in#0 @ 0x1] Error opening input 'rtsp://admin:p%40ss%20w@10.0.0.2/x': refused";
        expect_that!(
            text(line, &["p@ss w"]),
            eq("[in#0 @ 0x1] Error opening input 'rtsp://admin:<redacted>@10.0.0.2/x': refused")
        );
        expect_that!(
            text("key abc123 and rtsp://u:other@h/ end", &["abc123"]),
            eq("key <redacted> and rtsp://u:<redacted>@h/ end")
        );
        expect_that!(text("nothing here", &["x9"]), eq("nothing here"));
    }
}
