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
}
