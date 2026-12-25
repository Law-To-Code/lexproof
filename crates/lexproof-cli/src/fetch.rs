use std::io::Read;
use std::time::Duration;

use anyhow::{Context, Result, bail};

/// Maximum response body accepted from a source URL (20 MiB).
pub const MAX_BYTES: usize = 20 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct Fetched {
    pub status: Option<u16>,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

fn agent() -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(30)))
        .http_status_as_error(false)
        .user_agent(format!("lexproof/{}", env!("CARGO_PKG_VERSION")))
        .build();
    config.into()
}

/// Fetch a URL. Network access happens only when this is called from an explicit online command.
pub fn fetch_url(url: &str) -> Result<Fetched> {
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        bail!("URL must start with http:// or https://: {url}");
    }
    let mut response = agent()
        .get(url)
        .call()
        .with_context(|| format!("fetch {url}"))?;
    let status = response.status().as_u16();
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let mut body = Vec::new();
    response
        .body_mut()
        .as_reader()
        .take((MAX_BYTES + 1) as u64)
        .read_to_end(&mut body)
        .with_context(|| format!("read body from {url}"))?;
    if body.len() > MAX_BYTES {
        bail!("response from {url} is larger than {MAX_BYTES} bytes");
    }
    Ok(Fetched {
        status: Some(status),
        content_type,
        body,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Extract {
    Auto,
    Html,
    Text,
}

impl Extract {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "auto" => Ok(Self::Auto),
            "html" => Ok(Self::Html),
            "text" => Ok(Self::Text),
            other => bail!("unknown --extract value {other:?} (use auto, html or text)"),
        }
    }
}

/// Turn raw source bytes into text. Returns `(text, extraction_method, extraction_tool)`.
pub fn extract_text(
    body: &[u8],
    content_type: Option<&str>,
    extract: Extract,
) -> Result<(String, &'static str, &'static str)> {
    let looks_html = content_type
        .map(|ct| ct.to_ascii_lowercase().contains("html"))
        .unwrap_or(false);
    let chosen = match extract {
        Extract::Auto => {
            if looks_html {
                Extract::Html
            } else {
                Extract::Text
            }
        }
        other => other,
    };
    match chosen {
        Extract::Html => {
            let text = html2text::from_read(body, 10_000)
                .map_err(|e| anyhow::anyhow!("html extraction: {e}"))?;
            Ok((text, "html_text", "html2text 0.17.4"))
        }
        Extract::Text => Ok((
            String::from_utf8_lossy(body).into_owned(),
            "plain_text",
            "lexproof text decoder",
        )),
        Extract::Auto => unreachable!(),
    }
}
