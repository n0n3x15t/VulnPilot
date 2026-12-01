//! FIRST EPSS: probability that a CVE will be exploited in the next 30 days. Fetched only for the CVEs we
//! actually have (findings, dependency advisories), never the whole table.

use anyhow::{bail, Result};

use crate::feeds::FeedClient;

const CHUNK: usize = 50;

#[derive(Debug, Clone, PartialEq)]
pub struct EpssScore {
    pub cve: String,
    pub score: f32,
    pub percentile: f32,
}

/// `{"status":"OK","data":[{"cve":"CVE-..","epss":"0.07424","percentile":"0.94569","date":".."}]}`
/// (the numbers arrive as strings).
pub fn parse_epss(json: &str) -> Result<Vec<EpssScore>> {
    let v: serde_json::Value = serde_json::from_str(json).map_err(|e| anyhow::anyhow!("not an EPSS response: {e}"))?;
    let data = v.get("data").and_then(|d| d.as_array()).ok_or_else(|| anyhow::anyhow!("EPSS response has no `data`"))?;
    let num = |x: &serde_json::Value| -> Option<f32> {
        match x {
            serde_json::Value::String(s) => s.parse::<f32>().ok(),
            serde_json::Value::Number(n) => n.as_f64().map(|f| f as f32),
            _ => None,
        }
    };
    let mut out = Vec::new();
    for d in data {
        let (Some(cve), Some(score)) = (d.get("cve").and_then(|c| c.as_str()), d.get("epss").and_then(num)) else { continue };
        if !(0.0..=1.0).contains(&score) {
            continue;
        }
        out.push(EpssScore { cve: cve.to_ascii_uppercase(), score, percentile: d.get("percentile").and_then(num).unwrap_or(0.0) });
    }
    Ok(out)
}

pub async fn fetch_epss(feeds: &FeedClient, cves: &[String]) -> Result<Vec<EpssScore>> {
    let mut out = Vec::new();
    for chunk in cves.chunks(CHUNK) {
        let url = format!("{}?cve={}", feeds.config.epss, chunk.join(","));
        let r = feeds.get(&url, "epss").await?;
        if r.status != 200 {
            bail!("EPSS feed returned HTTP {}", r.status);
        }
        out.extend(parse_epss(&r.text())?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_real_response_shape() {
        let j = r#"{"status":"OK","status-code":200,"version":"1.0","total":2,"offset":0,"limit":100,"data":[
            {"cve":"CVE-2021-44228","epss":"0.999990000","percentile":"1.000000000","date":"2026-12-01"},
            {"cve":"cve-2020-28500","epss":"0.074240000","percentile":"0.945690000","date":"2026-12-01"}]}"#;
        let s = parse_epss(j).unwrap();
        assert_eq!(s.len(), 2);
        assert_eq!(s[1].cve, "CVE-2020-28500");
        assert!((s[1].score - 0.07424).abs() < 1e-6 && (s[1].percentile - 0.94569).abs() < 1e-5);
    }

    #[test]
    fn rejects_garbage_and_skips_out_of_range_rows() {
        assert!(parse_epss("<html>").is_err());
        assert!(parse_epss(r#"{"status":"OK"}"#).is_err());
        let s = parse_epss(r#"{"data":[{"cve":"CVE-1","epss":"7.5"},{"cve":"CVE-2","epss":"0.5"},{"epss":"0.1"}]}"#).unwrap();
        assert_eq!(s.len(), 1, "only the in-range row with a CVE survives");
    }
}
