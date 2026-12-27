use crate::backends::{normalize_path, Backend, BackendError};
use crate::models::ObjectInfo;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use md5::Md5;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use quick_xml::events::Event;
use quick_xml::Reader;
use reqwest::blocking::Client;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::Method;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::Url;

type HmacSha256 = Hmac<Sha256>;

const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const DEFAULT_MULTIPART_CHUNK: usize = 8 * 1024 * 1024;
const MAX_RETRIES: usize = 3;

const AWS_URI_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

const AWS_PATH_ENCODE_SET: &AsciiSet = &AWS_URI_ENCODE_SET.remove(b'/');

pub fn uri_encode(text: &str, encode_slash: bool) -> String {
    if encode_slash {
        utf8_percent_encode(text, AWS_URI_ENCODE_SET).to_string()
    } else {
        utf8_percent_encode(text, AWS_PATH_ENCODE_SET).to_string()
    }
}

fn hmac_sha256(key: &[u8], msg: &str) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(msg.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

fn signing_key(secret_key: &str, date_stamp: &str, region: &str, service: &str) -> Vec<u8> {
    let k_date = hmac_sha256(format!("AWS4{}", secret_key).as_bytes(), date_stamp);
    let k_region = hmac_sha256(&k_date, region);
    let k_service = hmac_sha256(&k_region, service);
    hmac_sha256(&k_service, "aws4_request")
}

#[allow(clippy::too_many_arguments)]
pub fn sign_v4_headers(
    method: &str,
    host: &str,
    canonical_uri: &str,
    query_params: Option<&BTreeMap<String, String>>,
    headers: &BTreeMap<String, String>,
    payload_hash: &str,
    access_key: &str,
    secret_key: &str,
    region: &str,
    service: &str,
    session_token: &str,
    now: Option<DateTime<Utc>>,
) -> BTreeMap<String, String> {
    let dt = now.unwrap_or_else(Utc::now);
    let amz_date = dt.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = dt.format("%Y%m%d").to_string();

    let mut signed_map: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in headers {
        let collapsed = v.split_whitespace().collect::<Vec<_>>().join(" ");
        signed_map.insert(k.to_ascii_lowercase(), collapsed);
    }
    signed_map.insert("host".to_string(), host.to_string());
    signed_map.insert("x-amz-date".to_string(), amz_date.clone());
    signed_map.insert("x-amz-content-sha256".to_string(), payload_hash.to_string());
    if !session_token.is_empty() {
        signed_map.insert("x-amz-security-token".to_string(), session_token.to_string());
    }

    let mut canonical_headers = String::new();
    let mut signed_keys = Vec::with_capacity(signed_map.len());
    for (k, v) in &signed_map {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v);
        canonical_headers.push('\n');
        signed_keys.push(k.as_str());
    }
    let signed_headers = signed_keys.join(";");

    let canonical_query = if let Some(qp) = query_params {
        let mut encoded: Vec<(String, String)> = qp
            .iter()
            .map(|(k, v)| (uri_encode(k, true), uri_encode(v, true)))
            .collect();
        encoded.sort();
        encoded
            .into_iter()
            .map(|(k, v)| format!("{}={}", k, v))
            .collect::<Vec<_>>()
            .join("&")
    } else {
        String::new()
    };

    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        canonical_uri,
        canonical_query,
        canonical_headers,
        signed_headers,
        payload_hash
    );

    let credential_scope = format!("{}/{}/{}/aws4_request", date_stamp, region, service);
    let cr_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        amz_date, credential_scope, cr_hash
    );

    let key = signing_key(secret_key, &date_stamp, region, service);
    let signature = hex::encode(hmac_sha256(&key, &string_to_sign));
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
        access_key, credential_scope, signed_headers, signature
    );

    let mut out = headers.clone();
    out.insert("Host".to_string(), host.to_string());
    out.insert("x-amz-date".to_string(), amz_date);
    out.insert("x-amz-content-sha256".to_string(), payload_hash.to_string());
    if !session_token.is_empty() {
        out.insert("x-amz-security-token".to_string(), session_token.to_string());
    }
    out.insert("Authorization".to_string(), authorization);
    out
}

pub struct S3Backend {
    pub bucket: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub region: String,
    pub scheme: String,
    pub endpoint_host: String,
    pub base_prefix: String,
    pub force_path_style: bool,
    pub session_token: String,
    pub multipart_chunk_size: usize,
    client: Client,
}

impl S3Backend {
    pub fn from_config(cfg: &BTreeMap<String, String>) -> Result<Self, BackendError> {
        let bucket = cfg
            .get("bucket")
            .cloned()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| BackendError::Other("S3Backend requires a non-empty 'bucket'".into()))?;
        let access_key_id = cfg.get("access_key_id").cloned().unwrap_or_default();
        let secret_access_key = cfg.get("secret_access_key").cloned().unwrap_or_default();
        let region = cfg
            .get("region")
            .filter(|s| !s.is_empty())
            .cloned()
            .unwrap_or_else(|| "us-east-1".to_string());
        let endpoint = cfg.get("endpoint").cloned().unwrap_or_default();
        let base_prefix = normalize_path(cfg.get("prefix").map(|s| s.as_str()).unwrap_or(""));
        let session_token = cfg.get("session_token").cloned().unwrap_or_default();
        let multipart_chunk_size = cfg
            .get("multipart_chunk_size")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(DEFAULT_MULTIPART_CHUNK);
        let verify_ssl = cfg
            .get("verify_ssl")
            .map(|s| !matches!(s.to_ascii_lowercase().as_str(), "0" | "false" | "no" | "off"))
            .unwrap_or(true);
        let timeout_secs = cfg
            .get("timeout")
            .and_then(|s| s.parse::<f64>().ok())
            .unwrap_or(60.0);

        let (scheme, endpoint_host, default_path_style) = if !endpoint.is_empty() {
            let full = if endpoint.contains("://") {
                endpoint.clone()
            } else {
                format!("https://{}", endpoint)
            };
            let parsed =
                Url::parse(&full).map_err(|e| BackendError::Other(format!("Invalid endpoint: {}", e)))?;
            let host = match parsed.port() {
                Some(port) => format!("{}:{}", parsed.host_str().unwrap_or(""), port),
                None => parsed.host_str().unwrap_or("").to_string(),
            };
            (parsed.scheme().to_string(), host, true)
        } else {
            (
                "https".to_string(),
                format!("s3.{}.amazonaws.com", region),
                false,
            )
        };

        let force_path_style = match cfg.get("force_path_style").map(|s| s.as_str()) {
            Some("") | None => default_path_style,
            Some(v) => matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"),
        };

        let client = Client::builder()
            .danger_accept_invalid_certs(!verify_ssl)
            .timeout(Duration::from_secs_f64(timeout_secs))
            .pool_max_idle_per_host(16)
            .build()
            .map_err(|e| BackendError::Other(e.to_string()))?;

        Ok(Self {
            bucket,
            access_key_id,
            secret_access_key,
            region,
            scheme,
            endpoint_host,
            base_prefix,
            force_path_style,
            session_token,
            multipart_chunk_size,
            client,
        })
    }

    fn full_key(&self, rel_path: &str) -> String {
        let norm = normalize_path(rel_path);
        match (self.base_prefix.is_empty(), norm.is_empty()) {
            (false, false) => format!("{}/{}", self.base_prefix, norm),
            (false, true) => self.base_prefix.clone(),
            (true, _) => norm,
        }
    }

    fn strip_base_prefix(&self, key: &str) -> String {
        if !self.base_prefix.is_empty() {
            let pref = format!("{}/", self.base_prefix);
            if let Some(rest) = key.strip_prefix(&pref) {
                return rest.to_string();
            }
        }
        key.to_string()
    }

    fn build_target(&self, key: &str) -> (String, String) {
        let encoded_key = if key.is_empty() {
            String::new()
        } else {
            uri_encode(key, false)
        };
        if self.force_path_style {
            let b = uri_encode(&self.bucket, true);
            let uri = if encoded_key.is_empty() {
                format!("/{}", b)
            } else {
                format!("/{}/{}", b, encoded_key)
            };
            (self.endpoint_host.clone(), uri)
        } else {
            (
                format!("{}.{}", self.bucket, self.endpoint_host),
                format!("/{}", encoded_key),
            )
        }
    }

    fn send_request(
        &self,
        method: Method,
        key: &str,
        query: Option<&BTreeMap<String, String>>,
        body: Vec<u8>,
        extra_headers: &BTreeMap<String, String>,
    ) -> Result<(u16, BTreeMap<String, String>, Vec<u8>), BackendError> {
        let (host, canonical_uri) = self.build_target(key);
        let payload_hash = if body.is_empty() {
            EMPTY_SHA256.to_string()
        } else {
            hex::encode(Sha256::digest(&body))
        };

        let mut req_headers = extra_headers.clone();
        if !self.access_key_id.is_empty() && !self.secret_access_key.is_empty() {
            req_headers = sign_v4_headers(
                method.as_str(),
                &host,
                &canonical_uri,
                query,
                &req_headers,
                &payload_hash,
                &self.access_key_id,
                &self.secret_access_key,
                &self.region,
                "s3",
                &self.session_token,
                None,
            );
        }

        let url = if let Some(qp) = query {
            let qs = qp
                .iter()
                .map(|(k, v)| format!("{}={}", uri_encode(k, true), uri_encode(v, true)))
                .collect::<Vec<_>>()
                .join("&");
            format!("{}://{}{}?{}", self.scheme, host, canonical_uri, qs)
        } else {
            format!("{}://{}{}", self.scheme, host, canonical_uri)
        };

        let mut hdr_map = HeaderMap::new();
        for (k, v) in &req_headers {
            if k.eq_ignore_ascii_case("host") {
                continue;
            }
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                hdr_map.insert(hn, hv);
            }
        }

        for attempt in 0..MAX_RETRIES {
            let res = self
                .client
                .request(method.clone(), &url)
                .headers(hdr_map.clone())
                .body(body.clone())
                .send();
            match res {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    if matches!(status, 429 | 500 | 502 | 503 | 504) && attempt + 1 < MAX_RETRIES {
                        std::thread::sleep(Duration::from_millis(250 * (1 << attempt)));
                        continue;
                    }
                    let mut out_headers = BTreeMap::new();
                    for (k, v) in resp.headers() {
                        if let Ok(s) = v.to_str() {
                            out_headers.insert(k.as_str().to_ascii_lowercase(), s.to_string());
                        }
                    }
                    let bytes = resp
                        .bytes()
                        .map_err(|e| BackendError::Other(e.to_string()))?
                        .to_vec();
                    return Ok((status, out_headers, bytes));
                }
                Err(e) => {
                    if attempt + 1 < MAX_RETRIES {
                        std::thread::sleep(Duration::from_millis(250 * (1 << attempt)));
                        continue;
                    }
                    return Err(BackendError::Other(format!(
                        "S3 network error ({} {}): {}",
                        method, url, e
                    )));
                }
            }
        }
        Err(BackendError::Other("S3 request failed after retries".into()))
    }

    fn multipart_upload(
        &self,
        key: &str,
        rel_path: &str,
        initial_data: Vec<u8>,
        reader: &mut dyn Read,
        mtime: Option<f64>,
        content_type: &str,
    ) -> Result<ObjectInfo, BackendError> {
        let mut q = BTreeMap::new();
        q.insert("uploads".to_string(), String::new());
        let mut h = BTreeMap::new();
        h.insert("Content-Type".to_string(), content_type.to_string());
        let (status, _, raw) = self.send_request(Method::POST, key, Some(&q), Vec::new(), &h)?;
        if status != 200 {
            return Err(BackendError::Other(format!(
                "S3 CreateMultipartUpload failed (HTTP {}): {}",
                status,
                String::from_utf8_lossy(&raw)
            )));
        }
        let upload_id = extract_xml_tag(&raw, "UploadId")
            .ok_or_else(|| BackendError::Other("Missing UploadId in response".into()))?;

        let mut parts: Vec<(usize, String)> = Vec::new();
        let mut total_bytes: u64 = 0;
        let mut part_number = 1usize;
        let mut buffer = initial_data;

        let result = (|| -> Result<ObjectInfo, BackendError> {
            while !buffer.is_empty() {
                let mut chunk = if buffer.len() > self.multipart_chunk_size {
                    let rest = buffer.split_off(self.multipart_chunk_size);
                    std::mem::replace(&mut buffer, rest)
                } else {
                    std::mem::take(&mut buffer)
                };

                while chunk.len() < self.multipart_chunk_size {
                    let needed = self.multipart_chunk_size - chunk.len();
                    let mut tmp = vec![0u8; needed];
                    let n = reader.read(&mut tmp)?;
                    if n == 0 {
                        break;
                    }
                    chunk.extend_from_slice(&tmp[..n]);
                }

                let mut pq = BTreeMap::new();
                pq.insert("partNumber".to_string(), part_number.to_string());
                pq.insert("uploadId".to_string(), upload_id.clone());
                let chunk_len = chunk.len() as u64;
                let (p_status, p_hdrs, p_raw) =
                    self.send_request(Method::PUT, key, Some(&pq), chunk, &BTreeMap::new())?;
                if p_status != 200 {
                    return Err(BackendError::Other(format!(
                        "S3 UploadPart {} failed (HTTP {}): {}",
                        part_number,
                        p_status,
                        String::from_utf8_lossy(&p_raw)
                    )));
                }
                let etag = p_hdrs
                    .get("etag")
                    .map(|s| s.trim_matches('"').to_string())
                    .unwrap_or_default();
                parts.push((part_number, etag));
                total_bytes += chunk_len;
                part_number += 1;

                if buffer.is_empty() {
                    let mut next = vec![0u8; self.multipart_chunk_size];
                    let n = reader.read(&mut next)?;
                    if n > 0 {
                        next.truncate(n);
                        buffer = next;
                    }
                }
            }

            let xml_parts: String = parts
                .iter()
                .map(|(n, et)| format!("<Part><PartNumber>{}</PartNumber><ETag>\"{}\"</ETag></Part>", n, et))
                .collect();
            let complete_body = format!("<CompleteMultipartUpload>{}</CompleteMultipartUpload>", xml_parts).into_bytes();
            let mut cq = BTreeMap::new();
            cq.insert("uploadId".to_string(), upload_id.clone());
            let mut ch = BTreeMap::new();
            ch.insert("Content-Type".to_string(), "application/xml".to_string());
            let (c_status, _, c_raw) = self.send_request(Method::POST, key, Some(&cq), complete_body, &ch)?;
            if c_status != 200 {
                return Err(BackendError::Other(format!(
                    "S3 CompleteMultipartUpload failed (HTTP {}): {}",
                    c_status,
                    String::from_utf8_lossy(&c_raw)
                )));
            }
            let final_etag = extract_xml_tag(&c_raw, "ETag")
                .map(|s| s.trim_matches('"').to_string())
                .unwrap_or_default();
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs_f64())
                .unwrap_or(0.0);

            Ok(ObjectInfo {
                path: normalize_path(rel_path),
                size: total_bytes,
                mtime: mtime.unwrap_or(now),
                etag: final_etag,
                is_dir: false,
                content_type: content_type.to_string(),
            })
        })();

        if result.is_err() {
            let mut aq = BTreeMap::new();
            aq.insert("uploadId".to_string(), upload_id);
            let _ = self.send_request(Method::DELETE, key, Some(&aq), Vec::new(), &BTreeMap::new());
        }
        result
    }
}

fn extract_xml_tag(xml: &[u8], tag_name: &str) -> Option<String> {
    let mut reader = Reader::from_reader(xml);
    let mut in_tag = false;
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let local = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                if local == tag_name {
                    in_tag = true;
                }
            }
            Ok(Event::Text(e)) if in_tag => {
                return e.unescape().ok().map(|s| s.into_owned());
            }
            Ok(Event::End(_)) if in_tag => {
                in_tag = false;
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    None
}

fn parse_iso_timestamp(s: &str) -> f64 {
    DateTime::parse_from_rfc3339(s)
        .map(|dt| dt.timestamp() as f64)
        .unwrap_or(0.0)
}

fn parse_http_date(s: &str) -> f64 {
    DateTime::parse_from_rfc2822(s)
        .map(|dt| dt.timestamp() as f64)
        .unwrap_or(0.0)
}

impl Backend for S3Backend {
    fn list_objects(&self, prefix: &str, recursive: bool) -> Result<Vec<ObjectInfo>, BackendError> {
        let full_prefix = self.full_key(prefix);
        let mut continuation_token: Option<String> = None;
        let mut seen_dirs = BTreeSet::new();
        let mut results = Vec::new();

        loop {
            let mut query = BTreeMap::new();
            query.insert("list-type".to_string(), "2".to_string());
            query.insert("max-keys".to_string(), "1000".to_string());
            if !full_prefix.is_empty() {
                let p = if !recursive && !full_prefix.ends_with('/') {
                    format!("{}/", full_prefix)
                } else {
                    full_prefix.clone()
                };
                query.insert("prefix".to_string(), p);
            }
            if !recursive {
                query.insert("delimiter".to_string(), "/".to_string());
            }
            if let Some(tok) = &continuation_token {
                query.insert("continuation-token".to_string(), tok.clone());
            }

            let (status, _, raw) =
                self.send_request(Method::GET, "", Some(&query), Vec::new(), &BTreeMap::new())?;
            if status != 200 {
                return Err(BackendError::Other(format!(
                    "S3 ListObjectsV2 failed (HTTP {}): {}",
                    status,
                    String::from_utf8_lossy(&raw)
                )));
            }

            let mut reader = Reader::from_reader(raw.as_slice());
            let mut buf = Vec::new();
            let mut in_contents = false;
            let mut in_common_prefixes = false;
            let mut current_tag = String::new();

            let mut obj_key = String::new();
            let mut obj_size: u64 = 0;
            let mut obj_mtime: f64 = 0.0;
            let mut obj_etag = String::new();
            let mut is_truncated = false;
            let mut next_token: Option<String> = None;

            loop {
                match reader.read_event_into(&mut buf) {
                    Ok(Event::Start(e)) => {
                        let local = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                        match local.as_str() {
                            "Contents" => {
                                in_contents = true;
                                obj_key.clear();
                                obj_size = 0;
                                obj_mtime = 0.0;
                                obj_etag.clear();
                            }
                            "CommonPrefixes" => in_common_prefixes = true,
                            _ => current_tag = local,
                        }
                    }
                    Ok(Event::Text(e)) => {
                        let text = e.unescape().map(|s| s.into_owned()).unwrap_or_default();
                        if in_contents {
                            match current_tag.as_str() {
                                "Key" => obj_key = text,
                                "Size" => obj_size = text.parse().unwrap_or(0),
                                "LastModified" => obj_mtime = parse_iso_timestamp(&text),
                                "ETag" => obj_etag = text.trim_matches('"').to_string(),
                                _ => {}
                            }
                        } else if in_common_prefixes && current_tag == "Prefix" {
                            let rel = self.strip_base_prefix(text.trim_end_matches('/'));
                            if seen_dirs.insert(rel.clone()) {
                                results.push(ObjectInfo {
                                    path: rel,
                                    size: 0,
                                    mtime: 0.0,
                                    etag: String::new(),
                                    is_dir: true,
                                    content_type: "inode/directory".to_string(),
                                });
                            }
                        } else if current_tag == "IsTruncated" {
                            is_truncated = text.eq_ignore_ascii_case("true");
                        } else if current_tag == "NextContinuationToken" {
                            next_token = Some(text);
                        }
                    }
                    Ok(Event::End(e)) => {
                        let local = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                        match local.as_str() {
                            "Contents" => {
                                in_contents = false;
                                if !(obj_key.ends_with('/') && obj_size == 0) {
                                    results.push(ObjectInfo {
                                        path: self.strip_base_prefix(&obj_key),
                                        size: obj_size,
                                        mtime: obj_mtime,
                                        etag: obj_etag.clone(),
                                        is_dir: false,
                                        content_type: "application/octet-stream".to_string(),
                                    });
                                }
                            }
                            "CommonPrefixes" => in_common_prefixes = false,
                            _ => current_tag.clear(),
                        }
                    }
                    Ok(Event::Eof) => break,
                    Err(e) => return Err(BackendError::Other(format!("XML parse error: {}", e))),
                    _ => {}
                }
                buf.clear();
            }

            if is_truncated {
                if let Some(tok) = next_token {
                    continuation_token = Some(tok);
                    continue;
                }
            }
            break;
        }
        Ok(results)
    }

    fn stat(&self, path: &str) -> Result<ObjectInfo, BackendError> {
        let key = self.full_key(path);
        let (status, headers, _) =
            self.send_request(Method::HEAD, &key, None, Vec::new(), &BTreeMap::new())?;
        if status == 404 {
            return Err(BackendError::NotFound(format!(
                "S3 object not found: {}/{}",
                self.bucket, key
            )));
        }
        if status != 200 {
            return Err(BackendError::Other(format!(
                "S3 HeadObject failed for {} (HTTP {})",
                key, status
            )));
        }
        Ok(ObjectInfo {
            path: normalize_path(path),
            size: headers
                .get("content-length")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0),
            mtime: headers
                .get("last-modified")
                .map(|s| parse_http_date(s))
                .unwrap_or(0.0),
            etag: headers
                .get("etag")
                .map(|s| s.trim_matches('"').to_string())
                .unwrap_or_default(),
            is_dir: false,
            content_type: headers
                .get("content-type")
                .cloned()
                .unwrap_or_else(|| "application/octet-stream".to_string()),
        })
    }

    fn open_read(&self, path: &str) -> Result<Box<dyn Read + Send>, BackendError> {
        let key = self.full_key(path);
        let (status, _, body) =
            self.send_request(Method::GET, &key, None, Vec::new(), &BTreeMap::new())?;
        if status == 404 {
            return Err(BackendError::NotFound(format!(
                "S3 object not found: {}/{}",
                self.bucket, key
            )));
        }
        if status != 200 {
            return Err(BackendError::Other(format!(
                "S3 GetObject failed for {} (HTTP {}): {}",
                key,
                status,
                String::from_utf8_lossy(&body)
            )));
        }
        Ok(Box::new(std::io::Cursor::new(body)))
    }

    fn write_stream(
        &self,
        path: &str,
        reader: &mut dyn Read,
        _size: Option<u64>,
        mtime: Option<f64>,
        content_type: &str,
    ) -> Result<ObjectInfo, BackendError> {
        let key = self.full_key(path);
        let mut first = Vec::new();
        let limit = (self.multipart_chunk_size + 1) as u64;
        reader.take(limit).read_to_end(&mut first)?;

        if first.len() <= self.multipart_chunk_size {
            let mut h = BTreeMap::new();
            h.insert("Content-Type".to_string(), content_type.to_string());
            let md5_hex = hex::encode(Md5::digest(&first));
            let len = first.len() as u64;
            let (status, headers, raw) = self.send_request(Method::PUT, &key, None, first, &h)?;
            if status != 200 && status != 201 {
                return Err(BackendError::Other(format!(
                    "S3 PutObject failed for {} (HTTP {}): {}",
                    key,
                    status,
                    String::from_utf8_lossy(&raw)
                )));
            }
            let etag = headers
                .get("etag")
                .map(|s| s.trim_matches('"').to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or(md5_hex);
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs_f64())
                .unwrap_or(0.0);
            return Ok(ObjectInfo {
                path: normalize_path(path),
                size: len,
                mtime: mtime.unwrap_or(now),
                etag,
                is_dir: false,
                content_type: content_type.to_string(),
            });
        }

        self.multipart_upload(&key, path, first, reader, mtime, content_type)
    }

    fn delete(&self, path: &str) -> Result<(), BackendError> {
        let key = self.full_key(path);
        let (status, _, raw) =
            self.send_request(Method::DELETE, &key, None, Vec::new(), &BTreeMap::new())?;
        if status != 200 && status != 204 {
            return Err(BackendError::Other(format!(
                "S3 DeleteObject failed for {} (HTTP {}): {}",
                key,
                status,
                String::from_utf8_lossy(&raw)
            )));
        }
        Ok(())
    }

    fn mkdir(&self, _path: &str) -> Result<(), BackendError> {
        Ok(())
    }
}
