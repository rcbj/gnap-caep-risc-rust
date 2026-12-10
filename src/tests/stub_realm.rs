// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! A stub iya-sts realm for a `local` embedded PEP: what such a PEP calls
//! (token, registration, heartbeat, the AuthZEN catalogue, the bound
//! application's policies, the audit hand-in, the PIP), and the GNAP
//! continuation URI `revoke` deletes. Its PIP answers from a directory
//! keyed by the subject id the PEP sends (the person's `uid`).
//!
//! Shared by the library's tests (`src/tests/authzen.rs`, through
//! `src/tests/mod.rs`) and the demo's (`src/bin/demo.rs`, by `#[path]`), so
//! it uses only `std` and `serde_json`, never `crate::`.

#![allow(dead_code)]

use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

/// One HTTP/1.1 request off `stream`: method, path (no query), headers
/// (lower-case names) and body.
pub fn read_http(stream: &mut impl Read) -> Result<(String, String, HashMap<String, String>, String), String> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(err) => return Err(err.to_string()),
        }
        if let Some(split) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let header = String::from_utf8_lossy(&buf[..split]).to_string();
            let need = content_length(&header);
            if buf.len() >= split + 4 + need {
                break;
            }
        }
    }
    let split = buf.windows(4).position(|w| w == b"\r\n\r\n").ok_or("short")?;
    let header = String::from_utf8_lossy(&buf[..split]).to_string();
    let body = String::from_utf8_lossy(&buf[split + 4..]).to_string();
    let mut lines = header.split("\r\n");
    let request = lines.next().unwrap_or("");
    let mut parts = request.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("");
    let path = target.split('?').next().unwrap_or("").to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    Ok((method, path, headers, body))
}

fn content_length(header: &str) -> usize {
    header
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.eq_ignore_ascii_case("content-length") {
                value.trim().parse().ok()
            } else {
                None
            }
        })
        .unwrap_or(0)
}

/// A running stub realm at `<base>/realm/<name>`.
pub struct Realm {
    pub base: String,
    pub name: String,
    pub policies: Value,
    pub catalogue: Value,
    pub directory: Value,
    /// `METHOD /path` of every request, the realm prefix removed.
    pub seen: Mutex<Vec<String>>,
    /// PDP calls other than the token need `Authorization: DPoP` and a DPoP
    /// header. Policies and the catalogue send an ETag. The PIP returns attr1
    /// abc123 only when the body contains `>gnap-caep-risc-rust-demo-user<`.
    pub strict: Mutex<bool>,
}

impl Realm {
    pub fn realm(&self) -> String {
        format!("{}/realm/{}", self.base, self.name)
    }
}

/// `PolicyId` (or `PolicySetId`) and the kind of a policy document.
pub fn described(document: &str) -> (String, &'static str) {
    let start = document.find("<Policy").expect("a Policy or PolicySet element");
    let kind = if document[start..].starts_with("<PolicySet") { "PolicySet" } else { "Policy" };
    let marker = format!("{kind}Id=\"");
    let at = document[start..].find(&marker).unwrap() + start + marker.len();
    let end = document[at..].find('"').unwrap() + at;
    (document[at..end].to_string(), kind)
}

/// One entry of `GET /xacml/pep/policies`'s `policies`, as iya-sts lists it.
pub fn policy_entry(name: &str, document: &str, is_root: bool) -> Value {
    let (id, kind) = described(document);
    json!({"name": name, "policyId": id, "kind": kind, "version": "1.0",
           "isRoot": is_root, "description": "", "document": document})
}

/// Starts a stub realm `name` serving `policies` (entries from
/// `policy_entry`), the catalogue `rows` with `obligations_profile`, the
/// applications in `fga` as enforcing fine-grained authorization, and
/// `directory` (subject id to `{attribute id: value}`) through the PIP.
pub fn start(name: &str, policies: Vec<Value>, rows: Value, obligations_profile: Value, fga: Vec<Value>, directory: Value) -> &'static Realm {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let realm: &'static Realm = Box::leak(Box::new(Realm {
        base: format!("http://127.0.0.1:{port}"),
        name: name.to_string(),
        policies: json!({"syncToken": "p1", "root": "", "policies": policies, "withheld": [], "note": ""}),
        catalogue: json!({"syncToken": "c1", "realm": name, "rows": rows,
                          "settings": {"obligationsProfile": obligations_profile}, "fgaApplications": fga}),
        directory,
        seen: Mutex::new(Vec::new()),
        strict: Mutex::new(false),
    }));
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut tcp) = stream else { continue };
            tcp.set_read_timeout(Some(Duration::from_secs(5))).ok();
            thread::spawn(move || {
                let Ok((method, path, headers, body)) = read_http(&mut tcp) else { return };
                let (status, kind, text, extra) = serve(realm, &method, &path, &headers, &body);
                let reason = match status {
                    201 => "Created",
                    204 => "No Content",
                    304 => "Not Modified",
                    401 => "Unauthorized",
                    404 => "Not Found",
                    _ => "OK",
                };
                let _ = tcp.write_all(format!("HTTP/1.1 {status} {reason}\r\ncontent-type: {kind}\r\n{extra}content-length: {}\r\nconnection: close\r\n\r\n{text}", text.len()).as_bytes());
            });
        }
    });
    realm
}

fn serve(realm: &Realm, method: &str, path: &str, headers: &HashMap<String, String>, body: &str) -> (u16, &'static str, String, String) {
    let prefix = format!("/realm/{}", realm.name);
    let path = path.strip_prefix(&prefix).unwrap_or(path);
    realm.seen.lock().unwrap().push(format!("{method} {path}"));
    let strict = *realm.strict.lock().unwrap();
    let json = |status: u16, value: Value| (status, "application/json", value.to_string(), String::new());
    let dpop = headers.get("authorization").is_some_and(|v| v.starts_with("DPoP ")) && headers.get("dpop").is_some_and(|v| !v.is_empty());
    let pdp = path.starts_with("/xacml/") || path.starts_with("/admin-api/");
    if strict && pdp && !dpop {
        return json(401, json!({"error": "invalid_token"}));
    }
    let cached = |token: &str, body: String| -> (u16, &'static str, String, String) {
        let etag = format!("\"{token}\"");
        if strict && headers.get("if-none-match").is_some_and(|v| v == &etag) {
            return (304, "application/json", String::new(), format!("etag: {etag}\r\n"));
        }
        let extra = if strict { format!("etag: {etag}\r\n") } else { String::new() };
        (200, "application/json", body, extra)
    };
    match path {
        p if p.starts_with("/gnap/continue/") && method == "DELETE" => (204, "application/json", String::new(), String::new()),
        "/gnap" if method == "OPTIONS" => json(200, json!({
            "grant_request_endpoint": format!("{}/gnap", realm.realm()),
            "key_proofs_supported": ["httpsig"]
        })),
        "/gnap" if method == "POST" => json(200, json!({
            "access_token": {"value": "app-token", "access": ["orders.read", "ssf.manage"], "expires_in": 3600}
        })),
        "/oauth2/token" => json(200, json!({"access_token": "pep-token", "token_type": "DPoP", "expires_in": 300})),
        "/xacml/pep/register" => json(201, json!({"registered": true, "identity": format!("uid=pep-{},ou=users,dc=example,dc=com", realm.name)})),
        "/xacml/pep/heartbeat" => {
            if strict {
                json(200, json!({"acknowledged": true, "syncToken": "p1", "current": true, "action": ""}))
            } else {
                json(200, json!({"acknowledged": true, "current": true}))
            }
        }
        "/xacml/pep/authzen-catalogue" => cached("c1", realm.catalogue.to_string()),
        "/xacml/pep/policies" => cached("p1", realm.policies.to_string()),
        "/admin-api/pep-audit" => json(200, json!({"acknowledged": 0})),
        "/xacml/pip" => {
            let xml = if strict { pip_marked(body, ">gnap-caep-risc-rust-demo-user<") } else { pip_answer(&realm.directory, body) };
            (200, "application/xml", xml, String::new())
        }
        "/access/v1/evaluation" => json(500, json!({"error": "this stub decides nothing; the PEP ran in central mode"})),
        _ => json(404, json!({"error": "not_found"})),
    }
}

/// attr1 is abc123 only when `marker` occurs in the PIP body.
fn pip_marked(query: &str, marker: &str) -> String {
    let value = if query.contains(marker) { "abc123" } else { "not-abc123" };
    format!(
        "<PIPResponse xmlns=\"urn:sts:xacml:pip:1.0\"><Attributes xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\" Category=\"urn:oasis:names:tc:xacml:1.0:subject-category:access-subject\"><Attribute AttributeId=\"urn:sts:xacml:attribute:attr1\" IncludeInResult=\"false\"><AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#string\">{value}</AttributeValue></Attribute></Attributes></PIPResponse>"
    )
}

/// The directory's attributes for the PIP query's subject, every one of
/// them (the PEP keeps those its policy asks for). A subject the directory
/// does not hold gets an empty answer.
pub fn pip_answer(directory: &Value, query: &str) -> String {
    let subject = query
        .split("subject:subject-id\"")
        .nth(1)
        .and_then(|rest| rest.split("<AttributeValue").nth(1))
        .and_then(|rest| rest.split('>').nth(1))
        .and_then(|rest| rest.split('<').next())
        .unwrap_or("");
    let mut attributes = String::new();
    for (id, value) in directory[subject].as_object().into_iter().flatten() {
        attributes.push_str(&format!(
            "<Attribute AttributeId=\"{id}\" IncludeInResult=\"false\"><AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#string\">{}</AttributeValue></Attribute>",
            value.as_str().unwrap_or("")
        ));
    }
    format!(
        "<PIPResponse xmlns=\"urn:sts:xacml:pip:1.0\"><Attributes xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\" Category=\"urn:oasis:names:tc:xacml:1.0:subject-category:access-subject\">{attributes}</Attributes></PIPResponse>"
    )
}
