//! Ways an API reaches Belchy besides an OpenAPI, Swagger or Postman file: Insomnia exports and
//! recorded traffic (both turned into a Postman collection), documents split over several files, and
//! the address of a documentation page instead of the file behind it.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

fn list<'a>(v: &'a Value, k: &str) -> impl Iterator<Item = &'a Value> {
    v.get(k).and_then(Value::as_array).into_iter().flatten()
}

// ---------------------------------------------------------------------------- Insomnia

/// `{{ _.base_url }}` and `{{ base_url }}` → `{{base_url}}`; `{% uuid %}` tags become a variable.
fn vars(t: &str) -> String {
    static V: OnceLock<Regex> = OnceLock::new();
    static T: OnceLock<Regex> = OnceLock::new();
    let t = V.get_or_init(|| Regex::new(r#"\{\{\s*(?:_\.|_\[['"])?([\w.\-]+)(?:['"]\])?[^{}]*\}\}"#).unwrap()).replace_all(t, "{{$1}}");
    T.get_or_init(|| Regex::new(r"\{%[^%]*%\}").unwrap()).replace_all(&t, "{{value}}").into_owned()
}

fn insomnia_auth(a: &Value) -> Option<Value> {
    if a.get("disabled") == Some(&json!(true)) {
        return None;
    }
    match s(a, "type") {
        "" | "none" => None,
        "apikey" => {
            let place = if s(a, "addTo").to_ascii_lowercase().contains("query") { "query" } else { "header" };
            Some(json!({ "type": "apikey", "apikey": [{ "key": "in", "value": place }, { "key": "key", "value": s(a, "key") }] }))
        }
        t => Some(json!({ "type": t })),
    }
}

fn insomnia_request(r: &Value) -> Value {
    let on = |x: &&Value| x.get("disabled") != Some(&json!(true)) && !s(x, "name").is_empty();
    let mut raw = vars(s(r, "url"));
    let q: Vec<String> = list(r, "parameters").filter(on).map(|p| format!("{}={}", crate::tools::url_encode(s(p, "name"), false), vars(s(p, "value")))).collect();
    if !q.is_empty() {
        raw = format!("{raw}{}{}", if raw.contains('?') { "&" } else { "?" }, q.join("&"));
    }
    let query: Vec<Value> = list(r, "parameters").map(|p| json!({ "key": s(p, "name") })).collect();
    let mut header: Vec<Value> = list(r, "headers").filter(on).map(|h| json!({ "key": s(h, "name"), "value": vars(s(h, "value")) })).collect();
    let b = &r["body"];
    let mime = s(b, "mimeType");
    let fields = || -> Vec<Value> { list(b, "params").map(|p| json!({ "key": s(p, "name"), "value": vars(s(p, "value")), "type": if s(p, "type") == "file" { "file" } else { "text" }, "disabled": p.get("disabled") == Some(&json!(true)) })).collect() };
    let body = if mime.contains("urlencoded") {
        json!({ "mode": "urlencoded", "urlencoded": fields() })
    } else if mime.starts_with("multipart/") {
        json!({ "mode": "formdata", "formdata": fields() })
    } else if !s(b, "text").is_empty() {
        if !mime.is_empty() && !header.iter().any(|h| s(h, "key").eq_ignore_ascii_case("content-type")) {
            header.push(json!({ "key": "Content-Type", "value": if mime.contains("graphql") { "application/json" } else { mime } }));
        }
        json!({ "mode": "raw", "raw": vars(s(b, "text")) })
    } else {
        Value::Null
    };
    let mut req = json!({ "method": s(r, "method"), "url": { "raw": raw, "query": query }, "header": header, "body": body });
    if let Some(a) = r.get("authentication").and_then(insomnia_auth) {
        req["auth"] = a;
    }
    let name = s(r, "name");
    json!({ "name": if name.starts_with("http") { "" } else { name }, "request": req })
}

fn env_list(data: &Value) -> Vec<Value> {
    data.as_object().into_iter().flatten().filter(|(_, v)| v.is_string() || v.is_number()).map(|(k, v)| json!({ "key": k, "value": v.as_str().map(vars).unwrap_or_else(|| v.to_string()) })).collect()
}

/// An Insomnia export (version 4 JSON or version 5 YAML) as a Postman collection.
pub fn insomnia(root: &Value) -> Option<Value> {
    if s(root, "type").starts_with("collection.insomnia.rest") {
        fn items(l: &Value, depth: usize) -> Vec<Value> {
            l.as_array().into_iter().flatten().map(|x| if x.get("children").is_some() && depth < 20 { json!({ "name": s(x, "name"), "item": items(&x["children"], depth + 1) }) } else { insomnia_request(x) }).collect()
        }
        let env = root.get("environments").map(|e| env_list(e.get("data").unwrap_or(&Value::Null))).unwrap_or_default();
        return Some(json!({ "info": { "name": s(root, "name") }, "variable": env, "item": items(&root["collection"], 0) }));
    }
    if s(root, "_type") != "export" {
        return None;
    }
    let of = |t: &'static str| list(root, "resources").filter(move |r| s(r, "_type") == t);
    let mut kids: HashMap<&str, Vec<&Value>> = HashMap::new();
    for r in list(root, "resources").filter(|r| matches!(s(r, "_type"), "request" | "request_group")) {
        kids.entry(s(r, "parentId")).or_default().push(r);
    }
    fn walk(kids: &HashMap<&str, Vec<&Value>>, id: &str, depth: usize) -> Vec<Value> {
        let mut l: Vec<&Value> = kids.get(id).cloned().unwrap_or_default();
        l.sort_by(|a, b| a["metaSortKey"].as_f64().unwrap_or(0.0).total_cmp(&b["metaSortKey"].as_f64().unwrap_or(0.0)));
        l.into_iter().map(|r| if s(r, "_type") == "request" { insomnia_request(r) } else if depth < 20 { json!({ "name": s(r, "name"), "item": walk(kids, s(r, "_id"), depth + 1) }) } else { json!({}) }).collect()
    }
    let ids: HashSet<&str> = list(root, "resources").map(|r| s(r, "_id")).collect();
    let groups: HashSet<&str> = of("request_group").map(|r| s(r, "_id")).collect();
    // requests hang below a workspace, or below one that is not in the file
    let mut tops: Vec<&str> = kids.keys().copied().filter(|p| !groups.contains(p) || !ids.contains(p)).collect();
    tops.sort_unstable();
    let item: Vec<Value> = tops.into_iter().flat_map(|t| walk(&kids, t, 0)).collect();
    let mut env: Vec<Value> = Vec::new();
    for e in of("environment") {
        for v in env_list(&e["data"]) {
            if !env.iter().any(|x| x["key"] == v["key"]) {
                env.push(v);
            }
        }
    }
    Some(json!({ "info": { "name": of("workspace").next().map(|w| s(w, "name")).unwrap_or("Insomnia export") }, "variable": env, "item": item }))
}

// ---------------------------------------------------------------------------- recorded traffic

/// The API calls of a HAR file as a Postman collection. Pictures, scripts and pages are left out.
/// Second value: hosts with fewer calls that were left out.
pub fn har(root: &Value) -> Option<(Value, Vec<String>)> {
    let entries: Vec<&Value> = root.get("log")?.get("entries")?.as_array()?.iter().collect();
    let host = |e: &Value| crate::http::parse_absolute(s(&e["request"], "url")).map(|(t, _)| t.origin()).unwrap_or_default();
    let api = |e: &&Value| {
        let m = s(&e["response"]["content"], "mimeType").to_ascii_lowercase();
        let r = &e["request"];
        s(r, "method") != "OPTIONS" && (m.contains("json") || m.contains("xml") && !m.contains("svg") && !m.contains("html") || s(r, "method") != "GET" || s(r, "url").contains("/api/"))
    };
    let mut n: BTreeMap<String, usize> = BTreeMap::new();
    for e in entries.iter().copied().filter(|e| api(e)) {
        *n.entry(host(e)).or_default() += 1;
    }
    let main = n.iter().filter(|(h, _)| !h.is_empty()).max_by_key(|(_, c)| **c)?.0.clone();
    let mut item = Vec::new();
    for e in entries.into_iter().filter(|e| api(e) && host(e) == main) {
        let r = &e["request"];
        let header: Vec<Value> = list(r, "headers")
            .filter(|h| {
                let k = s(h, "name").to_ascii_lowercase();
                k == "authorization" || k == "content-type" || (k.starts_with("x-") && !k.starts_with("x-forwarded"))
            })
            .map(|h| json!({ "key": s(h, "name"), "value": s(h, "value") }))
            .collect();
        let p = &r["postData"];
        let body = if s(p, "mimeType").contains("urlencoded") && list(p, "params").next().is_some() {
            json!({ "mode": "urlencoded", "urlencoded": list(p, "params").map(|x| json!({ "key": s(x, "name"), "value": s(x, "value") })).collect::<Vec<_>>() })
        } else if s(p, "mimeType").starts_with("multipart/") {
            json!({ "mode": "formdata", "formdata": list(p, "params").map(|x| json!({ "key": s(x, "name"), "value": s(x, "value"), "type": if x.get("fileName").is_some() { "file" } else { "text" } })).collect::<Vec<_>>() })
        } else if !s(p, "text").is_empty() {
            json!({ "mode": "raw", "raw": s(p, "text") })
        } else {
            Value::Null
        };
        let status = e["response"]["status"].as_u64().unwrap_or(0);
        let text = s(&e["response"]["content"], "text");
        item.push(json!({ "name": "", "request": { "method": s(r, "method"), "url": { "raw": s(r, "url") }, "header": header, "body": body }, "response": [{ "code": status, "body": if text.len() < 200_000 { text } else { "" } }] }));
    }
    n.remove(&main);
    let title = main.split("://").nth(1).unwrap_or("").to_string();
    Some((json!({ "info": { "name": title }, "item": item }), n.into_keys().filter(|h| !h.is_empty()).collect()))
}

// ---------------------------------------------------------------------------- documents split over files

/// Joins a document and the files its `$ref`s point to. The caller loads the files, so it decides
/// where they may come from.
pub struct Bundle {
    root: Value,
    name: String,
    files: Vec<(String, Option<Value>)>,
    want: Vec<String>,
}

const MAX_FILES: usize = 400;

impl Bundle {
    /// `name`: the file's own name, for references back to it.
    pub fn new(root: Value, name: &str) -> Bundle {
        let mut b = Bundle { root: Value::Null, name: name.into(), files: Vec::new(), want: Vec::new() };
        let mut root = root;
        b.rewrite(&mut root, "", None);
        b.root = root;
        b
    }

    /// The next file to load, relative to the first one ("schemas/order.yaml").
    pub fn next(&mut self) -> Option<String> {
        self.want.pop()
    }

    pub fn give(&mut self, name: &str, v: Option<Value>) {
        let Some(i) = self.files.iter().position(|f| f.0 == name) else { return };
        let v = v.map(|mut v| {
            let dir = name.rsplit_once('/').map(|x| x.0).unwrap_or("").to_string();
            self.rewrite(&mut v, &dir, Some(i));
            v
        });
        self.files[i].1 = v;
    }

    /// The document in one piece, or None when it needed no other file.
    pub fn finish(self) -> Option<Value> {
        if !self.files.iter().any(|f| f.1.is_some()) {
            return None;
        }
        let mut root = self.root;
        let m: Map<String, Value> = self.files.into_iter().enumerate().map(|(i, f)| (i.to_string(), f.1.unwrap_or(Value::Null))).collect();
        root.as_object_mut()?.insert("x-files".into(), Value::Object(m));
        Some(root)
    }

    fn rewrite(&mut self, v: &mut Value, dir: &str, own: Option<usize>) {
        match v {
            Value::Object(o) => {
                if let Some(r) = o.get("$ref").and_then(Value::as_str).map(str::to_string) {
                    if let Some(new) = self.target(&r, dir, own) {
                        o.insert("$ref".into(), json!(new));
                    }
                }
                o.values_mut().for_each(|x| self.rewrite(x, dir, own));
            }
            Value::Array(a) => a.iter_mut().for_each(|x| self.rewrite(x, dir, own)),
            _ => {}
        }
    }

    fn target(&mut self, r: &str, dir: &str, own: Option<usize>) -> Option<String> {
        let (file, ptr) = r.split_once('#').unwrap_or((r, ""));
        if file.is_empty() {
            return own.map(|i| format!("#/x-files/{i}{ptr}"));
        }
        let name = join(dir, file)?;
        if name == self.name {
            return Some(format!("#{ptr}"));
        }
        let i = match self.files.iter().position(|f| f.0 == name) {
            Some(i) => i,
            None if self.files.len() < MAX_FILES => {
                self.files.push((name.clone(), None));
                self.want.push(name);
                self.files.len() - 1
            }
            None => return None,
        };
        Some(format!("#/x-files/{i}{ptr}"))
    }
}

/// "schemas" + "../common/id.yaml" → "common/id.yaml". None for other addresses, for files outside the
/// folder of the document and for anything that is not JSON or YAML.
fn join(dir: &str, file: &str) -> Option<String> {
    let file = crate::params::pct_decode(file).replace('\\', "/");
    if file.contains(':') || file.starts_with('/') {
        return None;
    }
    let mut out: Vec<&str> = dir.split('/').filter(|x| !x.is_empty()).collect();
    for p in file.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                out.pop()?;
            }
            p => out.push(p),
        }
    }
    let n = out.join("/");
    [".json", ".yaml", ".yml"].iter().any(|e| n.to_ascii_lowercase().ends_with(e)).then_some(n)
}

// ---------------------------------------------------------------------------- documentation pages

/// Where a documentation page (Swagger UI, Redoc, Scalar, …) or its script says the file is.
pub fn links_in(page: &str) -> Vec<String> {
    static RE: OnceLock<Vec<Regex>> = OnceLock::new();
    let re = RE.get_or_init(|| {
        [
            r#"(?i)\b(?:spec-?url|data-url|configUrl|url)["']?\s*[:=]\s*["']([^"'<>\s]{2,300})["']"#,
            r#"(?i)\b(?:href|src)\s*=\s*["']([^"'<>\s]{0,280}(?:openapi|swagger|api-docs)[^"'<>\s]{0,80}\.(?:json|ya?ml))["']"#,
            r#"(?i)\bsrc\s*=\s*["']([^"'<>\s]{0,280}swagger-initializer\.js[^"'<>\s]{0,40})["']"#,
        ]
        .iter()
        .map(|r| Regex::new(r).unwrap())
        .collect()
    });
    let mut out: Vec<String> = Vec::new();
    for r in re {
        for c in r.captures_iter(page) {
            let l = c[1].replace("&amp;", "&").replace("\\/", "/");
            // the demo every untouched Swagger UI points to
            if !l.contains("petstore.swagger.io") && !["png", "svg", "ico", "css", "html"].contains(&l.rsplit('.').next().unwrap_or("")) && !out.contains(&l) {
                out.push(l);
            }
        }
    }
    out.truncate(12);
    out
}

/// Where frameworks put the file when nobody moves it.
pub const USUAL: &[&str] = &[
    "/openapi.json", "/swagger.json", "/v3/api-docs", "/swagger/v1/swagger.json", "/api/openapi.json", "/api/swagger.json", "/api-docs", "/v2/api-docs", "/openapi.yaml", "/swagger.yaml", "/swagger/doc.json", "/api-docs.json", "/api-json", "/api/v1/openapi.json",
    "/docs/openapi.json", "/api/docs.json", "/api/schema/",
];

/// `link` as seen on the page `url`.
pub fn resolve(url: &str, link: &str) -> Option<String> {
    if link.contains("://") {
        return Some(link.to_string());
    }
    let (t, path) = crate::http::parse_absolute(url)?;
    if let Some(r) = link.strip_prefix("//") {
        return Some(format!("{}://{r}", if t.tls { "https" } else { "http" }));
    }
    let mut out: Vec<&str> = if link.starts_with('/') { Vec::new() } else { path.split(['?', '#']).next().unwrap_or("").rsplit_once('/').map(|x| x.0).unwrap_or("").split('/').filter(|x| !x.is_empty()).collect() };
    for p in link.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            p => out.push(p),
        }
    }
    Some(format!("{}/{}{}", t.origin(), out.join("/"), if link.ends_with('/') { "/" } else { "" }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apidoc::parse;

    #[test]
    fn insomnia_exports() {
        let v4 = r#"{"_type":"export","__export_format":4,"resources":[
          {"_id":"wrk_1","_type":"workspace","name":"Shop"},{"_id":"fld_1","_type":"request_group","parentId":"wrk_1","name":"Orders"},
          {"_id":"env_1","_type":"environment","parentId":"wrk_1","data":{"base":"https://api.i.test/v1","key":"k"}},
          {"_id":"r1","_type":"request","parentId":"fld_1","name":"One order","method":"GET","url":"{{ _.base }}/orders/:id","parameters":[{"name":"full","value":"1"},{"name":"old","value":"x","disabled":true}],"authentication":{"type":"bearer","token":"t"}},
          {"_id":"r2","_type":"request","parentId":"wrk_1","name":"Add","method":"POST","url":"{{ _.base }}/orders","body":{"mimeType":"application/json","text":"{\"sku\":\"{{ _.key }}\",\"n\":2}"},"authentication":{"type":"apikey","key":"X-Key","addTo":"header"}}]}"#;
        let d = parse(v4, "").unwrap();
        assert_eq!((d.format.as_str(), d.title.as_str(), d.servers[0].as_str()), ("Insomnia export", "Shop", "https://api.i.test"));
        let one = d.ops.iter().find(|o| o.key == "GET /v1/orders/{id}").unwrap();
        assert_eq!((one.group.as_str(), one.login), ("Orders", Some(true)));
        assert!(one.params.iter().any(|p| p.name == "full") && one.params.iter().any(|p| p.name == "old"));
        let add = d.ops.iter().find(|o| o.key == "POST /v1/orders").unwrap();
        assert_eq!(add.body.as_ref().unwrap().example, Some(json!({ "sku": "k", "n": 2 })));
        assert_eq!(add.creds[0].name, "x-key");
        let v5 = "type: collection.insomnia.rest/5.0\nname: Five\ncollection:\n  - name: Folder\n    children:\n      - url: \"{{ _.host }}/a\"\n        name: A\n        method: GET\n  - url: http://b.test/b\n    name: B\n    method: DELETE\nenvironments:\n  name: Base\n  data:\n    host: http://b.test\n";
        let d = parse(v5, "").unwrap();
        assert_eq!(d.ops.iter().map(|o| (o.key.as_str(), o.group.as_str())).collect::<Vec<_>>(), vec![("GET /a", "Folder"), ("DELETE /b", "")]);
    }

    #[test]
    fn recorded_traffic() {
        let e = |m: &str, u: &str, mime: &str, extra: &str| format!(r#"{{"request":{{"method":"{m}","url":"{u}","headers":[{{"name":"Authorization","value":"Bearer z"}},{{"name":"User-Agent","value":"UA"}}]{extra}}},"response":{{"status":200,"content":{{"mimeType":"{mime}","text":"{{\"id\":1}}"}}}}}}"#);
        let h = format!(r#"{{"log":{{"entries":[{},{},{},{},{}]}}}}"#, e("GET", "https://a.test/users/41?x=1", "application/json", ""), e("GET", "https://a.test/users/42", "application/json", ""), e("GET", "https://a.test/logo.png", "image/png", ""), e("POST", "https://a.test/users", "application/json", r#","postData":{"mimeType":"application/json","text":"{\"n\":1}"}"#), e("POST", "https://stats.test/t", "text/plain", ""));
        let d = parse(&h, "").unwrap();
        assert_eq!(d.ops.iter().map(|o| o.key.as_str()).collect::<Vec<_>>(), vec!["GET /users/{userId}", "POST /users"]);
        assert_eq!(d.format, "HAR recording");
        assert!(d.ops[0].login == Some(true) && d.warnings.iter().any(|w| w.contains("stats.test")) && !d.ops[0].params.iter().any(|p| p.name == "User-Agent"));
    }

    #[test]
    fn split_documents() {
        let root: Value = serde_json::from_str(r##"{"openapi":"3.0.0","paths":{"/o":{"$ref":"paths/o.yaml"}},"components":{"schemas":{"E":{"type":"string","format":"email"}}}}"##).unwrap();
        let mut b = Bundle::new(root, "api.yaml");
        let mut asked = Vec::new();
        while let Some(n) = b.next() {
            let v = match n.as_str() {
                "paths/o.yaml" => Some(json!({ "post": { "requestBody": { "content": { "application/json": { "schema": { "$ref": "../schemas/order.json#/New" } } } }, "responses": {} } })),
                "schemas/order.json" => Some(json!({ "New": { "type": "object", "required": ["mail", "kid"], "properties": { "mail": { "$ref": "../api.yaml#/components/schemas/E" }, "kid": { "$ref": "#/Kid" }, "x": { "$ref": "../../secret.json" }, "y": { "$ref": "https://e.test/a.json" }, "z": { "$ref": "/etc/passwd" } } }, "Kid": { "type": "integer" } })),
                _ => None,
            };
            asked.push(n.clone());
            b.give(&n, v);
        }
        assert_eq!(asked, vec!["paths/o.yaml", "schemas/order.json"]);
        let d = parse(&b.finish().unwrap().to_string(), "").unwrap();
        let v = crate::apidoc::sample(&d.root, &d.ops[0].body.as_ref().unwrap().schema, "", 1, 0);
        assert!(v["mail"].as_str().unwrap().contains('@') && v["kid"].is_number(), "{v}");
        assert!(d.warnings[0].contains("3 parts"), "{:?}", d.warnings);
        assert!(Bundle::new(json!({ "openapi": "3.0.0" }), "a").finish().is_none());
    }

    #[test]
    fn documentation_pages() {
        assert_eq!(links_in(r#"<script>SwaggerUIBundle({ url: "/v3/api-docs", dom_id: '#x' })</script>"#), vec!["/v3/api-docs"]);
        assert_eq!(links_in(r#"<redoc spec-url='openapi.yaml'></redoc><img data-url="a.png">"#), vec!["openapi.yaml"]);
        assert_eq!(links_in(r#"<script src="./swagger-initializer.js"></script>"#), vec!["./swagger-initializer.js"]);
        assert!(links_in(r#"url: "https://petstore.swagger.io/v2/swagger.json""#).is_empty());
        assert_eq!(resolve("https://a.test/docs/index.html", "../api/x.json").unwrap(), "https://a.test/api/x.json");
        assert_eq!(resolve("https://a.test/docs/", "x.json").unwrap(), "https://a.test/docs/x.json");
        assert_eq!(resolve("https://a.test/docs/", "/x.json").unwrap(), "https://a.test/x.json");
    }
}
