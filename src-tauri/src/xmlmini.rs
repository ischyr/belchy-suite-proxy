//! A small, strict-enough XML parser + serializer + Exclusive XML Canonicalization (exc-c14n,
//! without comments) for SOAP: WSDL / XSD parsing, envelope rewriting and WS-Security signing.
//!
//! The parser follows the XML 1.0 rules that matter for canonicalization: line endings are
//! normalised to `\n`, attribute values are whitespace-normalised (literal tab / CR / LF → space,
//! character references kept), CDATA becomes text, predefined + numeric entities are decoded,
//! DOCTYPEs are skipped. Namespaces are resolved while parsing: every element knows its
//! namespace URI and the full prefix → URI scope (shared `Rc`), so QName attribute values
//! (`type="tns:Foo"`) can be resolved too.

use std::collections::BTreeMap;
use std::rc::Rc;

pub const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";

#[derive(Clone, Debug)]
pub enum Node {
    Element(Element),
    Text(String),
    Comment(String),
    Pi(String, String),
}

#[derive(Clone, Debug)]
pub struct Attr {
    /// as written, e.g. `wsu:Id`
    pub name: String,
    pub prefix: String,
    pub local: String,
    /// resolved namespace ("" for unprefixed attributes)
    pub ns: String,
    pub value: String,
}

pub type Scope = Rc<BTreeMap<String, String>>;

#[derive(Clone, Debug)]
pub struct Element {
    pub name: String,
    pub prefix: String,
    pub local: String,
    pub ns: String,
    pub attrs: Vec<Attr>,
    pub children: Vec<Node>,
    /// in-scope namespaces (prefix "" = default namespace)
    pub scope: Scope,
}

fn split_qname(q: &str) -> (String, String) {
    match q.split_once(':') {
        Some((p, l)) => (p.to_string(), l.to_string()),
        None => (String::new(), q.to_string()),
    }
}

impl Element {
    /// A new element; `scope` should be the parent's scope (namespaces are re-resolved on parse).
    pub fn new(name: &str, scope: Scope) -> Element {
        let (prefix, local) = split_qname(name);
        let ns = scope.get(&prefix).cloned().unwrap_or_default();
        Element { name: name.into(), prefix, local, ns, attrs: Vec::new(), children: Vec::new(), scope }
    }

    pub fn attr(&self, local: &str) -> Option<&str> {
        self.attrs.iter().find(|a| a.prefix.is_empty() && a.local == local).map(|a| a.value.as_str())
    }

    pub fn attr_ns(&self, ns: &str, local: &str) -> Option<&str> {
        self.attrs.iter().find(|a| a.ns == ns && a.local == local).map(|a| a.value.as_str())
    }

    pub fn set_attr(&mut self, name: &str, value: &str) {
        let (prefix, local) = split_qname(name);
        let ns = if prefix.is_empty() || prefix == "xmlns" { String::new() } else { self.scope.get(&prefix).cloned().unwrap_or_default() };
        match self.attrs.iter_mut().find(|a| a.name == name) {
            Some(a) => a.value = value.into(),
            None => self.attrs.push(Attr { name: name.into(), prefix, local, ns, value: value.into() }),
        }
    }

    pub fn elements(&self) -> impl Iterator<Item = &Element> {
        self.children.iter().filter_map(|c| if let Node::Element(e) = c { Some(e) } else { None })
    }

    pub fn elements_mut(&mut self) -> impl Iterator<Item = &mut Element> {
        self.children.iter_mut().filter_map(|c| if let Node::Element(e) = c { Some(e) } else { None })
    }

    pub fn child(&self, ns: &str, local: &str) -> Option<&Element> {
        self.elements().find(|e| e.ns == ns && e.local == local)
    }

    pub fn children_named<'a>(&'a self, ns: &'a str, local: &'a str) -> impl Iterator<Item = &'a Element> + 'a {
        self.elements().filter(move |e| e.ns == ns && e.local == local)
    }

    /// First child element with this local name (any namespace).
    pub fn child_local(&self, local: &str) -> Option<&Element> {
        self.elements().find(|e| e.local == local)
    }

    pub fn text(&self) -> String {
        let mut s = String::new();
        for c in &self.children {
            match c {
                Node::Text(t) => s.push_str(t),
                Node::Element(e) => s.push_str(&e.text()),
                _ => {}
            }
        }
        s
    }

    /// Resolves a QName value (`tns:Foo`) with this element's scope → (namespace, local).
    pub fn resolve_qname(&self, q: &str) -> (String, String) {
        let (p, l) = split_qname(q.trim());
        (self.scope.get(&p).cloned().unwrap_or_default(), l)
    }

    /// Depth-first search for the first element matching `f`.
    pub fn find<'a>(&'a self, f: &dyn Fn(&Element) -> bool) -> Option<&'a Element> {
        if f(self) {
            return Some(self);
        }
        self.elements().find_map(|e| e.find(f))
    }

    pub fn find_mut(&mut self, f: &dyn Fn(&Element) -> bool) -> Option<&mut Element> {
        if f(self) {
            return Some(self);
        }
        for c in self.children.iter_mut() {
            if let Node::Element(e) = c {
                if let Some(x) = e.find_mut(f) {
                    return Some(x);
                }
            }
        }
        None
    }

    /// Element children that hold only text (the "values" of a SOAP message), depth first.
    #[allow(dead_code)]
    pub fn leaves(&self) -> Vec<&Element> {
        let mut out = Vec::new();
        fn walk<'a>(e: &'a Element, out: &mut Vec<&'a Element>) {
            if e.elements().next().is_none() {
                out.push(e);
            } else {
                for c in e.elements() {
                    walk(c, out);
                }
            }
        }
        walk(self, &mut out);
        out
    }
}

// =========================================================================== parser

struct P<'a> {
    s: &'a str,
    i: usize,
}

impl<'a> P<'a> {
    fn rest(&self) -> &'a str {
        &self.s[self.i..]
    }
    fn starts(&self, t: &str) -> bool {
        self.rest().starts_with(t)
    }
    fn err<T>(&self, m: &str) -> Result<T, String> {
        let line = self.s[..self.i].matches('\n').count() + 1;
        Err(format!("XML: {m} (line {line})"))
    }
    fn skip_ws(&mut self) {
        let r = self.rest();
        self.i += r.len() - r.trim_start_matches([' ', '\t', '\n']).len();
    }
    fn until(&mut self, end: &str) -> Result<&'a str, String> {
        match self.rest().find(end) {
            Some(j) => {
                let v = &self.s[self.i..self.i + j];
                self.i += j + end.len();
                Ok(v)
            }
            None => self.err(&format!("missing '{end}'")),
        }
    }
    fn name(&mut self) -> Result<&'a str, String> {
        let r = self.rest();
        let n = r.find(|c: char| c.is_whitespace() || "/>=\"'<".contains(c)).unwrap_or(r.len());
        if n == 0 {
            return self.err("expected a name");
        }
        self.i += n;
        Ok(&r[..n])
    }
}

/// Decodes entity / character references. `attr` also normalises literal whitespace to spaces.
fn decode(s: &str, attr: bool) -> String {
    if !s.contains('&') && !(attr && s.contains(['\t', '\n'])) {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(c) = rest.chars().next() {
        if c == '&' {
            if let Some(end) = rest[1..].find(';').filter(|e| *e <= 12) {
                let ent = &rest[1..1 + end];
                let rep = match ent {
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "amp" => Some('&'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    _ if ent.starts_with("#x") || ent.starts_with("#X") => u32::from_str_radix(&ent[2..], 16).ok().and_then(char::from_u32),
                    _ if ent.starts_with('#') => ent[1..].parse::<u32>().ok().and_then(char::from_u32),
                    _ => None,
                };
                if let Some(r) = rep {
                    out.push(r);
                    rest = &rest[2 + end..];
                    continue;
                }
            }
            out.push('&');
            rest = &rest[1..];
            continue;
        }
        out.push(if attr && (c == '\t' || c == '\n') { ' ' } else { c });
        rest = &rest[c.len_utf8()..];
    }
    out
}

fn default_scope() -> Scope {
    let mut m = BTreeMap::new();
    m.insert("xml".to_string(), XML_NS.to_string());
    Rc::new(m)
}

/// Parses a document; returns the root element (prolog / trailing comments are dropped).
pub fn parse(src: &str) -> Result<Element, String> {
    let norm = src.trim_start_matches('\u{feff}').replace("\r\n", "\n").replace('\r', "\n");
    let mut p = P { s: &norm, i: 0 };
    let mut stack: Vec<Element> = Vec::new();
    let mut root: Option<Element> = None;
    let base = default_scope();
    while p.i < p.s.len() {
        if p.starts("<?") {
            p.i += 2;
            let body = p.until("?>")?;
            let (t, d) = body.split_once(|c: char| c.is_whitespace()).unwrap_or((body, ""));
            if !t.eq_ignore_ascii_case("xml") {
                if let Some(top) = stack.last_mut() {
                    top.children.push(Node::Pi(t.to_string(), d.trim_start().to_string()));
                }
            }
        } else if p.starts("<!--") {
            p.i += 4;
            let c = p.until("-->")?;
            if let Some(top) = stack.last_mut() {
                top.children.push(Node::Comment(c.to_string()));
            }
        } else if p.starts("<![CDATA[") {
            p.i += 9;
            let c = p.until("]]>")?;
            match stack.last_mut() {
                Some(top) => push_text(top, c),
                None => return p.err("CDATA outside the root element"),
            }
        } else if p.starts("<!") {
            // DOCTYPE (with an optional internal subset)
            let mut depth = 0i32;
            while p.i < p.s.len() {
                let c = p.s.as_bytes()[p.i];
                p.i += 1;
                match c {
                    b'[' => depth += 1,
                    b']' => depth -= 1,
                    b'>' if depth <= 0 => break,
                    _ => {}
                }
            }
        } else if p.starts("</") {
            p.i += 2;
            let name = p.name()?.to_string();
            p.skip_ws();
            if !p.starts(">") {
                return p.err("expected '>'");
            }
            p.i += 1;
            let el = stack.pop().ok_or_else(|| format!("XML: unexpected </{name}>"))?;
            if el.name != name {
                return p.err(&format!("</{name}> closes <{}>", el.name));
            }
            match stack.last_mut() {
                Some(parent) => parent.children.push(Node::Element(el)),
                None => root = Some(el),
            }
        } else if p.starts("<") {
            p.i += 1;
            let name = p.name()?.to_string();
            let mut raw_attrs: Vec<(String, String)> = Vec::new();
            loop {
                p.skip_ws();
                if p.starts("/>") || p.starts(">") {
                    break;
                }
                let an = p.name()?.to_string();
                p.skip_ws();
                if !p.starts("=") {
                    return p.err(&format!("attribute {an} has no value"));
                }
                p.i += 1;
                p.skip_ws();
                let q = p.rest().chars().next().unwrap_or(' ');
                if q != '"' && q != '\'' {
                    return p.err("expected a quoted attribute value");
                }
                p.i += 1;
                let v = p.until(&q.to_string())?;
                if raw_attrs.iter().any(|(n, _)| *n == an) {
                    return p.err(&format!("duplicate attribute {an}"));
                }
                raw_attrs.push((an, decode(v, true)));
            }
            let empty = p.starts("/>");
            p.i += if empty { 2 } else { 1 };
            // namespace scope
            let parent_scope = stack.last().map(|e| e.scope.clone()).unwrap_or_else(|| base.clone());
            let decls: Vec<(String, String)> = raw_attrs
                .iter()
                .filter_map(|(n, v)| if n == "xmlns" { Some((String::new(), v.clone())) } else { n.strip_prefix("xmlns:").map(|p| (p.to_string(), v.clone())) })
                .collect();
            let scope = if decls.is_empty() {
                parent_scope
            } else {
                let mut m = (*parent_scope).clone();
                for (k, v) in decls {
                    if v.is_empty() {
                        m.remove(&k);
                    } else {
                        m.insert(k, v);
                    }
                }
                Rc::new(m)
            };
            let (prefix, local) = split_qname(&name);
            let ns = scope.get(&prefix).cloned().unwrap_or_default();
            if !prefix.is_empty() && ns.is_empty() {
                return p.err(&format!("undeclared prefix {prefix}:"));
            }
            let attrs = raw_attrs
                .into_iter()
                .map(|(n, v)| {
                    let (ap, al) = split_qname(&n);
                    let ans = if ap.is_empty() || ap == "xmlns" { String::new() } else { scope.get(&ap).cloned().unwrap_or_default() };
                    Attr { name: n, prefix: ap, local: al, ns: ans, value: v }
                })
                .collect();
            let el = Element { name, prefix, local, ns, attrs, children: Vec::new(), scope };
            if empty {
                match stack.last_mut() {
                    Some(parent) => parent.children.push(Node::Element(el)),
                    None => root = Some(el),
                }
            } else {
                stack.push(el);
            }
        } else {
            let r = p.rest();
            let n = r.find('<').unwrap_or(r.len());
            let t = &r[..n];
            p.i += n;
            match stack.last_mut() {
                Some(top) => push_text(top, &decode(t, false)),
                None if t.trim().is_empty() => {}
                None => return p.err("text outside the root element"),
            }
        }
        if root.is_some() && stack.is_empty() {
            // ignore what follows the root (comments / whitespace)
            let tail = p.rest().trim();
            if tail.is_empty() || tail.starts_with("<!--") || tail.starts_with("<?") {
                break;
            }
            return p.err("content after the root element");
        }
    }
    if !stack.is_empty() {
        return p.err(&format!("<{}> is not closed", stack.last().map(|e| e.name.as_str()).unwrap_or("")));
    }
    root.ok_or_else(|| "XML: no root element".into())
}

fn push_text(e: &mut Element, t: &str) {
    if let Some(Node::Text(prev)) = e.children.last_mut() {
        prev.push_str(t);
    } else {
        e.children.push(Node::Text(t.to_string()));
    }
}

// =========================================================================== serializer

pub fn esc_text(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

pub fn esc_attr(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('"', "&quot;").replace('\t', "&#9;").replace('\n', "&#10;").replace('\r', "&#13;")
}

/// Serialises an element as written (prefixes and namespace declarations kept as attributes).
pub fn to_string(e: &Element) -> String {
    let mut out = String::new();
    write(e, &mut out);
    out
}

fn write(e: &Element, out: &mut String) {
    out.push('<');
    out.push_str(&e.name);
    for a in &e.attrs {
        out.push(' ');
        out.push_str(&a.name);
        out.push_str("=\"");
        out.push_str(&esc_attr(&a.value));
        out.push('"');
    }
    if e.children.is_empty() {
        out.push_str("/>");
        return;
    }
    out.push('>');
    for c in &e.children {
        match c {
            Node::Element(x) => write(x, out),
            Node::Text(t) => out.push_str(&esc_text(t)),
            Node::Comment(c) => {
                out.push_str("<!--");
                out.push_str(c);
                out.push_str("-->");
            }
            Node::Pi(t, d) => {
                out.push_str("<?");
                out.push_str(t);
                if !d.is_empty() {
                    out.push(' ');
                    out.push_str(d);
                }
                out.push_str("?>");
            }
        }
    }
    out.push_str("</");
    out.push_str(&e.name);
    out.push('>');
}

// =========================================================================== exclusive c14n

fn c14n_text(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('\r', "&#xD;")
}

fn c14n_attr(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('"', "&quot;").replace('\t', "&#x9;").replace('\n', "&#xA;").replace('\r', "&#xD;")
}

/// Exclusive XML Canonicalization 1.0 (http://www.w3.org/2001/10/xml-exc-c14n#), without
/// comments and without an InclusiveNamespaces PrefixList, of `e` and its descendants.
pub fn exc_c14n(e: &Element) -> String {
    let mut out = String::new();
    c14n_el(e, &BTreeMap::new(), &mut out);
    out
}

fn c14n_el(e: &Element, rendered: &BTreeMap<String, String>, out: &mut String) {
    // namespaces visibly utilised by this element and its attributes
    let mut used: Vec<String> = vec![e.prefix.clone()];
    for a in &e.attrs {
        if !a.prefix.is_empty() && a.prefix != "xmlns" && a.prefix != "xml" && !used.contains(&a.prefix) {
            used.push(a.prefix.clone());
        }
    }
    let mut decls: BTreeMap<String, String> = BTreeMap::new();
    for p in used {
        if p == "xml" {
            continue;
        }
        let uri = e.scope.get(&p).cloned().unwrap_or_default();
        let prev = rendered.get(&p).cloned().unwrap_or_default();
        if p.is_empty() {
            if uri != prev {
                decls.insert(p, uri);
            }
        } else if rendered.get(&p) != Some(&uri) {
            decls.insert(p, uri);
        }
    }
    out.push('<');
    out.push_str(&e.name);
    for (p, uri) in &decls {
        if p.is_empty() {
            out.push_str(&format!(" xmlns=\"{}\"", c14n_attr(uri)));
        } else {
            out.push_str(&format!(" xmlns:{p}=\"{}\"", c14n_attr(uri)));
        }
    }
    let mut attrs: Vec<&Attr> = e.attrs.iter().filter(|a| a.name != "xmlns" && a.prefix != "xmlns").collect();
    attrs.sort_by(|a, b| (a.ns.as_str(), a.local.as_str()).cmp(&(b.ns.as_str(), b.local.as_str())));
    for a in attrs {
        out.push_str(&format!(" {}=\"{}\"", a.name, c14n_attr(&a.value)));
    }
    out.push('>');
    let mut next = rendered.clone();
    for (p, uri) in decls {
        next.insert(p, uri);
    }
    for c in &e.children {
        match c {
            Node::Element(x) => c14n_el(x, &next, out),
            Node::Text(t) => out.push_str(&c14n_text(t)),
            Node::Comment(_) => {}
            Node::Pi(t, d) => {
                out.push_str("<?");
                out.push_str(t);
                if !d.is_empty() {
                    out.push(' ');
                    out.push_str(d);
                }
                out.push_str("?>");
            }
        }
    }
    out.push_str("</");
    out.push_str(&e.name);
    out.push('>');
}

/// Pretty-prints XML (for display); returns the input when it doesn't parse.
pub fn pretty(src: &str) -> String {
    let Ok(root) = parse(src) else { return src.to_string() };
    let mut out = String::new();
    if src.trim_start().starts_with("<?xml") {
        if let Some(end) = src.find("?>") {
            out.push_str(src[..end + 2].trim());
            out.push('\n');
        }
    }
    pp(&root, 0, &mut out);
    out
}

fn pp(e: &Element, depth: usize, out: &mut String) {
    let ind = "   ".repeat(depth);
    out.push_str(&ind);
    out.push('<');
    out.push_str(&e.name);
    for a in &e.attrs {
        out.push_str(&format!(" {}=\"{}\"", a.name, esc_attr(&a.value)));
    }
    let only_text = e.children.iter().all(|c| matches!(c, Node::Text(_)));
    if e.children.is_empty() || (only_text && e.text().is_empty()) {
        out.push_str("/>\n");
        return;
    }
    if only_text {
        out.push('>');
        out.push_str(&esc_text(&e.text()));
        out.push_str(&format!("</{}>\n", e.name));
        return;
    }
    out.push_str(">\n");
    for c in &e.children {
        match c {
            Node::Element(x) => pp(x, depth + 1, out),
            Node::Text(t) if !t.trim().is_empty() => {
                out.push_str(&"   ".repeat(depth + 1));
                out.push_str(&esc_text(t.trim()));
                out.push('\n');
            }
            Node::Comment(c) => out.push_str(&format!("{}<!--{c}-->\n", "   ".repeat(depth + 1))),
            _ => {}
        }
    }
    out.push_str(&ind);
    out.push_str(&format!("</{}>\n", e.name));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_namespaces_entities() {
        let x = r#"<?xml version="1.0"?>
<!DOCTYPE foo [ <!ENTITY x "y"> ]>
<s:Envelope xmlns:s="urn:s" xmlns="urn:d"><s:Body a="1&amp;2&#10;" b='x	y'><m:op xmlns:m="urn:m"><v>&lt;tag&gt; &#x41;<![CDATA[<raw>]]></v><e/></m:op><!-- c --></s:Body></s:Envelope>"#;
        let r = parse(x).unwrap();
        assert_eq!((r.ns.as_str(), r.local.as_str()), ("urn:s", "Envelope"));
        let body = r.child("urn:s", "Body").unwrap();
        assert_eq!(body.attr("a"), Some("1&2\n"));
        assert_eq!(body.attr("b"), Some("x y"));
        let op = body.child("urn:m", "op").unwrap();
        let v = op.child("urn:d", "v").unwrap();
        assert_eq!(v.text(), "<tag> A<raw>");
        assert_eq!(op.resolve_qname("m:Foo"), ("urn:m".to_string(), "Foo".to_string()));
        assert_eq!(r.leaves().iter().map(|e| e.local.as_str()).collect::<Vec<_>>(), vec!["v", "e"]);
        assert!(parse("<a><b></a>").is_err());
        assert!(parse("<p:a/>").is_err());
        // round trip through the serializer keeps the canonical form
        assert_eq!(exc_c14n(&parse(&to_string(&r)).unwrap()), exc_c14n(&r));
    }

    #[test]
    fn exclusive_c14n_rules() {
        // namespace declarations only where visibly used, attributes sorted by (ns, local),
        // empty elements expanded, comments dropped, special characters escaped.
        let x = "<s:Envelope xmlns:s=\"urn:s\" xmlns:unused=\"urn:u\" xmlns:wsu=\"urn:wsu\"><s:Body wsu:Id=\"b1\" z=\"2\" a=\"1\"><m:x xmlns:m=\"urn:m\" xmlns=\"urn:d\"><y q=\"&quot;\t\">a &amp; b &gt;<!--no--></y><z/></m:x></s:Body></s:Envelope>";
        let r = parse(x).unwrap();
        let body = r.child("urn:s", "Body").unwrap();
        assert_eq!(
            exc_c14n(body),
            "<s:Body xmlns:s=\"urn:s\" xmlns:wsu=\"urn:wsu\" a=\"1\" z=\"2\" wsu:Id=\"b1\"><m:x xmlns:m=\"urn:m\"><y xmlns=\"urn:d\" q=\"&quot; \">a &amp; b &gt;</y><z xmlns=\"urn:d\"></z></m:x></s:Body>"
        );
    }
}
