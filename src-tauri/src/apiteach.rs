//! "Let the API teach you": send an almost empty request, read what the server complains about,
//! add or change exactly that, and repeat until it accepts. The result is a valid request for an
//! endpoint nobody documented, and the list of its fields with the rules the server gave away.
//!
//! Every answer is read twice: as data (the usual shapes of validation errors, from Laravel,
//! ASP.NET, Rails, Django, Spring, FastAPI, Zod, Joi, Ajv, Go …) and as plain sentences ("email is
//! required", "must be one of: a, b"). Values are only changed for a reason the server gave.

use std::collections::HashSet;
use std::sync::OnceLock;

use regex::{Captures, Regex};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use tauri::Emitter;

use crate::apidoc::{guess, text_of};
use crate::apisend::{self, Got, Who};
use crate::engine::Engine;
use crate::http::{Head, Target};

// ---------------------------------------------------------------------------- reading complaints

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Missing,
    Type(String),
    Format(String),
    OneOf(Vec<Value>),
    Min(f64),
    Max(f64),
    MinLen(usize),
    MaxLen(usize),
    MinItems(usize),
    Pattern(String),
    Unknown,
    SameAs(String),
    Taken,
    NotFound,
    Future,
    Past,
    Invalid,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Problem {
    /// empty: the server didn't say which field
    pub path: Vec<String>,
    /// body · query · header, when the server says it
    pub loc: Option<&'static str>,
    pub kinds: Vec<Kind>,
    pub said: String,
}

fn re(cell: &'static OnceLock<Regex>, p: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(p).unwrap())
}
macro_rules! rx {
    ($p:expr) => {{
        static R: OnceLock<Regex> = OnceLock::new();
        re(&R, $p)
    }};
}

const MSG_KEYS: &[&str] = &["msg", "message", "defaultmessage", "detail", "description", "error", "reason", "errormessage", "error_description", "title", "text", "err", "cause", "exception", "debugmessage"];
const FIELD_KEYS: &[&str] = &["field", "param", "path", "property", "propertyname", "propertypath", "loc", "instancepath", "datapath", "pointer", "attribute", "parameter", "key", "fieldname", "member", "membernames", "argument", "column", "name", "target", "source"];
const LIST_KEYS: &[&str] = &["options", "allowedvalues", "enum_values", "allowed", "values", "choices", "accepted", "valids", "expected_values", "acceptedvalues", "validvalues"];
const NOT_FIELDS: &[&str] = &[
    "error", "errors", "message", "messages", "detail", "details", "code", "status", "statuscode", "title", "type", "traceid", "trace_id", "requestid", "request_id", "timestamp", "path", "success", "ok", "instance", "method", "msg", "description", "reason", "stack", "trace", "exception", "help", "documentation_url", "data", "result", "violations", "issues", "validation", "invalid_params", "invalidparams", "fielderrors", "field_errors", "formerrors", "validationerrors", "validation_errors", "fields", "failures", "problems", "url", "cause", "name", "value", "location", "_errors", "non_field_errors", "body", "payload", "modelstate", "extensions", "meta", "_embedded", "error_description", "errormessage", "params",
];

/// "$.items[0].sku", "/items/0/sku", "body.items.0.sku" → items, 0, sku
pub fn split_path(s: &str) -> Vec<String> {
    let s = s.trim().trim_matches(['"', '\'', '`', '“', '”', '‘', '’']);
    let s = s.strip_prefix("#/").unwrap_or(s).trim_start_matches('$');
    let mut v: Vec<String> = Vec::new();
    let mut cur = String::new();
    let seps: &[char] = if s.starts_with('/') { &['/', '['] } else { &['.', '[', '/'] };
    for c in s.chars() {
        if seps.contains(&c) {
            if !cur.is_empty() {
                v.push(std::mem::take(&mut cur));
            }
        } else if !matches!(c, ']' | '"' | '\'') {
            cur.push(c);
        }
    }
    if !cur.trim().is_empty() {
        v.push(cur.trim().to_string());
    }
    v
}

/// Takes "body" / "query" / "data.attributes" wrappers off the front.
fn place(mut p: Vec<String>) -> (Vec<String>, Option<&'static str>) {
    let mut loc = None;
    if p.len() > 1 || p.first().is_some_and(|f| matches!(f.as_str(), "body" | "query" | "header" | "headers")) {
        loc = match p[0].to_ascii_lowercase().as_str() {
            "body" | "requestbody" | "json" | "form" => Some("body"),
            "query" | "querystring" => Some("query"),
            "header" | "headers" => Some("header"),
            _ => None,
        };
        if loc.is_some() {
            p.remove(0);
        }
    }
    (p, loc)
}

fn norm(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_lowercase()
}

fn unquote(s: &str) -> String {
    s.trim().trim_matches(|c: char| "\"'`“”‘’[](){}".contains(c)).trim_end_matches(['.', ',', ';']).trim_matches(|c: char| "\"'`“”‘’".contains(c)).trim().to_string()
}

/// "a, b or c" · "['a', 'b']" · "'a' | 'b'"
fn word_list(s: &str) -> Vec<Value> {
    let s = s.trim().trim_start_matches([':', ' ', '=']);
    let quoted: Vec<String> = rx!(r#"["'`“‘]([^"'`”’]{0,60})["'`”’]"#).captures_iter(s).map(|c| c[1].to_string()).collect();
    let items: Vec<String> = if quoted.len() > 1 || (quoted.len() == 1 && !s.contains(',')) {
        quoted
    } else {
        // the sentence ends at the full stop, the list at its bracket
        let s = match s.find(['[', '(', '{']) {
            Some(a) if a < 2 => s[a + 1..].split([']', ')', '}']).next().unwrap_or("").to_string(),
            _ => rx!(r"\.(\s|$)|;").split(s).next().unwrap_or("").to_string(),
        };
        rx!(r"(?i)\s*(?:,\s*(?:or|and)\s+|,|\||/|\s+or\s+|\s+and\s+)\s*").split(&s).map(unquote).collect()
    };
    let v: Vec<Value> = items
        .into_iter()
        .filter(|x| !x.is_empty() && x.len() <= 60 && x.split_whitespace().count() <= 4)
        .map(|x| if x == "null" { Value::Null } else { x.parse::<i64>().map(|n| json!(n)).unwrap_or(json!(x)) })
        .filter(|v| !v.is_null())
        .take(100)
        .collect();
    v
}

fn type_word(s: &str) -> Option<Kind> {
    let l = s.to_ascii_lowercase();
    let t = |x: &str| Some(Kind::Type(x.into()));
    let f = |x: &str| Some(Kind::Format(x.into()));
    let w = |p: &str| Regex::new(&format!(r"(?:^|[^a-z0-9]){p}(?:[^a-z0-9]|$)")).is_ok_and(|r| r.is_match(&l));
    if w("e-?mail(?: address)?") {
        return f("email");
    }
    if w("(?:uuid|guid)(?:v?\\d)?") {
        return f("uuid");
    }
    if w("(?:https? )?ur[il]") || w("web address") {
        return f("url");
    }
    if w("(?:date-?time|datetime|timestamp|rfc ?3339|offsetdatetime|localdatetime|instant)") || w("iso ?-?8601(?: date ?-?time)?") && !w("date") {
        return f("date-time");
    }
    if w("iso ?-?8601") || w("(?:local)?dates?") || w("yyyy-mm-dd") {
        return f("date");
    }
    if w("phone(?: number)?") || w("e\\.?164") {
        return f("phone");
    }
    if w("ip(?:v4)?(?: address)?") {
        return f("ipv4");
    }
    if w("base ?64") {
        return f("base64");
    }
    if w("(?:iso ?4217|currency code)") {
        return f("currency");
    }
    if w("(?:iso ?3166(?:-1)?|country code|alpha-?2)") {
        return f("country");
    }
    if w("(?:integers?|int(?:32|64)?|whole number|u?i(?:32|64|16|8)|u(?:32|64|16|8)|usize|long|bigint)") {
        return t("integer");
    }
    if w("(?:numbers?|numeric|decimal|float(?:32|64)?|double|bigdecimal|f64|f32)") {
        return t("number");
    }
    if w("(?:bool(?:ean)?|true or false)") {
        return t("boolean");
    }
    if w("(?:arrays?|lists?|arraylist|sequence|slice|collection)") {
        return t("array");
    }
    if w("(?:objects?|dict(?:ionary)?|map|hash|struct|json object)") {
        return t("object");
    }
    if w("(?:strings?|str|text)") {
        return t("string");
    }
    None
}

/// What a sentence (and the machine code next to it) asks for.
pub fn read_message(msg: &str, code: &str) -> Vec<Kind> {
    let l = msg.to_ascii_lowercase();
    let l = l.trim();
    let c = code.to_ascii_lowercase();
    let n = |s: &str| s.replace([',', '_'], "").parse::<f64>().unwrap_or(0.0);
    let mut out = Vec::new();

    if rx!(r"unknown|unrecogni[sz]ed|unexpected (?:field|property|parameter|key|argument|attribute)|additional propert|should not exist|extra (?:inputs?|fields?|keys?)|not permitted|extraneous|not an? (?:allowed|permitted|valid) (?:field|property|parameter)|is not allowed$").is_match(l) && !rx!(r"null|empty|blank|value|unknown (?:type|format|error)|allowed values").is_match(l)
        || rx!(r"^(?:unrecognized_keys|extra_forbidden|additionalproperties|value_error\.extra|object\.unknown|whitelistvalidation)$").is_match(&c)
    {
        return vec![Kind::Unknown];
    }
    if rx!(r"already (?:exists?|taken|in use|registered|been|used)|must be unique|not unique|duplicate|is taken").is_match(l) || c == "unique" || c.ends_with("unique") {
        return vec![Kind::Taken];
    }
    // a list of allowed values
    // unquoted words only count as a list after a phrase that announces one
    let bare = rx!(r#"(?i)(?:one of the following(?: values)?|(?:any|one) of(?: the allowed values)?|(?:allowed|valid|accepted|possible|permitted|supported|available)(?: (?:values|options|types|choices))?\s*(?:are|is|:)|(?:allowed|valid|accepted|possible|permitted|supported|available) (?:values|options|choices)|choose from|must be either)\s*[:=]?\s*((?:\[|\(|\{|["'`“‘]).+|[\w-]+(?:\s*(?:,|\|)\s*[\w-]+)+(?:,?\s+(?:or|and)\s+[\w-]+)?|[\w-]+\s+or\s+[\w-]+)"#).captures(msg);
    if let Some(m) = bare.or_else(|| rx!(r#"(?i)(?:enum class|variants?|must be in|be in|must be|should be|valid)\s*[:=]?\s*((?:\[|\(|\{|["'`“‘]).+)"#).captures(msg)) {
        let list = word_list(&m[1]);
        // "must be greater than or equal to 1" has no list in it
        if list.len() > 1 || (list.len() == 1 && rx!(r#"["'`“‘\[]"#).is_match(&m[1]) && !rx!(r"(?i)pattern|regex|format|match").is_match(msg)) {
            out.push(Kind::OneOf(list));
        }
    }
    if out.is_empty() {
        if let Some(m) = rx!(r#"(?i)expected ((?:'[^']+'|"[^"]+")(?:\s*(?:\||,|or)\s*(?:'[^']+'|"[^"]+"))+)"#).captures(msg) {
            out.push(Kind::OneOf(word_list(&m[1])));
        }
    }
    // the same text twice
    if let Some(m) = rx!(r#"(?i)(?:must match|same as|must be the same as|must equal|must be equal to|does(?: not|n't) match|do(?: not|n't) match)\s+(?:the )?["'`]?([a-z_][\w ]{2,30})"#).captures(msg) {
        if !rx!(r"(?i)pattern|regex|format|expression|require|schema|expected|type").is_match(&m[1]) {
            out.push(Kind::SameAs(m[1].trim().to_string()));
        }
    } else if rx!(r"confirmation (?:does not|doesn't|must) match|passwords? (?:do not|don't|must) match").is_match(l) || c == "confirmed" {
        out.push(Kind::SameAs(String::new()));
    }
    // how long, how many, how big
    let len = rx!(r"char|letter|digits?\b|length|long\b|short|symbols?\b|size").is_match(l) || c.contains("length") || c.contains("string");
    let items = rx!(r"\bitems?\b|elements?|entries|at least one\b").is_match(l) || c.contains("minitems") || c.contains("list.");
    let num = r"(-?\d[\d_,]*(?:\.\d+)?)";
    let min = |x: f64, out: &mut Vec<Kind>, strict: bool| {
        out.push(if items && !len { Kind::MinItems(x.max(1.0) as usize) } else if len { Kind::MinLen((if strict { x + 1.0 } else { x }).max(0.0) as usize) } else { Kind::Min(if strict { x + 1.0 } else { x }) })
    };
    let max = |x: f64, out: &mut Vec<Kind>, strict: bool| {
        if !items || len {
            out.push(if len { Kind::MaxLen((if strict { x - 1.0 } else { x }).max(0.0) as usize) } else { Kind::Max(if strict { x - 1.0 } else { x }) })
        }
    };
    static BETWEEN: OnceLock<Regex> = OnceLock::new();
    static ATLEAST: OnceLock<Regex> = OnceLock::new();
    static MORE: OnceLock<Regex> = OnceLock::new();
    static ATMOST: OnceLock<Regex> = OnceLock::new();
    static LESS: OnceLock<Regex> = OnceLock::new();
    if let Some(m) = re(&BETWEEN, &format!(r"(?:between|from|range)\s*[\[(]?\s*{num}\s*(?:and|to|-|,|\.\.)\s*{num}")).captures(l) {
        min(n(&m[1]), &mut out, false);
        max(n(&m[2]), &mut out, false);
    } else {
        if let Some(m) = re(&ATLEAST, &format!(r"(?:at least|minimum(?: length| value)?(?: is| of|:)?|min(?:imum)?[ :=]|no less than|not be less than|not be (?:shorter|smaller|lower) than|not have fewer than|(?:greater|longer|more|larger|higher|bigger) than or equal to|>=|have a length of at least|exceeds? or equals?)\s*{num}")).captures(l) {
            min(n(&m[1]), &mut out, false);
        } else if let Some(m) = re(&MORE, &format!(r"(?:greater than|longer than|more than|larger than|higher than|exceed|above|(?:^|[^<])>)\s*{num}")).captures(l) {
            if !rx!(r"not (?:be |have )?(?:greater|longer|more|larger|higher)|no (?:longer|more|greater)|(?:not|n't) exceed").is_match(l) {
                min(n(&m[1]), &mut out, true);
            }
        }
        if let Some(m) = re(&ATMOST, &format!(r"(?:at most|maximum(?: length| value)?(?: is| of|:)?|max(?:imum)?[ :=]|no more than|no (?:longer|greater|larger) than|not (?:be )?(?:exceed|greater than|longer than|more than|larger than)|not have more than|(?:less|shorter|smaller|lower|fewer) than or equal to|<=|up to)\s*{num}")).captures(l) {
            max(n(&m[1]), &mut out, false);
        } else if let Some(m) = re(&LESS, &format!(r"(?:less than|shorter than|smaller than|lower than|below|fewer than)\s*{num}")).captures(l) {
            if !rx!(r"not (?:be |have )?(?:less|shorter|smaller|lower|fewer)|no less").is_match(l) {
                max(n(&m[1]), &mut out, true);
            }
        }
        if out.is_empty() {
            if let Some(m) = rx!(r"(?:exactly|length must be|must be) (\d{1,4}) (?:char|digit|letter|symbol)").captures(l) {
                let x = n(&m[1]) as usize;
                out.push(Kind::MinLen(x));
                out.push(Kind::MaxLen(x));
            }
        }
    }
    if rx!(r"\bpositive\b").is_match(l) && !l.contains("non-") {
        out.push(Kind::Min(1.0));
    }
    if rx!(r"in the future|future date|must be after|later than|must be upcoming").is_match(l) {
        out.push(Kind::Future);
    } else if rx!(r"in the past|past date|must be before|earlier than").is_match(l) {
        out.push(Kind::Past);
    }
    if let Some(m) = rx!(r#"(?i)(?:pattern|regex|regular expression|format)\s*(?:is|of|:|=)?\s*["'`/]?(\^?[^"'`]*(?:\[|\\d|\\w|\{\d)[^"'`]*?)["'`/]?$"#).captures(msg) {
        out.push(Kind::Pattern(m[1].trim().trim_end_matches('/').to_string()));
    }
    // "expected string, received undefined": the part after it is what we sent
    let want = rx!(r"(?i),?\s*(?:but )?(?:received|got|found|was given|instead|but was|given)\b.*$").replace(msg, "").into_owned();
    let want = rx!(r"(?i)\bfrom (?:string|number|object|array|boolean|integer|null|start_\w+)\b.*$").replace(&want, "").into_owned();
    // the name of the missing field says nothing about its type
    let want = rx!(r#"(?i)missing (?:required )?(?:field|property|parameter|key)s?:? ["'`][^"'`]+["'`].*$"#).replace(&want, "").into_owned();
    let none = rx!(r"undefined|none\b|null\b").is_match(&l[want.len().min(l.len())..].to_string()) && l.len() > want.len();
    let missing = none
        || rx!(r"required|missing|(?:must|should) be (?:provided|present|specified|set|supplied|filled|defined)|(?:can ?not|can't|can’t|may not|must not|should not|shouldn't|mustn't|not) be (?:blank|null|empty|nil|undefined|none)|not (?:null|empty|blank)|is (?:empty|blank|null|undefined|absent)|^(?:please )?(?:provide|enter|specify|supply|include|select|choose|fill)|\bno \w+(?: \w+)? (?:was |has been )?(?:provided|given|specified|supplied|sent|found)|doesn't have a default|not[- ]null constraint|needs? to be (?:provided|specified|set)|expected .* to be (?:defined|present)").is_match(l)
        || rx!(r"^(?:required|missing|value_error\.missing|any\.required|notnull|notblank|notempty|presence|blank|null|isnotempty|isdefined|missing_field|field_required|required_field|parameter_missing)$").is_match(&c);
    if missing {
        out.insert(0, Kind::Missing);
    }
    if !out.iter().any(|k| matches!(k, Kind::OneOf(_) | Kind::Pattern(_) | Kind::SameAs(_))) {
        // the name of the field is often a type word itself ("date is required")
        let about = if missing && !none && !rx!(r"(?i)\b(?:valid|must be an?|expected|as an?|type)\b").is_match(&want) { "" } else { want.as_str() };
        let after = rx!(r"(?i)(?:must be|should be|be an?|expected|expecting|not an?|is not|not a valid|valid|of type|as|into|parse|type|convert(?:ed)? to|format)\b(.*)$").captures(about).map(|m| m[1].to_string()).unwrap_or_default();
        if let Some(k) = type_word(&after).or_else(|| type_word(&c.replace(['_', '.'], " "))).filter(|_| out.iter().all(|k| !matches!(k, Kind::MinLen(_) | Kind::MaxLen(_) | Kind::MinItems(_))) || !after.is_empty() && !len && !items) {
            if !out.contains(&k) {
                out.push(k);
            }
        }
    }
    if out.is_empty() && rx!(r"(?:does not|doesn't|do not|don't) exist|not found|no such|not exist|cannot find|can't find|could not (?:be found|find)|invalid \w*(?:id|reference)\b|selected \w+(?: \w+)? is invalid|foreign key").is_match(l) {
        out.push(Kind::NotFound);
    }
    if out.is_empty() {
        out.push(Kind::Invalid);
    }
    out
}

const STOP: &[&str] = &["request", "body", "payload", "json", "input", "data", "this", "it", "value", "you", "there", "field", "fields", "validation", "request body", "parameter", "parameters", "property", "content", "content type", "content-type", "one", "all", "some", "server", "method", "resource", "the", "a", "an", "error", "bad request", "user input", "following", "type", "token", "authentication", "authorization", "login", "http", "url", "route", "page", "string", "number", "integer", "object", "array", "boolean", "date", "valid", "invalid", "unknown", "id must", "that", "your", "please", "not", "is", "at least one"];

fn field_ok(s: &str) -> bool {
    let l = s.trim().to_ascii_lowercase();
    // "The given data was invalid" is about no field in particular
    let vague = l.contains(' ') && l.split_whitespace().last().is_some_and(|w| matches!(w, "data" | "request" | "body" | "input" | "payload" | "fields" | "values" | "parameters" | "errors" | "error" | "json"));
    !l.is_empty() && l.len() <= 60 && !vague && !STOP.contains(&l.as_str()) && l.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || c == '$' || c == '/') && l.split_whitespace().count() <= 3 && !l.contains('(') && !l.contains(':')
}

/// Field names a sentence talks about.
/// A value for the list of steps. "1" keeps its quotes, so it differs from 1.
fn shown(v: &Value) -> String {
    match v {
        Value::String(s) if s.is_empty() || serde_json::from_str::<Value>(s).is_ok() => format!("\"{s}\""),
        _ => text_of(v).chars().take(60).collect(),
    }
}

fn fields_in(msg: &str) -> Vec<Vec<String>> {
    let one = |s: &str| -> Option<Vec<Vec<String>>> { field_ok(&unquote(s)).then(|| vec![split_path(&unquote(s))]) };
    let many = |s: &str| -> Option<Vec<Vec<String>>> {
        let l: Vec<Vec<String>> = word_list(s).iter().map(text_of).filter(|x| field_ok(x)).map(|x| split_path(&x)).collect();
        (!l.is_empty()).then_some(l)
    };
    // Jackson: … (through reference chain: Order["address"]->Address["zip"])
    if let Some(i) = msg.find("reference chain") {
        let p: Vec<String> = rx!(r#"\["([^"]+)"\]|\[(\d+)\]"#).captures_iter(&msg[i..]).map(|c| c.get(1).or(c.get(2)).map(|m| m.as_str().to_string()).unwrap_or_default()).collect();
        if !p.is_empty() {
            return vec![p];
        }
    }
    let c = |r: &Regex| r.captures(msg).map(|c: Captures| c.iter().skip(1).flatten().map(|m| m.as_str().to_string()).collect::<Vec<_>>());
    // words that usually speak about the request, used here as the name of a field
    if let Some(m) = c(rx!(r#"(?i)^(?:the )?["'`“‘]?(type|date|url|page|content|data|number|token|method|value|server|route|object)["'`”’]?(?: (?:field|parameter))? (?:is|was|are|must be one of|must be in|can ?not be|can't be|may not be|must not be|should not be|has to be|needs to be)\b"#)) {
        return vec![vec![m[0].clone()]];
    }
    if let Some(m) = c(rx!(r"(?i)Go struct field (?:\w+\.)?([\w.]+)")) {
        return one(&m[0]).unwrap_or_default();
    }
    if let Some(m) = c(rx!(r"(?i)Key: '([\w.\[\]]+)' Error")) {
        // the struct's own name comes first
        let mut p = split_path(&m[0]);
        if p.len() > 1 {
            p.remove(0);
        }
        return vec![p.into_iter().map(|s| lower_first(&s)).collect()];
    }
    if let Some(m) = c(rx!(r#"(?i)param is missing or the value is empty(?: or invalid)?:\s*(\w+)"#)) {
        return one(&m[0]).unwrap_or_default();
    }
    if let Some(m) = c(rx!(r#"(?i)(?:missing|required|mandatory|unknown|unrecogni[sz]ed|unexpected|invalid|extra|provide|specify)\s+(?:(?:the|these|following|required|mandatory|request|query|body|path|header|creator|form|json|input)\s+)*(?:fields?|parameters?|params?|propert(?:y|ies)|attributes?|arguments?|keys?|values?|columns?)(?:\s*\(s\))?(?:\s+(?:for|are|is|in the (?:request )?body|in body))?\s*[:=]?\s*(["'`“‘\[]?[A-Za-z_$][^;]*)$"#)) {
        let tail = m[0].trim();
        // "Required request parameter 'x' for method parameter type String is not present"
        let q = rx!(r#"^\[?\s*["'`“‘]([^"'`”’]+)["'`”’]"#).captures(tail).map(|x| x[1].to_string());
        let list = if tail.contains(',') || tail.contains(" and ") { many(tail) } else { None };
        if let Some(l) = list.or_else(|| q.and_then(|q| one(&q))).or_else(|| one(rx!(r"[\s.]").split(tail).next().unwrap_or(""))) {
            return l;
        }
    }
    if let Some(m) = c(rx!(r#"(?i)(?:required|missing|unknown|unrecogni[sz]ed|column|field|property|parameter|attribute|argument|header)\s+(?:\w+\s+)?["'`“‘]([^"'`”’]{1,60})["'`”’]"#)) {
        if let Some(l) = one(&m[0]) {
            return l;
        }
    }
    // "email: must not be blank"
    if let Some(m) = c(rx!(r"^\s*([A-Za-z_][\w.\[\]-]{0,50})\s*:\s+\S")) {
        if let Some(l) = one(&m[0]) {
            return l;
        }
    }
    // "email and password are required"
    if let Some(m) = c(rx!(r#"(?i)^(?:both |the |your |fields? )*((?:["'`“]?[\w.-]+["'`”]?\s*(?:,\s*(?:and\s+)?|\s+and\s+|\s*&\s*|\s*/\s*))+["'`“]?[\w.-]+["'`”]?)(?: fields?)? (?:are|is|must|can|should|cannot|required|missing)\b"#)) {
        if let Some(l) = many(&m[0]) {
            return l;
        }
    }
    if let Some(m) = c(rx!(r#"(?i)^(?:invalid input:?\s*)?(?:the |your |a |an |field |parameter |property |value of |value for )*["'`“‘]?([A-Za-z_$/][\w.\[\]/$-]*(?:\s+[\w-]+){0,2}?)["'`”’]?(?:\s+(?:field|parameter|property|value|attribute|key))?\s+(?:(?:is|are|was|must|should|shall|cannot|can't|can’t|can|may|needs?|has|have|does|do|doesn't|already|length|size|not|required|missing|contains?|expects?|expected)\b|:)"#)) {
        if let Some(l) = one(&m[0]) {
            return l;
        }
    }
    if let Some(m) = c(rx!(r#"(?i)(?:provide|enter|specify|supply|include|send|select|choose|fill in|missing|invalid|no|bad|wrong|incorrect)\s+(?:an? |your |the |valid |value for |format for |format of |required )*["'`“‘]?([A-Za-z_][\w.\[\]-]*(?:\s+[\w-]+){0,2}?)["'`”’]?(?:\s+(?:field|parameter|value|format|was|is|provided|given|specified|supplied|sent|found|has been|in)\b.*)?[.!]?$"#)) {
        if let Some(l) = one(&m[0]) {
            return l;
        }
    }
    Vec::new()
}

fn lower_first(s: &str) -> String {
    // "ID" → "id", "UserID" → "userID"
    if s.len() <= 3 && s.chars().all(|c| c.is_ascii_uppercase()) {
        return s.to_ascii_lowercase();
    }
    let mut c = s.chars();
    c.next().map(|f| f.to_ascii_lowercase().to_string() + c.as_str()).unwrap_or_default()
}

fn from_text(msg: &str, code: &str, path: Vec<String>, loc: Option<&'static str>, out: &mut Vec<Problem>) {
    let msg = msg.trim();
    if msg.is_empty() || msg.len() > 6000 {
        return;
    }
    // several complaints in one text
    if msg.contains('\n') && path.is_empty() {
        for l in msg.lines().take(40) {
            from_text(l, code, Vec::new(), loc, out);
        }
        return;
    }
    if path.is_empty() && msg.len() > 40 {
        let parts: Vec<&str> = rx!(r#"(?:[.;]\s+|,\s+)(?:["'`“]?[A-Za-z_][\w.]*["'`”]?\s+(?:is|must|should|cannot|can't|may|has|field)\b)"#).find_iter(msg).map(|m| m.start()).chain([msg.len()]).scan(0, |a, b| {
            let s = &msg[*a..b];
            *a = b;
            Some(s.trim_matches(|c: char| c == '.' || c == ';' || c == ',' || c.is_whitespace()))
        }).filter(|s| !s.is_empty()).collect();
        if parts.len() > 1 {
            for p in parts {
                from_text(p, code, Vec::new(), loc, out);
            }
            return;
        }
    }
    // Go's validator names the rule: … failed on the 'email' tag
    let tag = rx!(r"failed on the '(\w+)' tag").captures(msg).map(|m| m[1].to_string());
    let code = tag.as_deref().unwrap_or(code);
    let kinds = match code {
        "eqfield" => vec![Kind::SameAs(String::new())],
        "required" if tag.is_some() => vec![Kind::Missing],
        "email" | "uuid" | "url" | "e164" | "datetime" | "numeric" | "number" | "boolean" if tag.is_some() => type_word(if code == "e164" { "phone" } else { code }).into_iter().collect(),
        _ => read_message(msg, code),
    };
    let said: String = msg.chars().take(300).collect();
    if !path.is_empty() {
        out.push(Problem { path, loc, kinds, said });
        return;
    }
    let loc = loc.or(if rx!(r"(?i)query (?:string |parameter|param)|url parameter|request parameter").is_match(msg) { Some("query") } else if rx!(r"(?i)\bheader\b").is_match(msg) { Some("header") } else { None });
    let mut names = fields_in(msg);
    // Rails wants a whole object under this name
    let kinds = if msg.to_ascii_lowercase().starts_with("param is missing or the value is empty") { vec![Kind::Missing, Kind::Type("object".into())] } else { kinds };
    if names.is_empty() {
        // only worth keeping when it says something about a value
        if kinds != vec![Kind::Invalid] {
            out.push(Problem { path: Vec::new(), loc, kinds, said });
        }
        return;
    }
    names.dedup();
    for p in names {
        let (p, l2) = place(p);
        out.push(Problem { path: p, loc: loc.or(l2), kinds: kinds.clone(), said: said.clone() });
    }
}

fn path_value(v: &Value) -> Option<Vec<String>> {
    match v {
        Value::String(s) if !s.is_empty() && s.len() < 120 && (!s.contains(' ') || s.split(' ').count() <= 3) => Some(split_path(s)),
        Value::Array(a) if !a.is_empty() && a.iter().all(|x| x.is_string() || x.is_number()) => Some(a.iter().map(text_of).collect()),
        Value::Object(o) => o.get("pointer").or_else(|| o.get("parameter")).and_then(path_value),
        _ => None,
    }
}

fn walk(v: &Value, prefix: &[String], listed: bool, out: &mut Vec<Problem>, depth: usize) {
    if depth > 8 || out.len() > 200 {
        return;
    }
    match v {
        Value::Array(a) => {
            for x in a.iter().take(100) {
                match x {
                    Value::String(s) => from_text(s, "", prefix.to_vec(), None, out),
                    _ => walk(x, prefix, listed, out, depth + 1),
                }
            }
        }
        Value::Object(o) => {
            let get = |keys: &[&str]| keys.iter().find_map(|k| o.iter().find(|(n, v)| n.to_ascii_lowercase() == *k && !v.is_null()).map(|x| x.1));
            // one complaint: a sentence together with the field it is about
            let msg = MSG_KEYS.iter().find_map(|k| o.iter().find(|(n, v)| n.to_ascii_lowercase() == *k && v.is_string())).map(|(_, v)| text_of(v));
            let field = if msg.is_some() || get(&["keyword", "code", "type", "kind", "rule", "tag"]).is_some() { FIELD_KEYS.iter().find_map(|k| o.iter().find(|(n, _)| n.to_ascii_lowercase() == *k).and_then(|(_, v)| path_value(v))) } else { None };
            let code = get(&["keyword", "code", "type", "validatorkey", "rule", "tag", "kind", "constraint"]).map(text_of).unwrap_or_default();
            let ajv = o.get("params").and_then(|p| p.get("missingProperty").or_else(|| p.get("additionalProperty"))).and_then(Value::as_str);
            // "path": "/api/orders" next to a message is the address, not a field
            let field = field.filter(|f| ajv.is_some() || o.get("source").is_some_and(Value::is_object) || !(o.contains_key("timestamp") || o.contains_key("status")) || f.len() == 1 && !text_of(get(&["path"]).unwrap_or(&Value::Null)).starts_with('/'));
            let nested = o.values().any(|x| x.is_object() || x.as_array().is_some_and(|a| a.iter().any(|y| y.is_object() || y.is_string())));
            if let Some(mut p) = field.or(ajv.map(|_| Vec::new())) {
                if let Some(a) = ajv {
                    p.push(a.to_string());
                }
                let mut loc = o.get("location").or_else(|| o.get("in")).and_then(Value::as_str).and_then(|l| match l.to_ascii_lowercase().as_str() {
                    "body" => Some("body"),
                    "query" | "querystring" | "url" => Some("query"),
                    "header" | "headers" => Some("header"),
                    _ => None,
                });
                if o.get("source").and_then(|s| s.get("parameter")).is_some() {
                    loc = Some("query");
                }
                let (p, l2) = place(p);
                let loc = loc.or(l2);
                let text = msg.clone().unwrap_or_default();
                let mut kinds = if text.is_empty() { read_message("", &code) } else { read_message(&text, &code) };
                // values listed as data: { options: ["a", "b"] }, { params: { allowedValues: [...] } }, { ctx: { expected: "'a' or 'b'" } }
                for src in [Some(v), o.get("params"), o.get("ctx"), o.get("context"), o.get("args")].into_iter().flatten() {
                    for (k, x) in src.as_object().into_iter().flatten() {
                        let k = k.to_ascii_lowercase();
                        if LIST_KEYS.contains(&k.as_str()) {
                            if let Some(a) = x.as_array().filter(|a| !a.is_empty() && a.iter().all(|y| !y.is_object() && !y.is_array())) {
                                kinds.retain(|k| !matches!(k, Kind::OneOf(_) | Kind::Invalid));
                                kinds.push(Kind::OneOf(a.clone()));
                            }
                        } else if k == "pattern" && x.is_string() {
                            kinds.retain(|k| !matches!(k, Kind::Pattern(_) | Kind::Invalid));
                            kinds.push(Kind::Pattern(text_of(x)));
                        } else if k == "expected" && x.is_string() && !kinds.iter().any(|k| matches!(k, Kind::OneOf(_))) {
                            if let Some(t) = type_word(&text_of(x)) {
                                if !kinds.contains(&t) {
                                    kinds.retain(|k| *k != Kind::Invalid);
                                    kinds.push(t);
                                }
                            }
                        }
                    }
                }
                let full: Vec<String> = prefix.iter().cloned().chain(p).collect();
                if !full.is_empty() {
                    out.push(Problem { path: full, loc, kinds, said: if text.is_empty() { code } else { text.chars().take(300).collect() } });
                    return;
                }
            }
            // { "error": { "code": …, "message": … } } describes the error; its keys are no field names
            let own = o.contains_key("message") && !["code", "type", "status", "name"].iter().all(|k| !o.contains_key(*k)) && o.get("message").is_some_and(Value::is_string);
            let listed = listed && !own && !o.iter().any(|(k, x)| (x.is_array() || x.is_object()) && ["issues", "errors", "details", "violations", "validation", "invalid_params", "fielderrors", "validationerrors"].contains(&k.to_ascii_lowercase().as_str()));
            for (k, x) in o {
                let l = k.to_ascii_lowercase();
                let known = NOT_FIELDS.contains(&l.as_str()) && !(listed && !matches!(l.as_str(), "_errors" | "errors" | "messages"));
                // Joi and class-validator: { constraints: { isEmail: "email must be an email" } }
                if l == "constraints" && x.is_object() {
                    for (c, m) in x.as_object().into_iter().flatten() {
                        from_text(&text_of(m), c, prefix.to_vec(), None, out);
                    }
                    continue;
                }
                if matches!(l.as_str(), "stack" | "trace" | "stacktrace" | "help" | "documentation_url" | "rejectedvalue" | "input" | "received" | "_original" | "arguments" | "codes" | "traceid" | "requestid" | "instance") {
                    continue;
                }
                let is_list = matches!(l.as_str(), "errors" | "error" | "fields" | "violations" | "validation" | "fielderrors" | "field_errors" | "validationerrors" | "validation_errors" | "details" | "detail" | "issues" | "invalid_params" | "invalidparams" | "modelstate" | "message" | "messages" | "properties" | "failures" | "problems" | "data" | "body");
                match x {
                    Value::String(s) if known || MSG_KEYS.contains(&l.as_str()) => {
                        if !matches!(l.as_str(), "code" | "type" | "path" | "timestamp" | "url" | "name" | "location" | "method" | "status" | "value") && !(l == "error" && msg.as_deref().is_some_and(|m| m != s)) && !(l == "title" && nested) {
                            from_text(s, &code, prefix.to_vec(), None, out);
                        }
                    }
                    // { "email": "is required" } inside a list of errors
                    Value::String(s) if listed || !prefix.is_empty() => from_text(s, "", place(prefix.iter().cloned().chain(split_path(k)).collect()).0, None, out),
                    // { "email": ["This field is required."] }, also at the top (Django)
                    Value::Array(a) if !known && a.iter().all(Value::is_string) && !a.is_empty() => {
                        let (p, loc) = place(prefix.iter().cloned().chain(split_path(k)).collect());
                        for s in a.iter().take(10) {
                            from_text(&text_of(s), "", p.clone(), loc, out);
                        }
                    }
                    Value::Array(a) if known && a.iter().any(|x| !x.is_number()) => walk(x, prefix, is_list || listed, out, depth + 1),
                    Value::Object(_) if known || is_list => walk(x, prefix, is_list || listed, out, depth + 1),
                    Value::Object(_) | Value::Array(_) if listed || depth == 0 => {
                        let p: Vec<String> = prefix.iter().cloned().chain(split_path(k)).collect();
                        walk(x, &p, true, out, depth + 1);
                    }
                    _ => {}
                }
            }
        }
        Value::String(s) => from_text(s, "", prefix.to_vec(), None, out),
        _ => {}
    }
}

/// Everything the answer complains about.
pub fn problems(head: &Head, body: &[u8]) -> Vec<Problem> {
    let mut out = Vec::new();
    let text = String::from_utf8_lossy(&body[..body.len().min(256 * 1024)]).into_owned();
    match serde_json::from_str::<Value>(&text) {
        Ok(v) => walk(&v, &[], false, &mut out, 0),
        Err(_) => {
            let html = head.get("content-type").unwrap_or("").contains("html") || text.trim_start().starts_with('<');
            let plain = if html { rx!(r"(?s)<(?:script|style)[^>]*>.*?</(?:script|style)>|<[^>]+>").replace_all(&text, "\n").into_owned() } else { text };
            let plain = plain.replace("&quot;", "\"").replace("&#39;", "'").replace("&#x27;", "'").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&");
            for l in plain.lines().map(str::trim).filter(|l| l.len() > 5 && l.len() < 500).take(if html { 60 } else { 40 }) {
                from_text(l, "", Vec::new(), None, &mut out);
            }
            if html {
                // a page is full of sentences: only the ones that name a field count
                out.retain(|p| !p.path.is_empty() && p.kinds != vec![Kind::Invalid]);
            }
        }
    }
    // the same complaint often comes twice, once as a summary: the one that names the field stays
    let mut seen: Vec<Problem> = Vec::new();
    for p in out {
        if p.path.iter().any(|s| s.len() > 80) {
            continue;
        }
        match seen.iter_mut().find(|q| q.path.iter().map(|s| norm(s)).eq(p.path.iter().map(|s| norm(s)))) {
            Some(q) => {
                for k in p.kinds {
                    if !q.kinds.contains(&k) && (k != Kind::Invalid || q.kinds.is_empty()) {
                        q.kinds.push(k);
                    }
                }
                if q.kinds.len() > 1 {
                    q.kinds.retain(|k| *k != Kind::Invalid);
                }
            }
            None => seen.push(p),
        }
    }
    if seen.iter().any(|p| !p.path.is_empty()) {
        seen.retain(|p| !p.path.is_empty());
    }
    seen
}

/// 200 with { "success": false } is still a refusal.
pub fn refused(status: u16, body: &[u8]) -> bool {
    if status >= 400 {
        return true;
    }
    let Ok(Value::Object(o)) = serde_json::from_slice::<Value>(body) else { return false };
    let bad = |k: &str, v: &Value| match k {
        "success" | "ok" | "valid" | "issuccess" | "succeeded" => *v == json!(false),
        "status" | "result" => v.as_str().is_some_and(|s| matches!(s.to_ascii_lowercase().as_str(), "error" | "fail" | "failed" | "failure" | "invalid")),
        "errors" | "validationerrors" | "fielderrors" => v.as_array().is_some_and(|a| !a.is_empty()) || v.as_object().is_some_and(|a| !a.is_empty()),
        "error" => v.is_object() || v.as_str().is_some_and(|s| !s.is_empty()) || *v == json!(true),
        _ => false,
    };
    o.iter().any(|(k, v)| bad(&k.to_ascii_lowercase(), v))
}

// ---------------------------------------------------------------------------- choosing values

#[derive(Clone, Debug, Default)]
struct Rules {
    ty: Option<String>,
    format: Option<String>,
    one_of: Vec<Value>,
    min: Option<f64>,
    max: Option<f64>,
    min_len: Option<usize>,
    max_len: Option<usize>,
    min_items: Option<usize>,
    pattern: Option<String>,
    same_as: Option<String>,
    future: Option<bool>,
}

/// A text that matches the pattern, for the simple patterns servers print.
fn from_pattern(p: &str) -> Option<String> {
    use regex_syntax::hir::{Class, Hir, HirKind};
    fn go(h: &Hir, out: &mut String, budget: &mut usize) -> Option<()> {
        if *budget == 0 {
            return None;
        }
        *budget -= 1;
        match h.kind() {
            HirKind::Empty | HirKind::Look(_) => {}
            HirKind::Literal(l) => out.push_str(std::str::from_utf8(&l.0).ok()?),
            HirKind::Class(Class::Unicode(c)) => {
                let pick = |a: char, b: char| c.ranges().iter().any(|r| r.start() <= a && r.end() >= b);
                out.push(if pick('a', 'z') { 'a' } else if pick('A', 'Z') { 'A' } else if pick('0', '9') { '1' } else { c.ranges().iter().map(|r| r.start()).find(|c| !c.is_control()).or_else(|| c.ranges().iter().find(|r| r.start() <= 'a' && r.end() >= 'a').map(|_| 'a'))? });
            }
            HirKind::Class(Class::Bytes(_)) => return None,
            HirKind::Repetition(r) => {
                let n = if r.min == 0 && r.max == Some(1) { 0 } else { r.min.max(1).min(r.max.unwrap_or(u32::MAX)) };
                for _ in 0..n.min(200) {
                    go(&r.sub, out, budget)?;
                }
            }
            HirKind::Capture(c) => go(&c.sub, out, budget)?,
            HirKind::Concat(l) => {
                for x in l {
                    go(x, out, budget)?;
                }
            }
            HirKind::Alternation(l) => go(l.first()?, out, budget)?,
        }
        Some(())
    }
    let h = regex_syntax::parse(p).ok()?;
    let mut s = String::new();
    go(&h, &mut s, &mut 2000)?;
    Regex::new(p).ok()?.is_match(&s).then_some(s)
}

/// Values to try, the most likely first.
fn candidates(name: &str, r: &Rules, n: u64) -> Vec<Value> {
    let mut v: Vec<Value> = Vec::new();
    if !r.one_of.is_empty() {
        return r.one_of.clone();
    }
    if let Some(p) = &r.pattern {
        v.extend(from_pattern(p).map(|s| json!(s)));
    }
    let day = |d: i64| {
        let t = time::OffsetDateTime::from_unix_timestamp(crate::vault::now_secs() as i64 + d * 86_400).unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
        (format!("{:04}-{:02}-{:02}", t.year(), u8::from(t.month()), t.day()), t.unix_timestamp(), format!("{:02}/{:02}/{:04}", t.day(), u8::from(t.month()), t.year()))
    };
    let dates = |v: &mut Vec<Value>, time_first: bool| {
        let (d, epoch, eu) = day(match r.future {
            Some(true) => 30,
            Some(false) => -9000,
            None => 7,
        });
        let full = json!(format!("{d}T10:00:00Z"));
        let l = if time_first { vec![full, json!(format!("{d}T10:00:00")), json!(d), json!(format!("{d} 10:00:00")), json!(epoch), json!(epoch * 1000)] } else { vec![json!(d), full, json!(eu), json!(epoch)] };
        v.extend(l);
    };
    let ty = r.ty.as_deref().unwrap_or("");
    match r.format.as_deref() {
        Some("date-time") => dates(&mut v, true),
        Some("date") => dates(&mut v, false),
        Some("phone") => v.extend(["+40721000111", "0721000111", "+12025550123"].map(|s| json!(s))),
        Some("country") => v.extend(["RO", "ROU", "US", "Romania"].map(|s| json!(s))),
        Some("currency") => v.extend(["EUR", "USD", "RON"].map(|s| json!(s))),
        Some(f) => v.push(guess(name, "", f, n)),
        None => {}
    }
    if r.format.is_none() && r.future.is_some() {
        dates(&mut v, false);
    }
    match ty {
        "integer" | "number" => {
            v.push(guess(name, ty, "", n));
            v.extend([1, 10, 100, 0].map(|x| json!(x)));
        }
        "boolean" => v.extend([json!(true), json!(false)]),
        "object" => v.push(json!({})),
        "array" => {
            // the list's own name says what is in it
            let one = name.strip_suffix("ies").map(|s| format!("{s}y")).or_else(|| name.strip_suffix('s').map(str::to_string)).unwrap_or(name.to_string());
            let l = norm(name);
            let things = ["items", "lines", "products", "rows", "entries", "contacts", "addresses", "users"].iter().any(|w| l.ends_with(w));
            if r.min_items.unwrap_or(0) == 0 {
                v.push(json!([]));
            }
            let k = r.min_items.unwrap_or(1).clamp(1, 50);
            let rep = |x: Value| Value::Array((0..k).map(|_| x.clone()).collect());
            let text = rep(guess(&one, if one.to_ascii_lowercase().ends_with("id") { "integer" } else { "" }, "", n));
            if things {
                v.extend([rep(json!({})), text]);
            } else {
                v.extend([text, rep(json!({}))]);
            }
            v.extend([rep(json!(1)), rep(json!("test"))]);
        }
        _ => {}
    }
    // the plain guess, then one of every type
    let g = guess(name, if ty == "string" { "string" } else { "" }, "", n);
    if ty == "string" {
        v.push(json!(text_of(&g)));
        v.push(json!("test"));
        v.push(json!(format!("Test-{:x}!aA1", n & 0xffff)));
    } else if ty.is_empty() {
        v.push(g);
        if r.format.is_none() {
            v.extend([json!("test"), json!(1), json!("1"), json!(true), json!([]), json!({})]);
            dates(&mut v, false);
            v.push(guess("", "", "uuid", n));
            v.push(json!("https://example.com/"));
        }
    }
    // the limits apply to all of them
    let v = v.into_iter().map(|x| limit(x, r, name)).collect::<Vec<_>>();
    let mut out: Vec<Value> = Vec::new();
    for x in v {
        if !out.contains(&x) {
            out.push(x);
        }
    }
    out
}

fn limit(v: Value, r: &Rules, name: &str) -> Value {
    match v {
        Value::Number(n) => {
            let mut x = n.as_f64().unwrap_or(1.0);
            if let Some(m) = r.min {
                x = x.max(m);
            }
            if let Some(m) = r.max {
                x = x.min(m);
            }
            if x.fract() == 0.0 { json!(x as i64) } else { json!(x) }
        }
        Value::String(s) if r.pattern.is_none() => {
            let mut s = s;
            if let Some(m) = r.min_len.map(|m| m.min(20_000)) {
                let have = s.chars().count();
                if have < m {
                    let digits = !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()) || ["phone", "zip", "code", "pin", "number", "otp", "cnp"].iter().any(|w| norm(name).contains(w)) && s.chars().all(|c| c.is_ascii_digit() || c == '+');
                    let pad = (if digits { "1" } else { "a" }).repeat(m - have);
                    // longer before the @, so it stays an address
                    s = match s.split_once('@') {
                        Some((a, b)) => format!("{a}{pad}@{b}"),
                        None => s + &pad,
                    };
                }
            }
            if let Some(m) = r.max_len {
                if s.chars().count() > m {
                    s = match s.split_once('@') {
                        Some((a, b)) if m > b.len() + 2 => format!("{}@{b}", a.chars().rev().take(m - b.len() - 1).collect::<Vec<_>>().into_iter().rev().collect::<String>().trim_start_matches('.')),
                        // the end of a made-up name is what makes it unique
                        _ => s.chars().skip(s.chars().count() - m).collect::<String>(),
                    };
                }
            }
            json!(s)
        }
        v => v,
    }
}

// ---------------------------------------------------------------------------- the request

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Shape {
    Json,
    Form,
    Query,
}

#[derive(Clone, Debug)]
struct Field {
    path: Vec<String>,
    header: bool,
    /// the names it goes by: as the server wrote it, firstName, first_name …
    names: Vec<String>,
    name_at: usize,
    value: Value,
    tried: Vec<Value>,
    rules: Rules,
    heard: Vec<String>,
    required: bool,
    unwanted: bool,
    given: bool,
    stuck: bool,
    /// step that last changed it
    changed: usize,
    from: String,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct FieldInfo {
    pub name: String,
    /// body · query · header
    pub place: String,
    pub value: Value,
    pub required: bool,
    /// the server doesn't want it
    pub unwanted: bool,
    pub stuck: bool,
    /// what the server said about it, in its own words
    pub said: Vec<String>,
    /// the rules, in short
    pub rules: Vec<String>,
    /// where the value came from, when it is a real one
    pub from: String,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct Step {
    pub n: usize,
    pub status: u16,
    pub ms: u64,
    pub entry: u64,
    pub ok: bool,
    /// what the server said
    pub said: Vec<String>,
    /// what was changed because of it
    pub did: Vec<String>,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct Learned {
    pub ok: bool,
    pub stopped: bool,
    /// why it ended, for people
    pub note: String,
    pub request: String,
    pub entry: u64,
    pub status: u16,
    pub steps: Vec<Step>,
    pub fields: Vec<FieldInfo>,
    pub error: Option<String>,
    #[serde(skip)]
    pub body: Vec<u8>,
    /// Location header of the accepted answer
    #[serde(skip)]
    pub location: String,
}

#[derive(Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct TeachSpec {
    pub target: Option<Target>,
    pub request: String,
    /// "asis", "none", "latest" or an account id
    pub who: String,
    pub max: usize,
    /// start from an empty body / no parameters
    pub empty: bool,
    /// values the user typed for fields the server never accepted: name → value
    pub given: Map<String, Value>,
}

/// firstName · first_name · FirstName … of a name as the server wrote it.
fn variants(name: &str) -> Vec<String> {
    let mut words: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut prev_low = false;
    for c in name.chars() {
        if c == ' ' || c == '_' || c == '-' {
            if !cur.is_empty() {
                words.push(std::mem::take(&mut cur));
            }
            prev_low = false;
            continue;
        }
        if c.is_ascii_uppercase() && prev_low {
            words.push(std::mem::take(&mut cur));
        }
        prev_low = c.is_ascii_lowercase() || c.is_ascii_digit();
        cur.push(c.to_ascii_lowercase());
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    let cap = |w: &String| w[..1].to_ascii_uppercase() + &w[1..];
    let camel = words.iter().enumerate().map(|(i, w)| if i == 0 { w.clone() } else { cap(w) }).collect::<String>();
    let pascal = words.iter().map(cap).collect::<String>();
    // a name with a space is a label; "Email" is most often "email" on the wire
    let label = name.contains(' ') || name.chars().next().is_some_and(|c| c.is_ascii_uppercase());
    let mut l = if label { vec![camel, words.join("_"), name.to_string(), pascal, words.concat(), words.join("-")] } else { vec![name.to_string(), camel, words.join("_"), pascal, words.concat(), words.join("-")] };
    l.retain(|x| !x.is_empty() && !x.contains(' '));
    let mut out: Vec<String> = Vec::new();
    for x in l {
        if !out.contains(&x) {
            out.push(x);
        }
    }
    out
}

struct Draft {
    /// request line and headers, without Content-Type / Content-Length
    method: String,
    path: String,
    query: Vec<(String, String)>,
    head: Vec<String>,
    shape: Shape,
    fields: Vec<Field>,
    /// shapes that were already tried
    shapes: Vec<Shape>,
    /// the object everything goes into (Rails)
    wrapper: Option<String>,
    n: u64,
}

fn is_index(s: &str) -> bool {
    !s.is_empty() && s.len() < 4 && s.bytes().all(|c| c.is_ascii_digit())
}

fn put(root: &mut Value, path: &[String], v: Value) {
    let Some((k, rest)) = path.split_first() else {
        *root = v;
        return;
    };
    if is_index(k) {
        if !root.is_array() {
            *root = json!([]);
        }
        let a = root.as_array_mut().unwrap();
        let i: usize = k.parse().unwrap_or(0);
        while a.len() <= i.min(50) {
            a.push(if rest.is_empty() { Value::Null } else { json!({}) });
        }
        put(&mut a[i.min(50)], rest, v);
    } else {
        if !root.is_object() {
            *root = json!({});
        }
        put(root.as_object_mut().unwrap().entry(k.clone()).or_insert(Value::Null), rest, v);
    }
}

fn leaves(v: &Value, path: &mut Vec<String>, out: &mut Vec<(Vec<String>, Value)>) {
    match v {
        Value::Object(o) if !o.is_empty() => {
            for (k, x) in o {
                path.push(k.clone());
                leaves(x, path, out);
                path.pop();
            }
        }
        Value::Array(a) if a.iter().any(Value::is_object) => {
            for (i, x) in a.iter().enumerate().take(20) {
                path.push(i.to_string());
                leaves(x, path, out);
                path.pop();
            }
        }
        _ => out.push((path.clone(), v.clone())),
    }
}

impl Draft {
    fn new(spec: &TeachSpec, n: u64) -> Result<Draft, String> {
        let text = spec.request.replace("\r\n", "\n");
        let (head, body) = text.split_once("\n\n").unwrap_or((text.trim_end(), ""));
        let mut lines = head.lines();
        let first = lines.next().unwrap_or("").to_string();
        let mut it = first.split_whitespace();
        let method = it.next().unwrap_or("").to_ascii_uppercase();
        let url = it.next().unwrap_or("").to_string();
        if method.is_empty() || !method.chars().all(|c| c.is_ascii_alphabetic()) || !url.starts_with('/') {
            return Err("The request must start with a line like “POST /api/orders HTTP/1.1”".into());
        }
        let (path, q) = url.split_once('?').map(|(a, b)| (a.to_string(), b.to_string())).unwrap_or((url, String::new()));
        let mut ct = String::new();
        let mut head = Vec::new();
        for l in lines {
            let k = l.split(':').next().unwrap_or("").trim().to_ascii_lowercase();
            match k.as_str() {
                "content-type" => ct = l.split_once(':').map(|x| x.1.trim().to_ascii_lowercase()).unwrap_or_default(),
                "content-length" | "transfer-encoding" | "" => {}
                _ => head.push(l.to_string()),
            }
        }
        let bodyless = matches!(method.as_str(), "GET" | "HEAD" | "DELETE");
        let shape = if bodyless && body.trim().is_empty() { Shape::Query } else if ct.contains("urlencoded") || ct.starts_with("multipart/") { Shape::Form } else { Shape::Json };
        let mut d = Draft { method, path, query: Vec::new(), head, shape, fields: Vec::new(), shapes: vec![shape], wrapper: None, n };
        let mut start: Vec<(Vec<String>, Value)> = Vec::new();
        let pairs = |s: &str| -> Vec<(String, String)> { s.split('&').filter(|p| !p.is_empty()).map(|p| p.split_once('=').unwrap_or((p, ""))).map(|(a, b)| (crate::params::pct_decode(&a.replace('+', " ")), crate::params::pct_decode(&b.replace('+', " ")))).collect() };
        if !spec.empty {
            match shape {
                Shape::Query => start.extend(pairs(&q).into_iter().map(|(k, v)| (vec![k], json!(v)))),
                _ => {
                    d.query = pairs(&q);
                    if shape == Shape::Form {
                        start.extend(pairs(body.trim()).into_iter().map(|(k, v)| (split_path(&k), json!(v))));
                    } else if !body.trim().is_empty() {
                        let v: Value = serde_json::from_str(body).map_err(|e| format!("The body is not valid JSON ({e}). Correct it, or start with an empty body."))?;
                        leaves(&v, &mut Vec::new(), &mut start);
                        start.retain(|(p, _)| !p.is_empty());
                    }
                }
            }
        }
        for (p, v) in start {
            d.add(p, false, Rules::default(), Some(v), 0);
        }
        for (k, v) in &spec.given {
            let p = split_path(k);
            match d.find(&p) {
                Some(i) => {
                    d.fields[i].value = v.clone();
                    d.fields[i].given = true;
                }
                None => {
                    let i = d.add(p, false, Rules::default(), Some(v.clone()), 0);
                    d.fields[i].given = true;
                }
            }
        }
        Ok(d)
    }

    fn find(&self, p: &[String]) -> Option<usize> {
        let same = |a: &[String], b: &[String]| a.len() == b.len() && a.iter().zip(b).all(|(x, y)| norm(x) == norm(y));
        self.fields.iter().position(|f| same(&f.path, p)).or_else(|| {
            // under the wrapper, which the server doesn't mention
            let w = self.wrapper.as_ref()?;
            self.fields.iter().position(|f| f.path.len() == p.len() + 1 && norm(&f.path[0]) == norm(w) && same(&f.path[1..], p))
        })
    }

    fn add(&mut self, path: Vec<String>, header: bool, rules: Rules, value: Option<Value>, step: usize) -> usize {
        let path = match &self.wrapper {
            Some(w) if !header && value.is_none() && path.len() == 1 && path[0] != *w && self.shape != Shape::Query => vec![w.clone(), path[0].clone()],
            _ => path,
        };
        let last = path.last().cloned().unwrap_or_default();
        let names = if value.is_some() || header { vec![last.clone()] } else { variants(&last) };
        let mut path = path;
        if let (Some(l), Some(n)) = (path.last_mut(), names.first()) {
            *l = n.clone();
        }
        let v = value.unwrap_or_else(|| candidates(&last, &rules, self.n).into_iter().next().unwrap_or(json!("test")));
        self.fields.push(Field { path, header, names, name_at: 0, value: v, tried: Vec::new(), rules, heard: Vec::new(), required: false, unwanted: false, given: false, stuck: false, changed: step, from: String::new() });
        self.fields.len() - 1
    }

    fn active(&self) -> impl Iterator<Item = &Field> {
        // an object that got its own fields is built from them
        self.fields.iter().filter(|f| !f.unwanted && !(f.value.is_object() || f.value.is_array()) || !f.unwanted && !self.fields.iter().any(|g| !g.unwanted && g.path.len() > f.path.len() && g.path[..f.path.len()] == f.path[..]))
    }

    fn body(&self) -> Value {
        let mut v = json!({});
        for f in self.active().filter(|f| !f.header) {
            put(&mut v, &f.path, f.value.clone());
        }
        v
    }

    fn text(&self) -> String {
        let enc = |s: &str| crate::tools::url_encode(s, false);
        let flat = |f: &Field| -> Vec<String> {
            let mut k = f.path[0].clone();
            for s in &f.path[1..] {
                k.push_str(&format!("[{s}]"));
            }
            match &f.value {
                Value::Array(a) => a.iter().map(|x| format!("{}={}", enc(&format!("{k}[]")).replace("%5B", "[").replace("%5D", "]"), enc(&text_of(x)))).collect(),
                x => vec![format!("{}={}", enc(&k).replace("%5B", "[").replace("%5D", "]"), enc(&text_of(x)))],
            }
        };
        let mut q: Vec<String> = self.query.iter().map(|(k, v)| format!("{}={}", enc(k), enc(v))).collect();
        let mut head = self.head.clone();
        for f in self.active().filter(|f| f.header) {
            head.retain(|l| !l.split(':').next().unwrap_or("").trim().eq_ignore_ascii_case(&f.path[0]));
            head.push(format!("{}: {}", f.path[0], text_of(&f.value)));
        }
        let mut body = String::new();
        match self.shape {
            Shape::Query => q.extend(self.active().filter(|f| !f.header).flat_map(flat)),
            Shape::Form => {
                head.push("Content-Type: application/x-www-form-urlencoded".into());
                body = self.active().filter(|f| !f.header).flat_map(flat).collect::<Vec<_>>().join("&");
            }
            Shape::Json => {
                head.push("Content-Type: application/json".into());
                body = serde_json::to_string_pretty(&self.body()).unwrap_or_default();
            }
        }
        let url = if q.is_empty() { self.path.clone() } else { format!("{}?{}", self.path, q.join("&")) };
        format!("{} {url} HTTP/1.1\n{}\n\n{body}", self.method, head.join("\n"))
    }

    fn info(&self) -> Vec<FieldInfo> {
        self.fields
            .iter()
            .filter(|f| f.unwanted || self.active().any(|g| std::ptr::eq(*f, g)))
            .map(|f| FieldInfo {
                name: show_path(&f.path),
                place: if f.header { "header" } else if self.shape == Shape::Query { "query" } else { "body" }.into(),
                value: f.value.clone(),
                required: f.required,
                unwanted: f.unwanted,
                stuck: f.stuck,
                said: f.heard.clone(),
                rules: rule_words(&f.rules),
                from: f.from.clone(),
            })
            .collect()
    }
}

pub fn show_path(p: &[String]) -> String {
    let mut s = String::new();
    for x in p {
        if is_index(x) {
            s.push_str(&format!("[{x}]"));
        } else {
            if !s.is_empty() {
                s.push('.');
            }
            s.push_str(x);
        }
    }
    s
}

fn rule_words(r: &Rules) -> Vec<String> {
    let mut v = Vec::new();
    let num = |x: f64| if x.fract() == 0.0 { format!("{}", x as i64) } else { format!("{x}") };
    if let Some(t) = &r.ty {
        v.push(t.clone());
    }
    if let Some(t) = &r.format {
        v.push(t.clone());
    }
    if !r.one_of.is_empty() {
        v.push(format!("one of: {}", r.one_of.iter().map(text_of).collect::<Vec<_>>().join(", ")));
    }
    match (r.min, r.max) {
        (Some(a), Some(b)) => v.push(format!("{} to {}", num(a), num(b))),
        (Some(a), None) => v.push(format!("at least {}", num(a))),
        (None, Some(b)) => v.push(format!("at most {}", num(b))),
        _ => {}
    }
    match (r.min_len, r.max_len) {
        (Some(a), Some(b)) if a == b => v.push(format!("{a} characters")),
        (Some(a), Some(b)) => v.push(format!("{a} to {b} characters")),
        (Some(a), None) => v.push(format!("at least {a} characters")),
        (None, Some(b)) => v.push(format!("at most {b} characters")),
        _ => {}
    }
    if let Some(n) = r.min_items {
        v.push(format!("at least {n} item{}", if n == 1 { "" } else { "s" }));
    }
    if let Some(p) = &r.pattern {
        v.push(format!("pattern {p}"));
    }
    if let Some(p) = &r.same_as {
        v.push(if p.is_empty() { "same as the field it confirms".into() } else { format!("same as {p}") });
    }
    match r.future {
        Some(true) => v.push("in the future".into()),
        Some(false) => v.push("in the past".into()),
        None => {}
    }
    v
}

/// Takes the new rules over. True when they say something the value didn't follow yet.
fn absorb(r: &mut Rules, kinds: &[Kind]) -> bool {
    let before = format!("{r:?}");
    for k in kinds {
        match k {
            Kind::Type(t) => {
                if r.ty.as_deref() != Some(t) {
                    r.format = None;
                }
                r.ty = Some(t.clone());
            }
            Kind::Format(t) => r.format = Some(t.clone()),
            Kind::OneOf(l) if !l.is_empty() => r.one_of = l.clone(),
            Kind::Min(x) => r.min = Some(*x),
            Kind::Max(x) => r.max = Some(*x),
            Kind::MinLen(x) => r.min_len = Some(*x),
            Kind::MaxLen(x) => r.max_len = Some(*x),
            Kind::MinItems(x) => {
                r.min_items = Some(*x);
                r.ty = Some("array".into());
            }
            Kind::Pattern(p) => r.pattern = Some(p.clone()),
            Kind::SameAs(o) => r.same_as = Some(o.clone()),
            Kind::Future => r.future = Some(true),
            Kind::Past => r.future = Some(false),
            _ => {}
        }
    }
    before != format!("{r:?}")
}

const MAX_TRIES: usize = 14;

/// Real values for fields like `customerId`: name → (value, where it is from)
pub type Find<'a> = &'a (dyn Fn(String) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<(Value, String)>> + Send + 'a>> + Sync);

pub struct Ctx<'a> {
    pub eng: &'a Engine,
    pub target: &'a Target,
    pub who: &'a Who,
    pub comment: &'a str,
    pub find: Option<Find<'a>>,
    pub cancelled: &'a (dyn Fn() -> bool + Sync),
    pub job: Option<&'a crate::jobs::Handle>,
    pub on_step: &'a (dyn Fn(&Learned) + Sync),
}

fn looks_like_id(name: &str) -> bool {
    let l = norm(name);
    l.len() > 2 && (name.ends_with("Id") || name.ends_with("_id") || name.ends_with("ID") || name.ends_with("-id") || name.ends_with("Uuid") || name.ends_with("_uuid"))
}

/// Works out the next request. Err = nothing left to try, with the reason.
fn react(d: &mut Draft, list: &[Problem], step: usize, did: &mut Vec<String>) -> Result<(), String> {
    let mut changed = false;
    let mut ids: Vec<usize> = Vec::new();
    let mut same_missing = 0;
    // no field named: it is about what was changed last
    let recent: Vec<usize> = d.fields.iter().enumerate().filter(|(_, f)| f.changed + 1 == step && !f.given && !f.unwanted).map(|x| x.0).collect();
    for p in list {
        let i = if p.path.is_empty() {
            match recent.as_slice() {
                [one] => Some(*one),
                _ => None,
            }
        } else {
            d.find(&p.path)
        };
        if p.path.is_empty() && i.is_none() {
            continue;
        }
        let wants_missing = p.kinds.contains(&Kind::Missing);
        let Some(i) = i else {
            if p.kinds == [Kind::Unknown] {
                continue;
            }
            // first time this field is mentioned
            let mut r = Rules::default();
            absorb(&mut r, &p.kinds);
            let mut path = p.path.clone();
            // "items[].sku" / "items.0.sku": make the list exist
            for s in path.iter_mut() {
                if s == "*" {
                    *s = "0".into();
                }
            }
            let i = d.add(path, p.loc == Some("header"), r, None, step);
            let is_obj = d.fields[i].rules.ty.as_deref() == Some("object");
            if is_obj && d.wrapper.is_none() && d.fields[i].path.len() == 1 && p.said.to_ascii_lowercase().starts_with("param is missing") {
                d.wrapper = Some(d.fields[i].path[0].clone());
            }
            let f = &mut d.fields[i];
            f.required = true;
            f.heard.push(p.said.clone());
            f.tried.push(f.value.clone());
            ids.push(i);
            did.push(format!("added {} = {}", show_path(&f.path), shown(&f.value)));
            changed = true;
            continue;
        };
        if d.fields[i].heard.last() != Some(&p.said) {
            d.fields[i].heard.push(p.said.clone());
        }
        d.fields[i].required |= wants_missing;
        if p.kinds.contains(&Kind::Unknown) {
            if !d.fields[i].given {
                d.fields[i].unwanted = true;
                changed = true;
                did.push(format!("removed {}", show_path(&d.fields[i].path)));
            }
            continue;
        }
        if d.fields[i].unwanted {
            // first forbidden, now required: a name that differs only in how it is written
            d.fields[i].unwanted = false;
        }
        if d.fields[i].given {
            d.fields[i].stuck = true;
            continue;
        }
        let new_rule = absorb(&mut d.fields[i].rules, &p.kinds);
        // still missing although it was sent: another way to write the name, or another place
        if wants_missing && !new_rule && d.fields[i].changed < step && !d.fields[i].value.is_null() {
            let f = &d.fields[i];
            let blank = text_of(&f.value).is_empty();
            let holder = f.value.is_object() || f.value.is_array();
            if !blank && !holder {
                same_missing += 1;
                ids.push(i);
                continue;
            }
        }
        // next value
        let taken = p.kinds.contains(&Kind::Taken);
        if taken {
            d.n = d.n.wrapping_add(0x1_0001);
            d.fields[i].tried.clear();
        }
        let other = d.fields[i].rules.same_as.clone().and_then(|o| {
            let me = show_path(&d.fields[i].path);
            let want = if o.is_empty() { norm(&me).replace("confirmation", "").replace("confirm", "").replace("repeat", "") } else { norm(&o) };
            d.fields.iter().find(|f| show_path(&f.path) != me && norm(f.path.last().unwrap()) == want).map(|f| f.value.clone())
        });
        let n = d.n;
        let f = &mut d.fields[i];
        let name = f.path.last().cloned().unwrap_or_default();
        if !f.tried.contains(&f.value) {
            f.tried.push(f.value.clone());
        }
        let next = other.into_iter().chain(candidates(&name, &f.rules, n)).find(|v| !f.tried.contains(v));
        match next {
            Some(v) if f.tried.len() < MAX_TRIES => {
                did.push(format!("{} = {}", show_path(&f.path), shown(&v)));
                f.tried.push(v.clone());
                f.value = v;
                f.changed = step;
                f.from.clear();
                f.stuck = false;
                changed = true;
            }
            _ => f.stuck = true,
        }
    }
    if !changed && same_missing > 0 {
        // the server doesn't see what we send: first how it is written, then where it is
        let label = ids.iter().any(|i| d.fields[*i].names.first().is_some_and(|n| variants(n).len() > 1) && d.fields[*i].heard.iter().any(|h| !h.contains(d.fields[*i].names[0].as_str())));
        let by_name = |d: &mut Draft, did: &mut Vec<String>| {
            let mut any = false;
            for i in &ids {
                let f = &mut d.fields[*i];
                if f.name_at + 1 < f.names.len() {
                    f.name_at += 1;
                    let n = f.names[f.name_at].clone();
                    did.push(format!("{} written as {n}", show_path(&f.path)));
                    *f.path.last_mut().unwrap() = n;
                    f.changed = step;
                    any = true;
                }
            }
            any
        };
        let by_shape = |d: &mut Draft, did: &mut Vec<String>| {
            let next = [Shape::Json, Shape::Form, Shape::Query].into_iter().find(|s| !d.shapes.contains(s) && !(*s != Shape::Query && matches!(d.method.as_str(), "GET" | "HEAD")));
            let Some(s) = next else { return false };
            d.shape = s;
            d.shapes.push(s);
            for i in &ids {
                let f = &mut d.fields[*i];
                f.name_at = 0;
                if let Some(n) = f.names.first().cloned() {
                    *f.path.last_mut().unwrap() = n;
                }
                f.changed = step;
            }
            did.push(match s {
                Shape::Json => "sent as JSON".into(),
                Shape::Form => "sent as a form".into(),
                Shape::Query => "sent in the address (?name=value)".into(),
            });
            true
        };
        let ok = if label { by_name(d, did) || by_shape(d, did) } else { by_shape(d, did) || by_name(d, did) };
        if ok {
            return Ok(());
        }
        for i in ids {
            d.fields[i].stuck = true;
        }
    }
    if changed {
        return Ok(());
    }
    let stuck: Vec<String> = d.fields.iter().filter(|f| f.stuck).map(|f| show_path(&f.path)).collect();
    Err(if stuck.is_empty() {
        "The answers don’t say what to change next.".into()
    } else {
        format!("No value for {} was accepted. Double-click its value in the list of fields, type one and continue.", stuck.join(", "))
    })
}

pub async fn learn(ctx: &Ctx<'_>, spec: &TeachSpec) -> Learned {
    let mut out = Learned::default();
    let seed = crate::engine::now_ms();
    let mut d = match Draft::new(spec, seed) {
        Ok(d) => d,
        Err(e) => {
            out.error = Some(e);
            return out;
        }
    };
    let max = if spec.max == 0 { 40 } else { spec.max.min(200) };
    let mut seen: HashSet<String> = HashSet::new();
    let mut waits = 0;
    let mut quiet = 0;
    loop {
        if let Some(j) = ctx.job {
            j.gate(|| (ctx.cancelled)()).await;
        }
        if (ctx.cancelled)() {
            out.stopped = true;
            out.note = "Stopped.".into();
            break;
        }
        let step = out.steps.len() + 1;
        let text = d.text();
        out.request = text.clone();
        if step > max {
            out.note = format!("Stopped after {max} requests. The request below is how far it got: continue from there.");
            break;
        }
        if !seen.insert(text.clone()) {
            out.note = "The next request would be one that was already sent.".into();
            break;
        }
        let got: Got = match apisend::send(ctx.eng, ctx.target, &text, ctx.who, &format!("{} · step {step}", ctx.comment)).await {
            Ok(g) => g,
            Err(e) => {
                out.error = Some(format!("No answer from the server: {e}"));
                break;
            }
        };
        if let Some(j) = ctx.job {
            j.progress(step, max);
        }
        out.entry = got.entry;
        out.status = got.status;
        let ok = !refused(got.status, &got.body);
        let to_login = (300..400).contains(&got.status) && got.head.get("location").is_some_and(|l| ["login", "signin", "sign-in", "auth"].iter().any(|w| l.to_ascii_lowercase().contains(w)));
        let mut s = Step { n: step, status: got.status, ms: got.ms, entry: got.entry, ok: ok && !to_login, ..Default::default() };
        if to_login || got.status == 401 {
            s.said.push(if to_login { "sends you to the login page".into() } else { "wants a login".into() });
            out.note = "The server wants a login. Choose an account above, or put a session into the request.".into();
            out.steps.push(s);
            break;
        }
        if ok {
            out.ok = true;
            out.body = got.body;
            out.location = got.head.get("location").unwrap_or("").to_string();
            out.note = if step == 1 && d.active().count() == 0 { "Accepted at once, with nothing in it: this endpoint needs no input, or doesn’t check it.".into() } else { format!("Accepted after {step} request{}.", if step == 1 { "" } else { "s" }) };
            out.steps.push(s);
            break;
        }
        let list = problems(&got.head, &got.body);
        s.said = list.iter().map(|p| if p.path.is_empty() || norm(&p.said).contains(&norm(p.path.last().unwrap())) { p.said.clone() } else { format!("{}: {}", show_path(&p.path), p.said) }).collect();
        s.said.dedup();
        let first_words = || -> String {
            let t = String::from_utf8_lossy(&got.body[..got.body.len().min(4000)]).into_owned();
            let t = rx!(r"(?s)<(?:script|style)[^>]*>.*?</(?:script|style)>|<[^>]+>|\s+").replace_all(&t, " ").trim().to_string();
            t.chars().take(200).collect()
        };
        if s.said.is_empty() {
            let w = first_words();
            if !w.is_empty() {
                s.said.push(w);
            }
        }
        let mut did = Vec::new();
        let named = list.iter().any(|p| !p.path.is_empty());
        let mut end: Option<String> = None;
        match got.status {
            429 => {
                waits += 1;
                let secs = got.head.get("retry-after").and_then(|v| v.trim().parse::<u64>().ok()).unwrap_or(5);
                if waits > 3 || secs > 60 {
                    end = Some(format!("The server limits how often you may ask{}. Continue later.", if secs > 60 { format!(" (it says to wait {secs} seconds)") } else { String::new() }));
                } else {
                    did.push(format!("waited {secs} s"));
                    seen.remove(&text);
                    for _ in 0..secs * 5 {
                        if (ctx.cancelled)() {
                            break;
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                    }
                }
            }
            405 => end = Some(format!("This address doesn’t accept {}.{}", d.method, got.head.get("allow").map(|a| format!(" It accepts: {a}.")).unwrap_or_default())),
            403 if !named => end = Some("The server refuses this request (403). Try another account; some servers also want a CSRF token.".into()),
            404 if !named => end = Some("The server doesn’t know this address (404). Check the path and the IDs in it.".into()),
            415 => {
                let hint = format!("{} {}", got.head.get("accept-post").or_else(|| got.head.get("accept")).unwrap_or(""), String::from_utf8_lossy(&got.body[..got.body.len().min(2000)])).to_ascii_lowercase();
                let next = if hint.contains("urlencoded") && !d.shapes.contains(&Shape::Form) { Some(Shape::Form) } else if hint.contains("json") && !d.shapes.contains(&Shape::Json) { Some(Shape::Json) } else { [Shape::Json, Shape::Form].into_iter().find(|s| !d.shapes.contains(s)) };
                match next {
                    Some(x) => {
                        d.shape = x;
                        d.shapes.push(x);
                        did.push(if x == Shape::Form { "sent as a form".into() } else { "sent as JSON".into() });
                    }
                    None => end = Some("The server wants another kind of body than JSON or a form (415).".into()),
                }
            }
            _ => {
                let before = d.fields.len();
                match react(&mut d, &list, step, &mut did) {
                    Ok(()) => {
                        quiet = 0;
                        // real IDs instead of made-up ones
                        if let Some(find) = ctx.find {
                            for i in 0..d.fields.len() {
                                let f = &d.fields[i];
                                let name = f.path.last().cloned().unwrap_or_default();
                                let asked = list.iter().any(|p| p.kinds.contains(&Kind::NotFound) && d.find(&p.path) == Some(i));
                                if f.changed == step && !f.given && f.from.is_empty() && (i >= before && looks_like_id(&name) || asked) {
                                    if let Some((v, from)) = find(name).await {
                                        let f = &mut d.fields[i];
                                        did.push(format!("{} = {} ({from})", show_path(&f.path), text_of(&v)));
                                        f.value = v.clone();
                                        f.tried.push(v);
                                        f.from = from;
                                    }
                                }
                            }
                        }
                    }
                    Err(why) => {
                        // a value the server fell over: another one of the same field
                        let last = d.fields.iter().enumerate().filter(|(_, f)| f.changed + 1 == step && !f.given && !f.unwanted && f.tried.len() < MAX_TRIES).map(|x| x.0).last();
                        let n = d.n;
                        let next = (list.is_empty() && quiet < 6).then_some(last).flatten().and_then(|i| candidates(d.fields[i].path.last().unwrap(), &d.fields[i].rules, n).into_iter().find(|v| !d.fields[i].tried.contains(v)).map(|v| (i, v)));
                        if let Some((i, v)) = next {
                            quiet += 1;
                            let f = &mut d.fields[i];
                            if got.status >= 500 {
                                f.heard.push(format!("the server failed with {} on {}", got.status, text_of(&f.value).chars().take(60).collect::<String>()));
                            }
                            did.push(format!("{} = {}", show_path(&f.path), shown(&v)));
                            f.tried.push(v.clone());
                            f.value = v;
                            f.changed = step;
                        } else if list.is_empty() && d.active().next().is_none() && d.shapes.len() < 2 && d.shape == Shape::Json {
                            d.shape = Shape::Form;
                            d.shapes.push(Shape::Form);
                            did.push("sent as a form".into());
                        } else if list.is_empty() {
                            let w = first_words();
                            end = Some(if w.is_empty() { format!("The server answers {} without saying what is wrong. Fill in what you know, turn “Start empty” off, and continue.", got.status) } else { format!("The answer ({}) doesn’t name a field: “{w}”. Fill in what you know and continue.", got.status) });
                        } else {
                            end = Some(why);
                        }
                    }
                }
            }
        }
        s.did = did;
        out.steps.push(s);
        out.fields = d.info();
        out.request = d.text();
        (ctx.on_step)(&out);
        if let Some(e) = end {
            out.note = e;
            break;
        }
    }
    out.fields = d.info();
    if !out.ok {
        out.request = d.text();
    }
    out
}

/// The run behind the page's Start button.
pub async fn run(eng: &Engine, id: u64, spec: TeachSpec) {
    let target = spec.target.clone().unwrap_or(Target { host: String::new(), port: 443, tls: true });
    let line = spec.request.lines().next().unwrap_or("").rsplit_once(" HTTP").map(|x| x.0.to_string()).unwrap_or_default();
    let job = crate::jobs::begin(crate::jobs::Start { kind: "apiteach", id: id.to_string(), title: "Learn an endpoint".into(), target: format!("{} · {line}", target.origin()), view: "apispec", total: spec.max.max(1) as u64, unit: "requests", ..Default::default() });
    let h = job.handle();
    let mut res = match apisend::check_scope(eng, &target).and_then(|_| apisend::who(eng, &target, &spec.who)) {
        Err(e) => Learned { error: Some(e), ..Default::default() },
        Ok(who) => {
            let model = tokio::sync::OnceCell::new();
            let find = |name: String| -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<(Value, String)>> + Send + '_>> { Box::pin(crate::apichain::find_id(eng, &model, &target, name, &who)) };
            let ctx = Ctx {
                eng,
                target: &target,
                who: &who,
                comment: "Learn an endpoint",
                find: Some(&find),
                cancelled: &|| crate::runctl::cancelled(id),
                job: Some(&h),
                on_step: &|l| {
                    let _ = eng.app.emit("apiteach:step", (id, l));
                },
            };
            learn(&ctx, &spec).await
        }
    };
    if res.request.is_empty() {
        res.request = spec.request.clone();
    }
    job.end(res.stopped, res.error.clone());
    crate::runctl::finish(id);
    let _ = eng.app.emit("apiteach:done", (id, &res));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn got(body: &str) -> Vec<(String, Vec<Kind>)> {
        let h = Head::parse(if body.trim_start().starts_with('<') { b"HTTP/1.1 400 X\r\nContent-Type: text/html\r\n\r\n" } else { b"HTTP/1.1 400 X\r\nContent-Type: application/json\r\n\r\n" });
        problems(&h, body.as_bytes()).into_iter().map(|p| (show_path(&p.path), p.kinds)).collect()
    }
    fn one(body: &str) -> (String, Vec<Kind>) {
        let l = got(body);
        assert_eq!(l.len(), 1, "{body} → {l:?}");
        l.into_iter().next().unwrap()
    }
    fn ty(s: &str) -> Kind {
        Kind::Type(s.into())
    }
    fn fm(s: &str) -> Kind {
        Kind::Format(s.into())
    }
    fn any(l: &[&str]) -> Kind {
        Kind::OneOf(l.iter().map(|s| json!(s)).collect())
    }

    #[test]
    fn shapes_of_errors() {
        use Kind::*;
        // Laravel, ASP.NET, Rails, Django
        assert_eq!(got(r#"{"message":"The given data was invalid.","errors":{"email":["The email field is required."],"address.zip":["The address.zip field is required."]}}"#), vec![("email".into(), vec![Missing]), ("address.zip".into(), vec![Missing])]);
        assert_eq!(got(r#"{"type":"https://tools.ietf.org/html/rfc7231","title":"One or more validation errors occurred.","status":400,"traceId":"00-1","errors":{"Email":["The Email field is required."],"$.qty":["The JSON value could not be converted to System.Int32. Path: $.qty | LineNumber: 0"]}}"#), vec![("Email".into(), vec![Missing]), ("qty".into(), vec![ty("integer")])]);
        assert_eq!(one(r#"{"errors":{"name":["can't be blank"]}}"#), ("name".into(), vec![Missing]));
        assert_eq!(one(r#"{"username":["This field may not be blank."]}"#), ("username".into(), vec![Missing]));
        assert_eq!(one(r#"{"items":[{"sku":["This field is required."]}]}"#).1, vec![Missing]);
        // FastAPI / pydantic
        assert_eq!(one(r#"{"detail":[{"type":"missing","loc":["body","address","zip"],"msg":"Field required","input":{}}]}"#), ("address.zip".into(), vec![Missing]));
        assert_eq!(one(r#"{"detail":[{"type":"int_parsing","loc":["body","age"],"msg":"Input should be a valid integer, unable to parse string as an integer","input":"x"}]}"#), ("age".into(), vec![ty("integer")]));
        assert_eq!(one(r#"{"detail":[{"type":"enum","loc":["body","size"],"msg":"Input should be 'small', 'medium' or 'large'","ctx":{"expected":"'small', 'medium' or 'large'"}}]}"#).0, "size");
        // express-validator, Zod, Joi, Ajv, NestJS
        assert_eq!(one(r#"{"errors":[{"type":"field","msg":"Invalid value","path":"email","location":"body"}]}"#), ("email".into(), vec![Invalid]));
        assert_eq!(one(r#"{"error":{"name":"ZodError","issues":[{"code":"invalid_type","expected":"number","received":"undefined","path":["price"],"message":"Required"}]}}"#), ("price".into(), vec![Missing, ty("number")]));
        assert_eq!(one(r#"{"issues":[{"received":"x","code":"invalid_enum_value","options":["card","cash"],"path":["pay"],"message":"Invalid enum value. Expected 'card' | 'cash', received 'x'"}]}"#), ("pay".into(), vec![any(&["card", "cash"])]));
        assert_eq!(one(r#"{"statusCode":400,"error":"Bad Request","message":"\"email\" is required"}"#), ("email".into(), vec![Missing]));
        assert_eq!(one(r#"{"errors":[{"instancePath":"/address","keyword":"required","params":{"missingProperty":"city"},"message":"must have required property 'city'"}]}"#), ("address.city".into(), vec![Missing]));
        assert_eq!(got(r#"{"statusCode":400,"message":["email must be an email","name should not be empty","password must be longer than or equal to 8 characters"],"error":"Bad Request"}"#), vec![("email".into(), vec![fm("email")]), ("name".into(), vec![Missing]), ("password".into(), vec![MinLen(8)])]);
        // Spring, JSON:API, problem details
        assert_eq!(one(r#"{"timestamp":"2026-01-01T00:00:00Z","status":400,"error":"Bad Request","path":"/api/users","errors":[{"codes":["NotBlank.user.email"],"defaultMessage":"must not be blank","objectName":"user","field":"email","rejectedValue":null}]}"#), ("email".into(), vec![Missing]));
        assert_eq!(one(r#"{"timestamp":"2026-01-01T00:00:00Z","status":400,"error":"Bad Request","message":"Required request parameter 'from' for method parameter type String is not present","path":"/api/users"}"#).0, "from");
        assert_eq!(one(r#"{"errors":[{"status":"422","source":{"pointer":"/data/attributes/title"},"detail":"can't be blank"}]}"#).0, "data.attributes.title");
        assert_eq!(one(r#"{"title":"Bad","invalid_params":[{"name":"age","reason":"must be a positive integer"}]}"#), ("age".into(), vec![Min(1.0), ty("integer")]));
        // Go, Rust, Jackson, databases
        assert_eq!(got("Key: 'User.Email' Error:Field validation for 'Email' failed on the 'required' tag\nKey: 'User.Age' Error:Field validation for 'Age' failed on the 'numeric' tag"), vec![("email".into(), vec![Missing]), ("age".into(), vec![ty("number")])]);
        assert_eq!(one(r#"{"error":"json: cannot unmarshal string into Go struct field Order.qty of type int"}"#), ("qty".into(), vec![ty("integer")]));
        assert_eq!(one("Failed to deserialize the JSON body into the target type: missing field `email` at line 1 column 2"), ("email".into(), vec![Missing]));
        assert_eq!(one(r#"{"message":"JSON parse error: Cannot deserialize value of type `java.lang.Integer` from String \"x\": not a valid Integer value (through reference chain: com.acme.Order[\"address\"]->com.acme.Address[\"no\"])"}"#), ("address.no".into(), vec![ty("integer")]));
        assert_eq!(one(r#"{"error":"null value in column \"owner\" of relation \"docs\" violates not-null constraint"}"#), ("owner".into(), vec![Missing]));
    }

    #[test]
    fn sentences() {
        use Kind::*;
        let t = |s: &str| one(&json!({ "error": s }).to_string());
        assert_eq!(t("email is required"), ("email".into(), vec![Missing]));
        assert_eq!(t("Please provide a valid email address"), ("email address".into(), vec![Missing, fm("email")]));
        assert_eq!(t("First name is required."), ("First name".into(), vec![Missing]));
        assert_eq!(t("status must be one of: open, closed or archived"), ("status".into(), vec![any(&["open", "closed", "archived"])]));
        assert_eq!(t("Invalid type. Allowed values: [\"a\", \"b\"]").1, vec![any(&["a", "b"])]);
        assert_eq!(t("quantity must be between 1 and 10"), ("quantity".into(), vec![Min(1.0), Max(10.0)]));
        assert_eq!(t("password must be at least 12 characters"), ("password".into(), vec![MinLen(12)]));
        assert_eq!(t("amount must be greater than 100"), ("amount".into(), vec![Min(101.0)]));
        assert_eq!(t("title must not exceed 20 characters"), ("title".into(), vec![MaxLen(20)]));
        assert_eq!(t("Unknown field \"debug\""), ("debug".into(), vec![Unknown]));
        assert_eq!(t("username is already taken"), ("username".into(), vec![Taken]));
        assert_eq!(t("customerId does not exist"), ("customerId".into(), vec![NotFound]));
        assert_eq!(t("startDate must be a date in the future").1, vec![Future, fm("date")]);
        assert_eq!(t("code must match pattern ^[A-Z]{3}-\\d{2}$").1, vec![Pattern("^[A-Z]{3}-\\d{2}$".into())]);
        assert_eq!(t("passwordConfirm must match password").1, vec![SameAs("password".into())]);
        let l = got(r#"{"error":"Missing required fields: email, password and name"}"#);
        assert_eq!(l.iter().map(|x| x.0.as_str()).collect::<Vec<_>>(), vec!["email", "password", "name"]);
        let l = got(r#"{"error":"email and password are required"}"#);
        assert_eq!(l.len(), 2);
        // nothing to learn from these
        for s in ["Bad Request", "Something went wrong", "Unauthorized", "Internal Server Error"] {
            assert!(got(&json!({ "error": s }).to_string()).iter().all(|p| p.0.is_empty()), "{s}: {:?}", got(&json!({ "error": s }).to_string()));
        }
    }

    #[test]
    fn values() {
        let r = |f: &dyn Fn(&mut Rules)| {
            let mut r = Rules::default();
            f(&mut r);
            r
        };
        let first = |n: &str, r: Rules| candidates(n, &r, 0xabc).into_iter().next().unwrap();
        let p = "^[A-Z]{3}-\\d{2}$";
        assert_eq!(first("code", r(&|r| r.pattern = Some(p.into()))), json!("AAA-11"));
        assert_eq!(first("qty", r(&|r| { r.ty = Some("integer".into()); r.min = Some(5.0) })), json!(5));
        assert!(text_of(&first("email", r(&|r| r.min_len = Some(40)))).ends_with("@example.com"));
        assert_eq!(text_of(&first("email", r(&|r| r.max_len = Some(18)))).chars().count(), 18);
        assert_eq!(first("items", r(&|r| { r.ty = Some("array".into()); r.min_items = Some(1) })), json!([{}]));
        assert_eq!(first("role", r(&|r| r.one_of = vec![json!("user"), json!("admin")])), json!("user"));
        assert_eq!(variants("First name")[..2], ["firstName", "first_name"]);
        assert_eq!(variants("Email")[0], "email");
        assert_eq!(variants("customer_id")[..2], ["customer_id", "customerId"]);
        assert!(from_pattern("^(?=.*[A-Z]).{8,}$").is_none());
    }

    /// A strict little server, played by a closure: how many requests until it is happy?
    fn play(method: &str, start: &str, server: &dyn Fn(&str, &Value) -> String, max: usize) -> (Draft, usize, Result<(), String>) {
        let spec = TeachSpec { request: format!("{method} /x HTTP/1.1\nHost: a\n\n{start}"), empty: start.is_empty(), ..Default::default() };
        let mut d = Draft::new(&spec, 77).unwrap();
        for step in 1..=max {
            let t = d.text();
            let v = match d.shape {
                Shape::Json => d.body(),
                _ => json!({}),
            };
            let a = server(&t, &v);
            if a.is_empty() {
                return (d, step, Ok(()));
            }
            let l = problems(&Head::parse(b"HTTP/1.1 400 X\r\nContent-Type: application/json\r\n\r\n"), a.as_bytes());
            if let Err(e) = react(&mut d, &l, step, &mut Vec::new()) {
                return (d, step, Err(e));
            }
        }
        (d, max, Err("too many".into()))
    }

    #[test]
    fn learns_a_strict_endpoint() {
        let server = |_: &str, v: &Value| -> String {
            let e = |f: &str, m: &str| json!({ "errors": [{ "field": f, "message": m }] }).to_string();
            let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
            if v.get("email").is_none() || v.get("password").is_none() {
                return json!({ "errors": { "email": ["is required"], "password": ["is required"] } }).to_string();
            }
            if !s("email").contains('@') { return e("email", "must be a valid email"); }
            if s("password").len() < 14 { return e("password", "must be at least 14 characters"); }
            if !["user", "manager"].contains(&s("role").as_str()) { return e("role", "must be one of: user, manager"); }
            if !v["age"].is_i64() { return e("age", "must be an integer"); }
            if v["age"].as_i64().unwrap() < 40 { return e("age", "must be greater than or equal to 40"); }
            if v.pointer("/address/zip").is_none() { return e("address.zip", "is required"); }
            if v.pointer("/items/0/sku").is_none() { return if v["items"].as_array().is_none_or(|a| a.is_empty()) { e("items", "must contain at least 1 item") } else { e("items[0].sku", "is required") }; }
            if v.get("passwordConfirmation") != v.get("password") { return e("passwordConfirmation", "must match password"); }
            String::new()
        };
        let (d, n, r) = play("POST", "", &server, 30);
        assert!(r.is_ok(), "{r:?} {}", d.body());
        assert!(n <= 14, "{n} requests: {}", d.body());
        // what the tester already filled in stays
        let (d, _, r) = play("POST", r#"{"role":"manager","note":"mine"}"#, &server, 30);
        assert!(r.is_ok() && d.body()["role"] == "manager" && d.body()["note"] == "mine");
    }

    #[test]
    fn finds_the_place_and_the_name() {
        // reads forms only
        let (d, n, r) = play("POST", "", &|t, _| if t.contains("\n\nemail=test") { String::new() } else { r#"{"error":"email is required"}"#.into() }, 10);
        assert!(r.is_ok() && d.shape == Shape::Form && n == 3, "{n} {r:?}");
        // writes "First name", reads first_name
        let (d, n, r) = play("POST", "", &|_, v| if v.get("first_name").is_some() { String::new() } else { r#"{"error":"First name is required"}"#.into() }, 10);
        assert!(r.is_ok() && n == 3, "{n} {}", d.body());
        // GET: parameters go into the address
        let (d, _, r) = play("GET", "", &|t, _| if t.starts_with("GET /x?from=") { String::new() } else { r#"{"message":"Required request parameter 'from' for method parameter type LocalDate is not present"}"#.into() }, 10);
        assert!(r.is_ok(), "{}", d.text());
        // Rails: everything in one object
        let (d, _, r) = play("POST", "", &|_, v| if v.get("user").is_none() { r#"{"error":"param is missing or the value is empty: user"}"#.into() } else if v.pointer("/user/email").is_none() { r#"{"errors":{"email":["can't be blank"]}}"#.into() } else { String::new() }, 10);
        assert!(r.is_ok(), "{r:?} {}", d.body());
    }

    #[test]
    fn gives_up_and_says_on_what() {
        let (d, n, r) = play("POST", "", &|_, _| r#"{"errors":[{"field":"voucher","message":"voucher is not valid"}]}"#.into(), 40);
        let e = r.unwrap_err();
        assert!(e.contains("voucher") && n <= MAX_TRIES + 2, "{n} {e}");
        assert!(d.info()[0].stuck);
        // removed when the server doesn't want it
        let (d, _, r) = play("POST", r#"{"debug":1,"a":2}"#, &|_, v| if v.get("debug").is_some() { r#"{"error":"Unknown field \"debug\""}"#.into() } else { String::new() }, 5);
        assert!(r.is_ok() && d.body() == json!({ "a": 2 }));
    }

    #[test]
    fn a_refusal_with_status_200() {
        assert!(refused(200, br#"{"success":false,"errors":{"a":["x"]}}"#) && refused(422, b""));
        assert!(!refused(200, br#"{"success":true,"errors":[],"error":null}"#) && !refused(201, b"<html>") && !refused(200, br#"{"status":"active"}"#));
    }
}
