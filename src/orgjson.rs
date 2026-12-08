//! org.json-compatible helpers: compact serialization with org.json's escaping rules
//! and `getString` semantics (any value → its text form).

use serde_json::{Map, Value};

pub fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    let mut prev = '\0';
    for c in s.chars() {
        match c {
            '\\' | '"' => {
                out.push('\\');
                out.push(c);
            }
            '/' => {
                if prev == '<' {
                    out.push('\\');
                }
                out.push(c);
            }
            '\u{8}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if c < ' ' || ('\u{80}'..'\u{a0}').contains(&c) || ('\u{2000}'..'\u{2100}').contains(&c) => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
        prev = c;
    }
    out.push('"');
    out
}

pub fn to_string(v: &Value) -> String {
    match v {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => quote(s),
        Value::Array(a) => format!("[{}]", a.iter().map(to_string).collect::<Vec<_>>().join(",")),
        Value::Object(o) => format!("{{{}}}", o.iter().map(|(k, v)| format!("{}:{}", quote(k), to_string(v))).collect::<Vec<_>>().join(",")),
    }
}

/// org.json `getString`: missing → None; strings as-is; anything else → its JSON text.
pub fn get_string(m: &Map<String, Value>, k: &str) -> Option<String> {
    m.get(k).map(|v| match v {
        Value::String(s) => s.clone(),
        other => to_string(other),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn escaping() {
        assert_eq!(quote("a</b\"\\\n"), "\"a<\\/b\\\"\\\\\\n\"");
        let v: Value = serde_json::from_str(r#"["x","y"]"#).unwrap();
        assert_eq!(to_string(&v), r#"["x","y"]"#);
    }
}
