//! Small namespace-aware XML DOM with source offsets, and Canonical XML 1.0
//! (inclusive, with or without comments) for whole documents and element subtrees.

use anyhow::{Context, Result, anyhow, bail};
use quick_xml::events::Event;
use std::collections::BTreeMap;
use std::rc::Rc;

pub type NodeId = usize;
const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";

#[derive(Debug)]
pub struct Attr {
    pub qname: String,
    pub local: String,
    pub ns: String,
    pub value: String,
}

#[derive(Debug)]
pub struct Elem {
    pub qname: String,
    pub local: String,
    pub ns: String,
    pub inscope: Rc<BTreeMap<String, String>>,
    pub attrs: Vec<Attr>,
    pub children: Vec<NodeId>,
    pub parent: Option<NodeId>,
    /// byte offset of `<` of the start tag
    pub start: usize,
    /// byte offset just after the start tag (or the empty-element tag)
    pub start_tag_end: usize,
    /// byte offset of `</` of the end tag (== start_tag_end for empty elements)
    pub end_tag_start: usize,
    pub empty: bool,
}

#[derive(Debug)]
pub enum Node {
    Elem(Elem),
    Text(String),
    Comment(String),
    Pi(String, String),
}

pub struct Doc {
    pub nodes: Vec<Node>,
    pub top: Vec<NodeId>,
    pub root: NodeId,
}

fn norm_newlines(s: &str) -> String {
    s.replace("\r\n", "\n").replace('\r', "\n")
}

fn resolve_entity(name: &str) -> Result<char> {
    if let Some(num) = name.strip_prefix('#') {
        let v = if let Some(h) = num.strip_prefix('x') { u32::from_str_radix(h, 16)? } else { num.parse()? };
        return char::from_u32(v).ok_or_else(|| anyhow!("geçersiz karakter referansı &{name};"));
    }
    Ok(match name {
        "lt" => '<',
        "gt" => '>',
        "amp" => '&',
        "quot" => '"',
        "apos" => '\'',
        other => bail!("tanımsız XML varlığı &{other};"),
    })
}

fn unescape(raw: &str) -> Result<String> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let j = rest[i..].find(';').ok_or_else(|| anyhow!("kapanmamış XML varlığı"))? + i;
        out.push(resolve_entity(&rest[i + 1..j])?);
        rest = &rest[j + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn split_q(q: &str) -> (&str, &str) {
    match q.split_once(':') {
        Some((p, l)) => (p, l),
        None => ("", q),
    }
}

impl Doc {
    pub fn parse(src: &str) -> Result<Doc> {
        let mut r = quick_xml::Reader::from_str(src);
        let cfg = r.config_mut();
        cfg.trim_text(false);
        cfg.expand_empty_elements = false;
        cfg.check_end_names = true;
        let mut nodes: Vec<Node> = Vec::new();
        let mut top = Vec::new();
        let mut stack: Vec<NodeId> = Vec::new();
        let mut root = None;
        let empty_scope = Rc::new(BTreeMap::new());

        let push_node = |nodes: &mut Vec<Node>, top: &mut Vec<NodeId>, stack: &Vec<NodeId>, n: Node| -> NodeId {
            let id = nodes.len();
            nodes.push(n);
            match stack.last() {
                Some(&p) => {
                    if let Node::Elem(e) = &mut nodes[p] {
                        e.children.push(id);
                    }
                }
                None => top.push(id),
            }
            id
        };
        let append_text = |nodes: &mut Vec<Node>, top: &mut Vec<NodeId>, stack: &Vec<NodeId>, s: &str| {
            if s.is_empty() {
                return;
            }
            let last = match stack.last() {
                Some(&p) => match &nodes[p] {
                    Node::Elem(e) => e.children.last().copied(),
                    _ => None,
                },
                None => top.last().copied(),
            };
            if let Some(l) = last
                && let Node::Text(t) = &mut nodes[l]
            {
                t.push_str(s);
                return;
            }
            push_node(nodes, top, stack, Node::Text(s.to_string()));
        };

        loop {
            let before = r.buffer_position() as usize;
            let ev = r.read_event().with_context(|| format!("XML okunamadı (konum {})", r.error_position()))?;
            let after = r.buffer_position() as usize;
            match ev {
                Event::Eof => break,
                Event::Decl(d) => {
                    if let Some(Ok(enc)) = d.encoding() {
                        let e = String::from_utf8_lossy(&enc).to_ascii_uppercase();
                        if e != "UTF-8" && e != "UTF8" {
                            bail!("desteklenmeyen XML kodlaması: {e}");
                        }
                    }
                }
                Event::DocType(_) => {}
                ev2 @ (Event::Start(_) | Event::Empty(_)) => {
                    let (s, is_empty) = match ev2 {
                        Event::Start(s) => (s, false),
                        Event::Empty(s) => (s, true),
                        _ => unreachable!(),
                    };
                    let qname = std::str::from_utf8(s.name().as_ref())?.to_string();
                    let parent_scope = match stack.last() {
                        Some(&p) => match &nodes[p] {
                            Node::Elem(e) => e.inscope.clone(),
                            _ => empty_scope.clone(),
                        },
                        None => empty_scope.clone(),
                    };
                    let mut decls: Vec<(String, String)> = Vec::new();
                    let mut raw_attrs: Vec<(String, String)> = Vec::new();
                    for a in s.attributes() {
                        let a = a?;
                        let key = std::str::from_utf8(a.key.as_ref())?.to_string();
                        let raw = std::str::from_utf8(&a.value)?;
                        let normalized = norm_newlines(raw).replace(['\t', '\n'], " ");
                        let value = unescape(&normalized)?;
                        if key == "xmlns" {
                            decls.push((String::new(), value));
                        } else if let Some(p) = key.strip_prefix("xmlns:") {
                            decls.push((p.to_string(), value));
                        } else {
                            raw_attrs.push((key, value));
                        }
                    }
                    let inscope = if decls.is_empty() {
                        parent_scope
                    } else {
                        let mut m = (*parent_scope).clone();
                        for (p, u) in decls {
                            m.insert(p, u);
                        }
                        Rc::new(m)
                    };
                    let (pfx, local) = split_q(&qname);
                    let ns = inscope.get(pfx).cloned().unwrap_or_default();
                    if !pfx.is_empty() && ns.is_empty() && pfx != "xml" {
                        bail!("tanımsız namespace öneki: {pfx}");
                    }
                    let mut attrs = Vec::new();
                    for (k, v) in raw_attrs {
                        let (ap, al) = split_q(&k);
                        let ans = if ap.is_empty() {
                            String::new()
                        } else if ap == "xml" {
                            XML_NS.to_string()
                        } else {
                            inscope.get(ap).cloned().ok_or_else(|| anyhow!("tanımsız namespace öneki: {ap}"))?
                        };
                        attrs.push(Attr { local: al.to_string(), ns: ans, qname: k.clone(), value: v });
                    }
                    let elem = Elem {
                        local: local.to_string(),
                        ns,
                        qname: qname.clone(),
                        inscope,
                        attrs,
                        children: Vec::new(),
                        parent: stack.last().copied(),
                        start: before,
                        start_tag_end: after,
                        end_tag_start: after,
                        empty: is_empty,
                    };
                    let id = push_node(&mut nodes, &mut top, &stack, Node::Elem(elem));
                    if stack.is_empty() {
                        if root.is_some() {
                            bail!("birden fazla kök eleman");
                        }
                        root = Some(id);
                    }
                    if !is_empty {
                        stack.push(id);
                    }
                }
                Event::End(_) => {
                    let id = stack.pop().ok_or_else(|| anyhow!("fazla kapanış etiketi"))?;
                    if let Node::Elem(e) = &mut nodes[id] {
                        e.end_tag_start = before;
                    }
                }
                Event::Text(t) => {
                    let raw = std::str::from_utf8(t.as_ref())?;
                    let s = unescape(&norm_newlines(raw))?;
                    append_text(&mut nodes, &mut top, &stack, &s);
                }
                Event::GeneralRef(g) => {
                    let name = std::str::from_utf8(g.as_ref())?;
                    let c = resolve_entity(name)?;
                    append_text(&mut nodes, &mut top, &stack, &c.to_string());
                }
                Event::CData(c) => {
                    let s = norm_newlines(std::str::from_utf8(c.as_ref())?);
                    append_text(&mut nodes, &mut top, &stack, &s);
                }
                Event::Comment(c) => {
                    let s = norm_newlines(std::str::from_utf8(c.as_ref())?);
                    push_node(&mut nodes, &mut top, &stack, Node::Comment(s));
                }
                Event::PI(p) => {
                    let target = std::str::from_utf8(p.target())?.to_string();
                    let content = norm_newlines(std::str::from_utf8(p.content())?.trim_start());
                    push_node(&mut nodes, &mut top, &stack, Node::Pi(target, content));
                }
            }
        }
        if !stack.is_empty() {
            bail!("kapanmamış eleman");
        }
        let root = root.ok_or_else(|| anyhow!("XML kök elemanı yok"))?;
        Ok(Doc { nodes, top, root })
    }

    pub fn elem(&self, id: NodeId) -> &Elem {
        match &self.nodes[id] {
            Node::Elem(e) => e,
            _ => panic!("not an element"),
        }
    }

    /// All elements in document order.
    pub fn elements(&self) -> Vec<NodeId> {
        let mut out = Vec::new();
        let mut stack = vec![self.root];
        while let Some(id) = stack.pop() {
            out.push(id);
            for &c in self.elem(id).children.iter().rev() {
                if matches!(self.nodes[c], Node::Elem(_)) {
                    stack.push(c);
                }
            }
        }
        out
    }

    pub fn find_all(&self, ns: &str, local: &str) -> Vec<NodeId> {
        self.elements().into_iter().filter(|&id| self.elem(id).ns == ns && self.elem(id).local == local).collect()
    }

    pub fn find_by_id_attr(&self, value: &str) -> Option<NodeId> {
        self.elements().into_iter().find(|&id| self.elem(id).attrs.iter().any(|a| a.local == "Id" && a.ns.is_empty() && a.value == value))
    }

    pub fn text(&self, id: NodeId) -> String {
        let mut out = String::new();
        let mut stack = vec![id];
        while let Some(n) = stack.pop() {
            match &self.nodes[n] {
                Node::Text(t) => out.push_str(t),
                Node::Elem(e) => stack.extend(e.children.iter().rev()),
                _ => {}
            }
        }
        out
    }

    // ---------------------------------------------------------- C14N

    /// Canonical form of the whole document, optionally omitting one element subtree
    /// (enveloped-signature transform).
    pub fn c14n_document(&self, exclude: Option<NodeId>, comments: bool) -> String {
        let mut out = String::new();
        let mut before_root = true;
        for &n in &self.top {
            match &self.nodes[n] {
                Node::Elem(_) => {
                    self.c14n_elem(n, &BTreeMap::new(), &mut out, exclude, comments, false);
                    before_root = false;
                }
                Node::Comment(c) if comments => {
                    if !before_root {
                        out.push('\n');
                    }
                    out.push_str("<!--");
                    out.push_str(c);
                    out.push_str("-->");
                    if before_root {
                        out.push('\n');
                    }
                }
                Node::Pi(t, d) => {
                    if !before_root {
                        out.push('\n');
                    }
                    push_pi(&mut out, t, d);
                    if before_root {
                        out.push('\n');
                    }
                }
                _ => {}
            }
        }
        out
    }

    /// Canonical form of one element subtree (document subset = that element and descendants).
    pub fn c14n_subtree(&self, id: NodeId, comments: bool) -> String {
        let mut out = String::new();
        self.c14n_elem(id, &BTreeMap::new(), &mut out, None, comments, true);
        out
    }

    fn c14n_elem(
        &self,
        id: NodeId,
        rendered: &BTreeMap<String, String>,
        out: &mut String,
        exclude: Option<NodeId>,
        comments: bool,
        apex: bool,
    ) {
        if Some(id) == exclude {
            return;
        }
        let e = self.elem(id);
        out.push('<');
        out.push_str(&e.qname);
        // namespace axis
        let mine_default = e.inscope.get("").map(String::as_str).unwrap_or("");
        let parent_default = rendered.get("").map(String::as_str).unwrap_or("");
        if mine_default != parent_default {
            out.push_str(" xmlns=\"");
            escape_attr(out, mine_default);
            out.push('"');
        }
        for (p, u) in e.inscope.iter() {
            if p.is_empty() || p == "xml" || u.is_empty() {
                continue;
            }
            if rendered.get(p) != Some(u) {
                out.push_str(" xmlns:");
                out.push_str(p);
                out.push_str("=\"");
                escape_attr(out, u);
                out.push('"');
            }
        }
        // attribute axis
        let mut attrs: Vec<(&str, &str, &str, &str)> =
            e.attrs.iter().map(|a| (a.ns.as_str(), a.local.as_str(), a.qname.as_str(), a.value.as_str())).collect();
        if apex {
            let mut anc = e.parent;
            while let Some(a) = anc {
                let ae = self.elem(a);
                for at in &ae.attrs {
                    if at.ns == XML_NS && !attrs.iter().any(|(n, l, _, _)| *n == XML_NS && *l == at.local) {
                        attrs.push((XML_NS, &at.local, &at.qname, &at.value));
                    }
                }
                anc = ae.parent;
            }
        }
        attrs.sort_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));
        for (_, _, q, v) in attrs {
            out.push(' ');
            out.push_str(q);
            out.push_str("=\"");
            escape_attr(out, v);
            out.push('"');
        }
        out.push('>');
        let scope: BTreeMap<String, String> = (*e.inscope).clone();
        for &c in &e.children {
            match &self.nodes[c] {
                Node::Elem(_) => self.c14n_elem(c, &scope, out, exclude, comments, false),
                Node::Text(t) => escape_text(out, t),
                Node::Comment(t) => {
                    if comments {
                        out.push_str("<!--");
                        out.push_str(t);
                        out.push_str("-->");
                    }
                }
                Node::Pi(t, d) => push_pi(out, t, d),
            }
        }
        out.push_str("</");
        out.push_str(&e.qname);
        out.push('>');
    }
}

fn push_pi(out: &mut String, t: &str, d: &str) {
    out.push_str("<?");
    out.push_str(t);
    if !d.is_empty() {
        out.push(' ');
        out.push_str(d);
    }
    out.push_str("?>");
}

fn escape_text(out: &mut String, s: &str) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
    }
}

fn escape_attr(out: &mut String, s: &str) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
    }
}

/// Escape for element content in generated XML.
pub fn esc(s: &str) -> String {
    let mut out = String::new();
    escape_text(&mut out, s);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // Examples from the W3C Canonical XML 1.0 recommendation, section 3.
    #[test]
    fn w3c_3_1_pis_comments() {
        let src = "<?xml version=\"1.0\"?>\n\n<?xml-stylesheet   href=\"doc.xsl\"\n   type=\"text/xsl\"   ?>\n\n<!DOCTYPE doc SYSTEM \"doc.dtd\">\n\n<doc>Hello, world!<!-- Comment 1 --></doc>\n\n<?pi-without-data     ?>\n\n<!-- Comment 2 -->\n\n<!-- Comment 3 -->";
        let d = Doc::parse(src).unwrap();
        assert_eq!(
            d.c14n_document(None, false),
            "<?xml-stylesheet href=\"doc.xsl\"\n   type=\"text/xsl\"   ?>\n<doc>Hello, world!</doc>\n<?pi-without-data?>"
        );
        assert_eq!(
            d.c14n_document(None, true),
            "<?xml-stylesheet href=\"doc.xsl\"\n   type=\"text/xsl\"   ?>\n<doc>Hello, world!<!-- Comment 1 --></doc>\n<?pi-without-data?>\n<!-- Comment 2 -->\n<!-- Comment 3 -->"
        );
    }

    #[test]
    fn w3c_3_3_start_end_tags() {
        let src = r#"<doc>
   <e1   />
   <e2   ></e2>
   <e3   name = "elem3"   id="elem3"   />
   <e4   name="elem4"   id="elem4"   ></e4>
   <e5 a:attr="out" b:attr="sorted" attr2="all" attr="I'm"
      xmlns:b="http://www.ietf.org"
      xmlns:a="http://www.w3.org"
      xmlns="http://example.org"/>
   <e6 xmlns="" xmlns:a="http://www.w3.org">
      <e7 xmlns="http://www.ietf.org">
         <e8 xmlns="" xmlns:a="http://www.w3.org">
            <e9 xmlns="" xmlns:a="http://www.ietf.org"/>
         </e8>
      </e7>
   </e6>
</doc>"#;
        let expected = r#"<doc>
   <e1></e1>
   <e2></e2>
   <e3 id="elem3" name="elem3"></e3>
   <e4 id="elem4" name="elem4"></e4>
   <e5 xmlns="http://example.org" xmlns:a="http://www.w3.org" xmlns:b="http://www.ietf.org" attr="I'm" attr2="all" b:attr="sorted" a:attr="out"></e5>
   <e6 xmlns:a="http://www.w3.org">
      <e7 xmlns="http://www.ietf.org">
         <e8 xmlns="">
            <e9 xmlns:a="http://www.ietf.org"></e9>
         </e8>
      </e7>
   </e6>
</doc>"#;
        let d = Doc::parse(src).unwrap();
        assert_eq!(d.c14n_document(None, false), expected);
    }

    #[test]
    fn w3c_3_4_chars() {
        let src = "<doc>\n   <text>First line&#x0d;&#10;Second line</text>\n   <value>&#x32;</value>\n   <compute><![CDATA[value>\"0\" && value<\"10\" ?\"valid\":\"error\"]]></compute>\n   <compute expr='value>\"0\" &amp;&amp; value&lt;\"10\" ?\"valid\":\"error\"'>valid</compute>\n   <norm attr=' &apos;   &#x20;&#13;&#xa;&#9;   &apos; '/>\n</doc>";
        let expected = "<doc>\n   <text>First line&#xD;\nSecond line</text>\n   <value>2</value>\n   <compute>value&gt;\"0\" &amp;&amp; value&lt;\"10\" ?\"valid\":\"error\"</compute>\n   <compute expr=\"value>&quot;0&quot; &amp;&amp; value&lt;&quot;10&quot; ?&quot;valid&quot;:&quot;error&quot;\">valid</compute>\n   <norm attr=\" '    &#xD;&#xA;&#x9;   ' \"></norm>\n</doc>";
        let d = Doc::parse(src).unwrap();
        assert_eq!(d.c14n_document(None, false), expected);
    }

    #[test]
    fn subtree_inherits_namespaces() {
        let src = r#"<a:r xmlns:a="urn:a" xmlns="urn:d" xml:lang="tr"><x><b:y xmlns:b="urn:b" z="1"/></x></a:r>"#;
        let d = Doc::parse(src).unwrap();
        let y = d.find_all("urn:b", "y")[0];
        assert_eq!(d.c14n_subtree(y, false), r#"<b:y xmlns="urn:d" xmlns:a="urn:a" xmlns:b="urn:b" z="1" xml:lang="tr"></b:y>"#);
        let x = d.find_all("urn:d", "x")[0];
        assert_eq!(d.c14n_document(Some(x), false), r#"<a:r xmlns="urn:d" xmlns:a="urn:a" xml:lang="tr"></a:r>"#);
    }
}
