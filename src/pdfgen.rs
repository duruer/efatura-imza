//! Tiny PDF layout engine for the application-form PDFs: A4, 36 pt margins,
//! Helvetica / Helvetica-Bold with a Windows-1254 (Turkish) encoding, paragraphs,
//! bordered tables and numbered lists.

const PAGE_W: f32 = 595.0;
const PAGE_H: f32 = 842.0;
const MARGIN: f32 = 36.0;
pub const TEXT_W: f32 = PAGE_W - 2.0 * MARGIN;
const PAD: f32 = 2.0;

#[derive(Clone, Copy, PartialEq)]
pub enum Align {
    Left,
    Center,
    Right,
    Justify,
}

#[derive(Clone, Copy)]
pub struct Font {
    pub bold: bool,
    pub size: f32,
}

pub const fn font(bold: bool, size: f32) -> Font {
    Font { bold, size }
}

// Helvetica / Helvetica-Bold advance widths (1/1000 em) for ASCII 32..=126.
const HELV: [u16; 95] = [
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556, 556,
    556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667,
    778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556, 556,
    222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
];
const HELV_BOLD: [u16; 95] = [
    278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556, 556,
    556, 333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778, 667,
    778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556, 333, 556, 611, 556, 611, 556, 333, 611, 611,
    278, 278, 556, 278, 889, 611, 611, 611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584,
];

fn char_width(c: char, bold: bool) -> u16 {
    let t = if bold { &HELV_BOLD } else { &HELV };
    let base = |b: char| t[(b as usize) - 32];
    match c {
        ' '..='~' => t[(c as usize) - 32],
        'Ç' => base('C'),
        'ç' => base('c'),
        'Ö' | 'Ò' | 'Ó' | 'Ô' | 'Õ' => base('O'),
        'ö' | 'ò' | 'ó' | 'ô' | 'õ' => base('o'),
        'Ü' | 'Ù' | 'Ú' | 'Û' => base('U'),
        'ü' | 'ù' | 'ú' | 'û' => base('u'),
        'Ğ' => base('G'),
        'ğ' => base('g'),
        'İ' | 'Í' | 'Ì' | 'Î' | 'Ï' => base('I'),
        'ı' => 278,
        'í' | 'ì' | 'î' | 'ï' => 278,
        'Ş' => base('S'),
        'ş' => base('s'),
        'Â' | 'Á' | 'À' | 'Ä' | 'Å' => base('A'),
        'â' | 'á' | 'à' | 'ä' | 'å' => base('a'),
        'É' | 'È' | 'Ê' | 'Ë' => base('E'),
        'é' | 'è' | 'ê' | 'ë' => base('e'),
        '’' | '‘' => {
            if bold {
                278
            } else {
                222
            }
        }
        '“' | '”' => {
            if bold {
                500
            } else {
                333
            }
        }
        '–' => 556,
        '—' => 1000,
        _ => 556,
    }
}

pub fn text_width(s: &str, f: Font) -> f32 {
    s.chars().map(|c| char_width(c, f.bold) as f32).sum::<f32>() * f.size / 1000.0
}

fn encode(s: &str) -> Vec<u8> {
    let (b, _, _) = encoding_rs::WINDOWS_1254.encode(s);
    b.into_owned()
}

fn pdf_literal(s: &str) -> String {
    let mut out = String::from("(");
    for b in encode(s) {
        match b {
            b'(' | b')' | b'\\' => {
                out.push('\\');
                out.push(b as char);
            }
            0x20..=0x7E => out.push(b as char),
            _ => out.push_str(&format!("\\{b:03o}")),
        }
    }
    out.push(')');
    out
}

/// Wraps text into lines that fit `width`.
fn wrap(text: &str, f: Font, width: f32) -> Vec<String> {
    let mut lines = Vec::new();
    for para in text.split('\n') {
        let mut cur = String::new();
        for word in para.split(' ') {
            let cand = if cur.is_empty() { word.to_string() } else { format!("{cur} {word}") };
            if text_width(&cand, f) <= width || cur.is_empty() {
                // a single word longer than the line is broken by characters
                if cur.is_empty() && text_width(word, f) > width {
                    let mut piece = String::new();
                    for ch in word.chars() {
                        let next = format!("{piece}{ch}");
                        if text_width(&next, f) > width && !piece.is_empty() {
                            lines.push(std::mem::take(&mut piece));
                        }
                        piece.push(ch);
                    }
                    cur = piece;
                } else {
                    cur = cand;
                }
            } else {
                lines.push(std::mem::replace(&mut cur, word.to_string()));
            }
        }
        lines.push(cur);
    }
    lines
}

pub struct Cell {
    pub text: String,
    pub font: Font,
    pub colspan: usize,
    pub grey: bool,
}

pub fn cell(text: impl Into<String>, f: Font) -> Cell {
    Cell { text: text.into(), font: f, colspan: 1, grey: false }
}

pub fn header(text: impl Into<String>, f: Font, colspan: usize, grey: bool) -> Cell {
    Cell { text: text.into(), font: f, colspan, grey }
}

pub struct Pdf {
    pages: Vec<String>,
    cur: String,
    y: f32,
    pub title: String,
}

impl Pdf {
    pub fn new(title: &str) -> Pdf {
        Pdf { pages: Vec::new(), cur: String::new(), y: PAGE_H - MARGIN, title: title.to_string() }
    }

    fn ensure(&mut self, h: f32) {
        if self.y - h < MARGIN && !self.cur.is_empty() {
            self.pages.push(std::mem::take(&mut self.cur));
            self.y = PAGE_H - MARGIN;
        }
    }

    fn draw_text(&mut self, x: f32, y: f32, s: &str, f: Font, word_spacing: f32) {
        let fname = if f.bold { "F2" } else { "F1" };
        if word_spacing != 0.0 {
            self.cur.push_str(&format!("BT /{fname} {} Tf {:.3} Tw {x:.2} {y:.2} Td {} Tj 0 Tw ET\n", f.size, word_spacing, pdf_literal(s)));
        } else {
            self.cur.push_str(&format!("BT /{fname} {} Tf {x:.2} {y:.2} Td {} Tj ET\n", f.size, pdf_literal(s)));
        }
    }

    /// Draws wrapped lines inside [x, x+w] starting at line top `top`. With
    /// `Align::Justify` every line except the last one of the paragraph is stretched;
    /// `stretch_last` also stretches the last line given (used for line-by-line drawing).
    fn lines_at(&mut self, lines: &[String], x: f32, w: f32, top: f32, f: Font, align: Align, stretch_last: bool) {
        let lead = f.size * 1.5;
        for (i, line) in lines.iter().enumerate() {
            let base = top - lead * (i as f32 + 1.0) + f.size * 0.35;
            let lw = text_width(line, f);
            let last = i + 1 == lines.len() && !stretch_last;
            let (dx, ws) = match align {
                Align::Left => (0.0, 0.0),
                Align::Center => ((w - lw) / 2.0, 0.0),
                Align::Right => (w - lw, 0.0),
                Align::Justify => {
                    let spaces = line.matches(' ').count();
                    if last || spaces == 0 { (0.0, 0.0) } else { (0.0, (w - lw) / spaces as f32) }
                }
            };
            self.draw_text(x + dx, base, line, f, ws);
        }
    }

    pub fn para(&mut self, text: &str, f: Font, align: Align) {
        let lines = wrap(text, f, TEXT_W);
        let lead = f.size * 1.5;
        for line in lines {
            self.ensure(lead);
            let top = self.y;
            self.lines_at(std::slice::from_ref(&line), MARGIN, TEXT_W, top, f, if align == Align::Justify { Align::Left } else { align }, false);
            self.y -= lead;
        }
    }

    /// Justified paragraph (all lines but the last stretched).
    pub fn para_justified(&mut self, text: &str, f: Font) {
        let lines = wrap(text, f, TEXT_W);
        let lead = f.size * 1.5;
        let n = lines.len();
        for (i, line) in lines.into_iter().enumerate() {
            self.ensure(lead);
            let top = self.y;
            self.lines_at(std::slice::from_ref(&line), MARGIN, TEXT_W, top, f, Align::Justify, i + 1 < n);
            self.y -= lead;
        }
    }

    pub fn empty_line(&mut self) {
        self.ensure(18.0);
        self.y -= 18.0;
    }

    pub fn empty_lines(&mut self, n: usize) {
        for _ in 0..n {
            self.empty_line();
        }
    }

    /// Numbered list with hanging indent.
    pub fn numbered(&mut self, items: &[&str], f: Font, justify: bool) {
        let n = items.len();
        let indent = text_width(&format!("{n}. "), f) + 4.0;
        let lead = f.size * 1.5;
        for (i, item) in items.iter().enumerate() {
            let lines = wrap(item, f, TEXT_W - indent);
            let count = lines.len();
            for (j, line) in lines.into_iter().enumerate() {
                self.ensure(lead);
                let top = self.y;
                if j == 0 {
                    self.lines_at(&[format!("{}.", i + 1)], MARGIN, indent, top, f, Align::Left, false);
                }
                let al = if justify { Align::Justify } else { Align::Left };
                self.lines_at(std::slice::from_ref(&line), MARGIN + indent, TEXT_W - indent, top, f, al, j + 1 < count);
                self.y -= lead;
            }
        }
    }

    /// Table with relative column widths; `width` in points (left-aligned at the margin).
    pub fn table(&mut self, rel: &[f32], width: f32, rows: Vec<Vec<Cell>>) {
        let total: f32 = rel.iter().sum();
        let cols: Vec<f32> = rel.iter().map(|r| width * r / total).collect();
        for row in rows {
            // layout
            let mut placed = Vec::new();
            let mut col = 0;
            let mut row_h: f32 = 0.0;
            for c in row {
                let span = c.colspan.max(1).min(cols.len() - col.min(cols.len() - 1));
                let w: f32 = cols[col..(col + span).min(cols.len())].iter().sum();
                let x = MARGIN + cols[..col].iter().sum::<f32>();
                let lines = wrap(&c.text, c.font, w - 2.0 * PAD);
                let h = lines.len() as f32 * c.font.size * 1.5 + 2.0 * PAD;
                row_h = row_h.max(h);
                placed.push((x, w, lines, c));
                col += span;
                if col >= cols.len() {
                    break;
                }
            }
            // pad missing cells so borders stay closed
            while col < cols.len() {
                let x = MARGIN + cols[..col].iter().sum::<f32>();
                placed.push((x, cols[col], vec![], cell("", font(false, 12.0))));
                col += 1;
            }
            self.ensure(row_h);
            let top = self.y;
            for (x, w, lines, c) in placed {
                if c.grey {
                    self.cur.push_str(&format!("0.8 g {x:.2} {:.2} {w:.2} {row_h:.2} re f 0 g\n", top - row_h));
                }
                self.cur.push_str(&format!("0.5 w {x:.2} {:.2} {w:.2} {row_h:.2} re S\n", top - row_h));
                self.lines_at(&lines, x + PAD, w - 2.0 * PAD, top - PAD, c.font, Align::Left, false);
            }
            self.y -= row_h;
        }
    }

    pub fn finish(mut self) -> Vec<u8> {
        if !self.cur.is_empty() || self.pages.is_empty() {
            self.pages.push(std::mem::take(&mut self.cur));
        }
        let mut objs: Vec<String> = Vec::new();
        // 1 catalog, 2 pages, 3 encoding, 4 F1, 5 F2, 6 info, then (page, content) pairs
        let n = self.pages.len();
        let kids: Vec<String> = (0..n).map(|i| format!("{} 0 R", 7 + 2 * i)).collect();
        objs.push("<< /Type /Catalog /Pages 2 0 R >>".into());
        objs.push(format!("<< /Type /Pages /Kids [{}] /Count {n} >>", kids.join(" ")));
        objs.push(
            "<< /Type /Encoding /BaseEncoding /WinAnsiEncoding /Differences [208 /Gbreve 221 /Idotaccent /Scedilla 240 /gbreve 253 /dotlessi /scedilla] >>"
                .into(),
        );
        objs.push("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding 3 0 R >>".into());
        objs.push("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding 3 0 R >>".into());
        let utf16 = |s: &str| {
            let mut h = String::from("<FEFF");
            for u in s.encode_utf16() {
                h.push_str(&format!("{u:04X}"));
            }
            h.push('>');
            h
        };
        let now = chrono::Local::now();
        let off = now.format("%z").to_string();
        let date = format!("(D:{}{}'{}')", now.format("%Y%m%d%H%M%S"), &off[..3], &off[3..]);
        let t = utf16(&self.title);
        objs.push(format!(
            "<< /Title {t} /Subject {t} /Author {t} /Creator {t} /Producer (efatura-ws) /CreationDate {date} /ModDate {date} >>"
        ));
        for (i, content) in self.pages.iter().enumerate() {
            objs.push(format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W} {PAGE_H}] /Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> /Contents {} 0 R >>",
                8 + 2 * i
            ));
            objs.push(format!("<< /Length {} >>\nstream\n{content}endstream", content.len()));
        }
        let mut out: Vec<u8> = b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n".to_vec();
        let mut offsets = Vec::new();
        for (i, o) in objs.iter().enumerate() {
            offsets.push(out.len());
            out.extend_from_slice(format!("{} 0 obj\n{o}\nendobj\n", i + 1).as_bytes());
        }
        let xref = out.len();
        out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes());
        for o in offsets {
            out.extend_from_slice(format!("{o:010} 00000 n \n").as_bytes());
        }
        out.extend_from_slice(format!("trailer\n<< /Size {} /Root 1 0 R /Info 6 0 R >>\nstartxref\n{xref}\n%%EOF\n", objs.len() + 1).as_bytes());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn encodes_turkish() {
        assert_eq!(encode("ğĞıİşŞ"), vec![0xF0, 0xD0, 0xFD, 0xDD, 0xFE, 0xDE]);
        assert_eq!(pdf_literal("a(b)"), "(a\\(b\\))");
    }
    #[test]
    fn builds_loadable_pdf() {
        let mut p = Pdf::new("Gelir İdaresi Başkanlığı");
        p.para("Başlık", font(true, 12.0), Align::Center);
        p.table(&[1.0, 2.0], TEXT_W, vec![vec![header("Bölüm", font(true, 12.0), 2, true)], vec![cell("Ad :", font(false, 12.0)), cell("Şükrü Öğüt", font(false, 12.0))]]);
        for _ in 0..80 {
            p.para("uzun bir satır ".repeat(10).as_str(), font(false, 12.0), Align::Left);
        }
        let b = p.finish();
        let d = lopdf::Document::load_mem(&b).unwrap();
        assert!(d.get_pages().len() > 1);
    }
}
