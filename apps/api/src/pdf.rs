//! A small, dependency-light PDF 1.7 writer for one-page documents.
//!
//! Only what the certificate needs: the 14 standard fonts (no embedding),
//! filled rectangles, lines, WinAnsi text, and one optional RGB image with an
//! alpha mask, all streams Flate-compressed. Text is escaped and limited to
//! Latin-1, so nothing in a value can break out of a string or an operator.

use std::fmt::Write as _;
use std::io::Write as _;

use flate2::write::ZlibEncoder;
use flate2::Compression;

pub const A4: (f32, f32) = (595.28, 841.89);

#[derive(Clone, Copy, Debug)]
pub enum Font {
    Regular,
    Bold,
    Mono,
}

impl Font {
    fn res(self) -> &'static str {
        match self {
            Font::Regular => "F1",
            Font::Bold => "F2",
            Font::Mono => "F3",
        }
    }
    /// Average advance per character as a fraction of the font size; good
    /// enough for right-aligning short labels.
    /// Advance width from the standard 14 fonts' metrics (Helvetica,
    /// Helvetica-Bold, Courier), in 1/1000 em. Characters outside printable
    /// ASCII use an average width.
    pub fn width(self, text: &str, size: f32) -> f32 {
        let units: u32 = text
            .chars()
            .map(|c| match self {
                Font::Mono => 600,
                Font::Regular => ascii_width(&HELVETICA, c),
                Font::Bold => ascii_width(&HELVETICA_BOLD, c),
            })
            .sum();
        units as f32 * size / 1000.0
    }
}

fn ascii_width(table: &[u16; 95], c: char) -> u32 {
    match c as u32 {
        n @ 32..=126 => u32::from(table[(n - 32) as usize]),
        _ => 556,
    }
}

/// Helvetica AFM widths for characters 32..=126.
#[rustfmt::skip]
const HELVETICA: [u16; 95] = [
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278,
    556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556,
    1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778,
    667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556,
    333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556,
    556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
];

/// Helvetica-Bold AFM widths for characters 32..=126.
#[rustfmt::skip]
const HELVETICA_BOLD: [u16; 95] = [
    278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278,
    556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611,
    975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778,
    667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556,
    333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611,
    611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584,
];

#[derive(Clone, Copy, Debug)]
pub struct Rgb(pub f32, pub f32, pub f32);

impl Rgb {
    pub fn hex(h: u32) -> Self {
        Rgb(
            ((h >> 16) & 0xff) as f32 / 255.0,
            ((h >> 8) & 0xff) as f32 / 255.0,
            (h & 0xff) as f32 / 255.0,
        )
    }
}

/// Decoded image: 8-bit RGB plus optional 8-bit alpha.
pub struct Image {
    pub width: u32,
    pub height: u32,
    pub rgb: Vec<u8>,
    pub alpha: Option<Vec<u8>>,
}

#[derive(Default)]
pub struct Page {
    ops: String,
    image: Option<Image>,
}

/// Latin-1 only, PDF string escaping; anything else becomes '?'.
fn escape(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() + 2);
    for c in text.chars() {
        let b = match c {
            '\u{2014}' | '\u{2013}' => b'-',
            '\u{2019}' | '\u{2018}' => b'\'',
            '\u{201c}' | '\u{201d}' => b'"',
            c if (c as u32) < 0x20 => b' ',
            c if (c as u32) <= 0xff => c as u32 as u8,
            _ => b'?',
        };
        if matches!(b, b'(' | b')' | b'\\') {
            out.push(b'\\');
        }
        out.push(b);
    }
    out
}

impl Page {
    pub fn fill_rect(&mut self, x: f32, y: f32, w: f32, h: f32, c: Rgb) {
        let _ = writeln!(
            self.ops,
            "{:.3} {:.3} {:.3} rg {x:.2} {y:.2} {w:.2} {h:.2} re f",
            c.0, c.1, c.2
        );
    }

    pub fn stroke_rect(&mut self, x: f32, y: f32, w: f32, h: f32, c: Rgb, width: f32) {
        let _ = writeln!(
            self.ops,
            "{:.3} {:.3} {:.3} RG {width:.2} w {x:.2} {y:.2} {w:.2} {h:.2} re S",
            c.0, c.1, c.2
        );
    }

    pub fn line(&mut self, x1: f32, y1: f32, x2: f32, y2: f32, c: Rgb, width: f32) {
        let _ = writeln!(
            self.ops,
            "{:.3} {:.3} {:.3} RG {width:.2} w {x1:.2} {y1:.2} m {x2:.2} {y2:.2} l S",
            c.0, c.1, c.2
        );
    }

    pub fn text(&mut self, x: f32, y: f32, font: Font, size: f32, c: Rgb, text: &str) {
        // Latin-1 bytes above 0x7f are written as octal escapes so the
        // content stream stays ASCII.
        let mut lit = String::with_capacity(text.len() + 8);
        for b in escape(text) {
            if b >= 0x80 {
                let _ = write!(lit, "\\{b:03o}");
            } else {
                lit.push(b as char);
            }
        }
        let _ = writeln!(
            self.ops,
            "BT /{} {size:.1} Tf {:.3} {:.3} {:.3} rg {x:.2} {y:.2} Td ({lit}) Tj ET",
            font.res(),
            c.0,
            c.1,
            c.2
        );
    }

    pub fn text_right(&mut self, right: f32, y: f32, font: Font, size: f32, c: Rgb, text: &str) {
        let w = font.width(text, size);
        self.text(right - w, y, font, size, c, text);
    }

    /// Places the page's single image (scaled into w x h).
    pub fn image(&mut self, img: Image, x: f32, y: f32, w: f32, h: f32) {
        self.image = Some(img);
        let _ = writeln!(self.ops, "q {w:.2} 0 0 {h:.2} {x:.2} {y:.2} cm /Im1 Do Q");
    }
}

fn deflate(data: &[u8]) -> Vec<u8> {
    let mut e = ZlibEncoder::new(Vec::new(), Compression::default());
    let _ = e.write_all(data);
    e.finish().unwrap_or_default()
}

/// Document metadata written to the Info dictionary.
pub struct Info<'a> {
    pub title: &'a str,
    pub subject: &'a str,
    pub keywords: &'a str,
    pub creation_date: &'a str,
}

/// Serialises one page to PDF bytes.
pub fn render(page: Page, info: &Info<'_>) -> Vec<u8> {
    let mut objs: Vec<Vec<u8>> = Vec::new();
    // 1 catalog, 2 pages, 3 page, 4-6 fonts, 7 content, 8 info, [9 image, 10 smask]
    let has_img = page.image.is_some();
    objs.push(b"<< /Type /Catalog /Pages 2 0 R >>".to_vec());
    objs.push(b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec());
    let xobj = if has_img {
        " /XObject << /Im1 9 0 R >>"
    } else {
        ""
    };
    objs.push(
        format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {:.2} {:.2}] \
             /Resources << /Font << /F1 4 0 R /F2 5 0 R /F3 6 0 R >>{xobj} >> /Contents 7 0 R >>",
            A4.0, A4.1
        )
        .into_bytes(),
    );
    for base in ["Helvetica", "Helvetica-Bold", "Courier"] {
        objs.push(
            format!(
                "<< /Type /Font /Subtype /Type1 /BaseFont /{base} /Encoding /WinAnsiEncoding >>"
            )
            .into_bytes(),
        );
    }
    let content = deflate(page.ops.as_bytes());
    let mut c = format!(
        "<< /Length {} /Filter /FlateDecode >>\nstream\n",
        content.len()
    )
    .into_bytes();
    c.extend_from_slice(&content);
    c.extend_from_slice(b"\nendstream");
    objs.push(c);
    let mut info_obj = b"<< /Producer (ShipGate) /Creator (ShipGate) /Title (".to_vec();
    info_obj.extend(escape(info.title));
    info_obj.extend_from_slice(b") /Subject (");
    info_obj.extend(escape(info.subject));
    info_obj.extend_from_slice(b") /Keywords (");
    info_obj.extend(escape(info.keywords));
    info_obj.extend_from_slice(b") /CreationDate (");
    info_obj.extend(escape(info.creation_date));
    info_obj.extend_from_slice(b") >>");
    objs.push(info_obj);
    if let Some(img) = page.image {
        let data = deflate(&img.rgb);
        let smask = if img.alpha.is_some() {
            " /SMask 10 0 R"
        } else {
            ""
        };
        let mut o = format!(
            "<< /Type /XObject /Subtype /Image /Width {} /Height {} /ColorSpace /DeviceRGB \
             /BitsPerComponent 8 /Filter /FlateDecode{smask} /Length {} >>\nstream\n",
            img.width,
            img.height,
            data.len()
        )
        .into_bytes();
        o.extend_from_slice(&data);
        o.extend_from_slice(b"\nendstream");
        objs.push(o);
        if let Some(a) = img.alpha {
            let data = deflate(&a);
            let mut o = format!(
                "<< /Type /XObject /Subtype /Image /Width {} /Height {} /ColorSpace /DeviceGray \
                 /BitsPerComponent 8 /Filter /FlateDecode /Length {} >>\nstream\n",
                img.width,
                img.height,
                data.len()
            )
            .into_bytes();
            o.extend_from_slice(&data);
            o.extend_from_slice(b"\nendstream");
            objs.push(o);
        }
    }

    let mut out = b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n".to_vec();
    let mut offsets = Vec::with_capacity(objs.len());
    for (i, o) in objs.iter().enumerate() {
        offsets.push(out.len());
        out.extend(format!("{} 0 obj\n", i + 1).into_bytes());
        out.extend_from_slice(o);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref = out.len();
    out.extend(format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).into_bytes());
    for off in offsets {
        out.extend(format!("{off:010} 00000 n \n").into_bytes());
    }
    out.extend(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R /Info 8 0 R >>\nstartxref\n{xref}\n%%EOF\n",
            objs.len() + 1
        )
        .into_bytes(),
    );
    out
}

/// Decodes a PNG (any colour type, 8-bit output) for embedding. Rejects
/// images over 2,000 px a side.
pub fn decode_png(bytes: &[u8]) -> Option<Image> {
    let mut decoder = png::Decoder::new(std::io::Cursor::new(bytes));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().ok()?;
    let (w, h) = (reader.info().width, reader.info().height);
    if w == 0 || h == 0 || w > 2000 || h > 2000 {
        return None;
    }
    let mut buf = vec![0; reader.output_buffer_size()];
    let frame = reader.next_frame(&mut buf).ok()?;
    let data = &buf[..frame.buffer_size()];
    let px = (w * h) as usize;
    let (rgb, alpha) = match frame.color_type {
        png::ColorType::Rgb => (data.to_vec(), None),
        png::ColorType::Rgba => {
            let mut rgb = Vec::with_capacity(px * 3);
            let mut a = Vec::with_capacity(px);
            for p in data.chunks_exact(4) {
                rgb.extend_from_slice(&p[..3]);
                a.push(p[3]);
            }
            (rgb, Some(a))
        }
        png::ColorType::Grayscale => (data.iter().flat_map(|g| [*g, *g, *g]).collect(), None),
        png::ColorType::GrayscaleAlpha => {
            let mut rgb = Vec::with_capacity(px * 3);
            let mut a = Vec::with_capacity(px);
            for p in data.chunks_exact(2) {
                rgb.extend_from_slice(&[p[0], p[0], p[0]]);
                a.push(p[1]);
            }
            (rgb, Some(a))
        }
        png::ColorType::Indexed => return None,
    };
    (rgb.len() == px * 3).then_some(Image {
        width: w,
        height: h,
        rgb,
        alpha,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn widths_follow_helvetica_metrics() {
        // "W" is 944 units in both weights; "i" differs (222 vs 278).
        assert!((Font::Regular.width("W", 10.0) - 9.44).abs() < 1e-4);
        assert!((Font::Bold.width("i", 10.0) - 2.78).abs() < 1e-4);
        assert!((Font::Mono.width("abc", 10.0) - 18.0).abs() < 1e-4);
    }

    #[test]
    fn text_cannot_break_out_of_its_string() {
        let mut p = Page::default();
        p.text(
            10.0,
            10.0,
            Font::Regular,
            12.0,
            Rgb(0.0, 0.0, 0.0),
            "a) Tj (evil\\ é 漢",
        );
        assert!(
            p.ops.contains("(a\\) Tj \\(evil\\\\ \\351 ?) Tj"),
            "{}",
            p.ops
        );
    }

    #[test]
    fn output_is_a_well_formed_pdf() {
        let mut p = Page::default();
        p.fill_rect(0.0, 0.0, 10.0, 10.0, Rgb::hex(0x10b981));
        p.text(20.0, 20.0, Font::Bold, 10.0, Rgb::hex(0), "Hello");
        let pdf = render(
            p,
            &Info {
                title: "T",
                subject: "S",
                keywords: "K",
                creation_date: "D:20261213000000Z",
            },
        );
        // Work on bytes: the binary header comment and compressed streams are
        // not UTF-8, so a lossy string would shift every offset.
        assert!(pdf.starts_with(b"%PDF-1.7"));
        let tail = String::from_utf8(pdf[pdf.len() - 64..].to_vec()).unwrap();
        assert!(tail.trim_end().ends_with("%%EOF"));
        // xref offsets point at the objects they claim to.
        let xref_pos: usize = tail
            .rsplit("startxref\n")
            .next()
            .unwrap()
            .lines()
            .next()
            .unwrap()
            .parse()
            .unwrap();
        assert!(pdf[xref_pos..].starts_with(b"xref"));
        let xref = String::from_utf8_lossy(&pdf[xref_pos..]);
        let first = xref.lines().nth(3).unwrap();
        let off: usize = first[..10].parse().unwrap();
        assert!(pdf[off..].starts_with(b"1 0 obj"));
    }

    #[test]
    fn png_with_alpha_is_split_into_rgb_and_mask() {
        let mut buf = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut buf, 2, 1);
            enc.set_color(png::ColorType::Rgba);
            enc.set_depth(png::BitDepth::Eight);
            let mut w = enc.write_header().unwrap();
            w.write_image_data(&[255, 0, 0, 128, 0, 255, 0, 255])
                .unwrap();
        }
        let img = decode_png(&buf).unwrap();
        assert_eq!(img.rgb, vec![255, 0, 0, 0, 255, 0]);
        assert_eq!(img.alpha.unwrap(), vec![128, 255]);
    }
}
