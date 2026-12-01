// A small PDF writer: text in the three standard fonts plus Japanese, rectangles, lines,
// circles, arcs and links. It exists so the report can be produced in the
// browser with no library to download, including on pages whose CSP would block
// one. Coordinates are in points with the origin at the top left of the page.

// Advance widths (1/1000 em) for ASCII 32..126.
const HELVETICA = [278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584];
const HELVETICA_BOLD = [278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556, 333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611, 611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584];

const FONTS = {
    regular: { ref: 'F1', base: 'Helvetica', widths: HELVETICA },
    bold: { ref: 'F2', base: 'Helvetica-Bold', widths: HELVETICA_BOLD },
    mono: { ref: 'F3', base: 'Courier', widths: null }
};

// Characters outside Latin-1 that the standard fonts can still draw (Windows-1252 positions).
const CP1252 = { '€': 0x80, '…': 0x85, '‘': 0x91, '’': 0x92, '“': 0x93, '”': 0x94, '•': 0x95, '–': 0x96, '—': 0x97 };

// Everything else in this range (Greek, Cyrillic, kana, kanji, full-width forms) is drawn with a
// Japanese font that PDF readers supply themselves, so no font file has to be embedded.
const isLatinChar = (ch, code) => (code >= 32 && code <= 126) || (code >= 160 && code <= 255) || CP1252[ch] !== undefined;
// Only what a Japanese font is sure to have: plain Greek and Russian letters, kana, kanji, CJK punctuation and
// full-width forms. Korean, Arabic, Thai and the rest are not in it and would print as empty boxes.
const isWideChar = (code) => (code >= 0x0391 && code <= 0x03a9 && code !== 0x03a2) || (code >= 0x03b1 && code <= 0x03c9 && code !== 0x03c2) ||
    (code >= 0x0410 && code <= 0x044f) || code === 0x0401 || code === 0x0451 || (code >= 0x3001 && code <= 0x3015) ||
    (code >= 0x3041 && code <= 0x3093) || (code >= 0x30a1 && code <= 0x30f6) || code === 0x30fb || code === 0x30fc ||
    (code >= 0x4e00 && code <= 0x9fa5) || (code >= 0xff01 && code <= 0xff5e);

/* Tidies text for drawing. Characters no font here can draw (emoji, rare scripts) become "?". Safe to apply twice. */
export function cleanText(text) {
    let out = '';
    const s = String(text === null || text === undefined ? '' : text).replace(/\u2192/g, '->').replace(/[\u00a0\u2009\u202f\u3000]/g, ' ').replace(/\r?\n|\t/g, ' ');
    // Half-width katakana becomes full-width, so every wide character is one em.
    for (const ch of s.replace(/[\uff61-\uff9f]+/g, (kana) => kana.normalize('NFKC'))) {
        const code = ch.codePointAt(0);
        if (isLatinChar(ch, code) || isWideChar(code)) {
            out += ch;
        } else if (code >= 32) {
            out += '?';
        }
    }
    return out;
}

/* One byte per character, for the standard fonts and for link addresses. */
function latinBytes(text) {
    let out = '';
    for (const ch of text) {
        const code = ch.codePointAt(0);
        out += CP1252[ch] !== undefined ? String.fromCharCode(CP1252[ch]) : (code <= 255 ? ch : '?');
    }
    return out;
}

const hex16 = (text) => Array.from(text, (ch) => ch.charCodeAt(0).toString(16).padStart(4, '0')).join('').toUpperCase();

const escapeText = (latin) => latin.replace(/[\\()]/g, (c) => '\\' + c);
const num = (n) => (Math.round(n * 100) / 100).toString();
const rgb = (c) => c.map((v) => num(v / 255)).join(' ');

export function hexColor(hex) {
    const h = hex.replace('#', '');
    return [parseInt(h.slice(0, 2), 16), parseInt(h.slice(2, 4), 16), parseInt(h.slice(4, 6), 16)];
}

export class Pdf {
    constructor({ title = 'Report', author = 'Hotaru', subject = '', width = 595.28, height = 841.89 } = {}) {
        this.meta = { title, author, subject };
        this.width = width;
        this.height = height;
        this.pages = [];
        this.page = null;
    }

    addPage() {
        this.page = { ops: [], links: [] };
        this.pages.push(this.page);
        return this.pages.length;
    }

    textWidth(text, font = 'regular', size = 10) {
        const f = FONTS[font];
        let total = 0;
        for (const ch of cleanText(text)) {
            const code = ch.codePointAt(0);
            if (isWideChar(code) && CP1252[ch] === undefined) {
                total += 1000;
            } else if (!f.widths) {
                total += 600;
            } else {
                total += code >= 32 && code <= 126 ? f.widths[code - 32] : 556;
            }
        }
        return (total * size) / 1000;
    }

    /* Splits text into lines no wider than maxWidth. Words longer than a line are cut, which is also how text without spaces (Japanese) wraps. */
    wrap(text, font, size, maxWidth) {
        const lines = [];
        for (const paragraph of String(text === null || text === undefined ? '' : text).split(/\r?\n/)) {
            let line = '';
            for (let word of cleanText(paragraph).split(' ')) {
                while (this.textWidth(word, font, size) > maxWidth) {
                    // Cut a long URL, hash or unspaced sentence so it fills what is left of the line.
                    let cut = word.length;
                    const room = maxWidth - (line ? this.textWidth(line + ' ', font, size) : 0);
                    while (cut > 1 && this.textWidth(word.slice(0, cut), font, size) > room) { cut--; }
                    if (cut <= 1 && line) {
                        lines.push(line);
                        line = '';
                        continue;
                    }
                    lines.push((line ? line + ' ' : '') + word.slice(0, cut));
                    line = '';
                    word = word.slice(cut);
                }
                const candidate = line ? line + ' ' + word : word;
                if (this.textWidth(candidate, font, size) <= maxWidth) {
                    line = candidate;
                } else {
                    lines.push(line);
                    line = word;
                }
            }
            lines.push(line);
        }
        return lines;
    }

    /* y is the text baseline. */
    text(text, x, y, { font = 'regular', size = 10, color = [20, 24, 38], align = 'left' } = {}) {
        const clean = cleanText(text);
        if (!clean) { return; }
        let left = x;
        if (align === 'right') { left = x - this.textWidth(clean, font, size); }
        if (align === 'center') { left = x - this.textWidth(clean, font, size) / 2; }
        // Runs of ordinary characters use the chosen font, runs of wide characters the Japanese one.
        const parts = [];
        let run = '';
        let wide = false;
        const flush = () => {
            if (!run) { return; }
            parts.push(wide ? '/F4 ' + num(size) + ' Tf <' + hex16(run) + '> Tj' : '/' + FONTS[font].ref + ' ' + num(size) + ' Tf (' + escapeText(latinBytes(run)) + ') Tj');
            if (wide) { this.usesWide = true; }
            run = '';
        };
        for (const ch of clean) {
            const w = isWideChar(ch.codePointAt(0)) && CP1252[ch] === undefined;
            if (w !== wide) { flush(); wide = w; }
            run += ch;
        }
        flush();
        this.page.ops.push('BT ' + rgb(color) + ' rg 1 0 0 1 ' + num(left) + ' ' + num(this.height - y) + ' Tm ' + parts.join(' ') + ' ET');
    }

    rect(x, y, w, h, { fill = null, stroke = null, lineWidth = 1 } = {}) {
        const ops = [];
        if (fill) { ops.push(rgb(fill) + ' rg'); }
        if (stroke) { ops.push(rgb(stroke) + ' RG ' + num(lineWidth) + ' w'); }
        ops.push(num(x) + ' ' + num(this.height - y - h) + ' ' + num(w) + ' ' + num(h) + ' re ' + (fill && stroke ? 'B' : (fill ? 'f' : 'S')));
        this.page.ops.push(ops.join(' '));
    }

    /* Rectangle with rounded corners. */
    roundRect(x, y, w, h, r, { fill = null, stroke = null, lineWidth = 1 } = {}) {
        const k = 0.5523 * r;
        const Y = (v) => num(this.height - v);
        const p = (px, py) => num(px) + ' ' + Y(py);
        const path = [
            p(x + r, y) + ' m',
            p(x + w - r, y) + ' l',
            p(x + w - r + k, y) + ' ' + p(x + w, y + r - k) + ' ' + p(x + w, y + r) + ' c',
            p(x + w, y + h - r) + ' l',
            p(x + w, y + h - r + k) + ' ' + p(x + w - r + k, y + h) + ' ' + p(x + w - r, y + h) + ' c',
            p(x + r, y + h) + ' l',
            p(x + r - k, y + h) + ' ' + p(x, y + h - r + k) + ' ' + p(x, y + h - r) + ' c',
            p(x, y + r) + ' l',
            p(x, y + r - k) + ' ' + p(x + r - k, y) + ' ' + p(x + r, y) + ' c h'
        ].join(' ');
        const ops = [];
        if (fill) { ops.push(rgb(fill) + ' rg'); }
        if (stroke) { ops.push(rgb(stroke) + ' RG ' + num(lineWidth) + ' w'); }
        this.page.ops.push(ops.join(' ') + ' ' + path + ' ' + (fill && stroke ? 'B' : (fill ? 'f' : 'S')));
    }

    line(x1, y1, x2, y2, { color = [200, 205, 215], width = 0.5 } = {}) {
        this.page.ops.push(rgb(color) + ' RG ' + num(width) + ' w ' + num(x1) + ' ' + num(this.height - y1) + ' m ' + num(x2) + ' ' + num(this.height - y2) + ' l S');
    }

    /* Arc from angle a0 to a1 in degrees, clockwise from 12 o'clock. A full circle is 0 to 360. */
    arc(cx, cy, r, a0, a1, { color = [0, 0, 0], width = 1, fill = null } = {}) {
        const point = (deg) => {
            const t = ((deg - 90) * Math.PI) / 180;
            return [cx + r * Math.cos(t), this.height - (cy + r * Math.sin(t))];
        };
        const parts = [];
        const steps = Math.max(1, Math.ceil(Math.abs(a1 - a0) / 90));
        const step = (a1 - a0) / steps;
        const k = (4 / 3) * Math.tan((step * Math.PI) / 180 / 4);
        const start = point(a0);
        parts.push(num(start[0]) + ' ' + num(start[1]) + ' m');
        for (let i = 0; i < steps; i++) {
            const from = a0 + i * step;
            const to = from + step;
            const t0 = ((from - 90) * Math.PI) / 180;
            const t1 = ((to - 90) * Math.PI) / 180;
            const p0 = [cx + r * Math.cos(t0), cy + r * Math.sin(t0)];
            const p3 = [cx + r * Math.cos(t1), cy + r * Math.sin(t1)];
            const c1 = [p0[0] - k * r * Math.sin(t0), p0[1] + k * r * Math.cos(t0)];
            const c2 = [p3[0] + k * r * Math.sin(t1), p3[1] - k * r * Math.cos(t1)];
            parts.push([c1, c2, p3].map((p) => num(p[0]) + ' ' + num(this.height - p[1])).join(' ') + ' c');
        }
        if (fill) {
            this.page.ops.push(rgb(fill) + ' rg ' + parts.join(' ') + ' f');
        } else {
            this.page.ops.push(rgb(color) + ' RG ' + num(width) + ' w 1 J ' + parts.join(' ') + ' S 0 J');
        }
    }

    circle(cx, cy, r, options = {}) {
        this.arc(cx, cy, r, 0, 360, options);
    }

    /* Makes a rectangle on the current page open a URL. */
    link(x, y, w, h, url) {
        // Plain web links only: no user:password@ part, no other schemes.
        if (!/^https?:\/\/[a-z0-9.-]+(:\d+)?(\/|$)/i.test(url)) { return; }
        this.page.links.push({ x, y, w, h, url });
    }

    /* Returns the finished file as bytes. */
    build() {
        const objects = [];
        const add = (body) => { objects.push(body); return objects.length; };
        const date = new Date();
        const pad = (n) => String(n).padStart(2, '0');
        const stamp = 'D:' + date.getUTCFullYear() + pad(date.getUTCMonth() + 1) + pad(date.getUTCDate()) + pad(date.getUTCHours()) + pad(date.getUTCMinutes()) + pad(date.getUTCSeconds()) + 'Z';

        add('<< /Type /Catalog /Pages 2 0 R >>');
        add('');
        const fontRefs = [];
        for (const font of Object.values(FONTS)) {
            fontRefs.push('/' + font.ref + ' ' + add('<< /Type /Font /Subtype /Type1 /BaseFont /' + font.base + ' /Encoding /WinAnsiEncoding >>') + ' 0 R');
        }
        if (this.usesWide) {
            // A standard Japanese font, referenced by name and not embedded. The reader substitutes its own.
            const descriptor = add('<< /Type /FontDescriptor /FontName /HeiseiKakuGo-W5 /Flags 4 /FontBBox [0 -200 1000 900] /ItalicAngle 0 /Ascent 800 /Descent -200 /CapHeight 700 /StemV 80 >>');
            const descendant = add('<< /Type /Font /Subtype /CIDFontType0 /BaseFont /HeiseiKakuGo-W5 /CIDSystemInfo << /Registry (Adobe) /Ordering (Japan1) /Supplement 4 >> /FontDescriptor ' + descriptor + ' 0 R /DW 1000 >>');
            fontRefs.push('/F4 ' + add('<< /Type /Font /Subtype /Type0 /BaseFont /HeiseiKakuGo-W5 /Encoding /UniJIS-UCS2-H /DescendantFonts [' + descendant + ' 0 R] >>') + ' 0 R');
        }
        // Document properties: plain text where possible, UTF-16 otherwise.
        const meta = (text) => {
            const clean = cleanText(text);
            return /^[\x20-\x7e]*$/.test(clean) ? '(' + escapeText(clean) + ')' : '<FEFF' + hex16(clean) + '>';
        };
        const info = add('<< /Title ' + meta(this.meta.title) + ' /Author ' + meta(this.meta.author) + ' /Subject ' + meta(this.meta.subject) + ' /Producer (Hotaru) /CreationDate (' + stamp + ') >>');

        const kids = [];
        for (const page of this.pages) {
            const stream = page.ops.join('\n');
            const content = add('<< /Length ' + stream.length + ' >>\nstream\n' + stream + '\nendstream');
            const annots = page.links.map((l) => {
                // Keep the address as written, and escape only what a PDF string cannot hold.
                const uri = escapeText(l.url.replace(/[^\x21-\x7e]/g, (c) => encodeURIComponent(c)));
                return '<< /Type /Annot /Subtype /Link /Border [0 0 0] /Rect [' + [l.x, this.height - l.y - l.h, l.x + l.w, this.height - l.y].map(num).join(' ') + '] /A << /S /URI /URI (' + uri + ') >> >>';
            });
            kids.push(add('<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ' + num(this.width) + ' ' + num(this.height) + '] /Resources << /Font << ' + fontRefs.join(' ') + ' >> >> /Contents ' + content + ' 0 R' + (annots.length ? ' /Annots [' + annots.join(' ') + ']' : '') + ' >>'));
        }
        objects[1] = '<< /Type /Pages /Count ' + kids.length + ' /Kids [' + kids.map((k) => k + ' 0 R').join(' ') + '] >>';

        let out = '%PDF-1.4\n%ÿÿÿÿ\n';
        const offsets = [];
        objects.forEach((body, i) => {
            offsets.push(out.length);
            out += (i + 1) + ' 0 obj\n' + body + '\nendobj\n';
        });
        const xref = out.length;
        out += 'xref\n0 ' + (objects.length + 1) + '\n0000000000 65535 f \n';
        for (const offset of offsets) { out += String(offset).padStart(10, '0') + ' 00000 n \n'; }
        out += 'trailer\n<< /Size ' + (objects.length + 1) + ' /Root 1 0 R /Info ' + info + ' 0 R >>\nstartxref\n' + xref + '\n%%EOF\n';

        const bytes = new Uint8Array(out.length);
        for (let i = 0; i < out.length; i++) { bytes[i] = out.charCodeAt(i) & 0xff; }
        return bytes;
    }
}
