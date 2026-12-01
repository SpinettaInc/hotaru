// Lays out the scan report as a PDF. Runs in the browser; nothing is uploaded.
//
// The design is plain on purpose: white pages, one typeface, thin rules, and
// colour only where it carries meaning (the score and the severity of a finding).

import { Pdf, hexColor } from './pdf.js';
import { CATEGORIES } from '../scoring.js';
import { EXTERNAL_SERVICES } from '../checks/external.js';

const INK = hexColor('#141826');
const BODY = hexColor('#2E3547');
const MUTED = hexColor('#6B7489');
const FAINT = hexColor('#A3ABBD');
const RULE = hexColor('#E4E8F0');
const PAPER = hexColor('#F5F7FB');
const NIGHT = hexColor('#0A0F1F');
const GLOW = hexColor('#D8F25C');
const LINK = hexColor('#2F5FD0');

const STATUS = {
    fail: { label: 'FAIL', color: hexColor('#D92D20') },
    warn: { label: 'WARNING', color: hexColor('#C77700') },
    pass: { label: 'PASS', color: hexColor('#1A8F4C') },
    info: { label: 'INFO', color: hexColor('#3B6FD4') },
    skip: { label: 'NOT CHECKED', color: FAINT },
    error: { label: 'ERROR', color: FAINT }
};
const SEVERITY = { critical: hexColor('#A1121F'), high: hexColor('#D92D20'), medium: hexColor('#C77700'), low: hexColor('#3B6FD4'), info: FAINT };

function gradeColor(score) {
    if (score === null) { return FAINT; }
    if (score >= 85) { return STATUS.pass.color; }
    if (score >= 55) { return STATUS.warn.color; }
    return STATUS.fail.color;
}

const M = 56;

class Flow {
    constructor(pdf, report) {
        this.pdf = pdf;
        this.report = report;
        this.right = pdf.width - M;
        this.width = pdf.width - M * 2;
        this.bottom = pdf.height - 64;
        this.y = 0;
    }

    newPage() {
        this.pdf.addPage();
        this.y = 64;
    }

    need(height) {
        if (this.y + height > this.bottom) { this.newPage(); }
    }

    para(text, { font = 'regular', size = 10, color = BODY, indent = 0, gap = 4, bullet = '', link = '', leading = 1.45, width = 0 } = {}) {
        const lineHeight = size * leading;
        const x = M + indent;
        const lines = this.pdf.wrap(text, font, size, (width || this.width) - indent);
        lines.forEach((line, i) => {
            this.need(lineHeight);
            if (i === 0 && bullet) { this.pdf.text(bullet, x - 14, this.y + size * 0.82, { font: 'bold', size: size - 1, color: FAINT }); }
            this.pdf.text(line, x, this.y + size * 0.82, { font, size, color });
            if (link) { this.pdf.link(x, this.y, this.pdf.textWidth(line, font, size), lineHeight, link); }
            this.y += lineHeight;
        });
        this.y += gap;
    }

    /* Small capitals used for labels. */
    label(text, x, y, color = MUTED, align = 'left') {
        this.pdf.text(text.toUpperCase(), x, y, { font: 'bold', size: 7, color, align });
    }

    section(title, aside = '', asideColor = MUTED) {
        this.need(90);
        this.y += 14;
        this.pdf.text(title, M, this.y + 14, { font: 'bold', size: 17, color: INK });
        if (aside) { this.pdf.text(aside, this.right, this.y + 14, { font: 'bold', size: 12, color: asideColor, align: 'right' }); }
        this.y += 26;
        this.pdf.line(M, this.y, this.right, this.y, { color: RULE, width: 0.75 });
        this.y += 16;
    }
}

function logo(pdf, x, y, size) {
    const c = size / 2;
    pdf.roundRect(x, y, size, size, size * 0.24, { fill: NIGHT });
    pdf.circle(x + c, y + c, size * 0.36, { color: hexColor('#4A5522'), width: 0.8 });
    pdf.circle(x + c, y + c, size * 0.24, { color: hexColor('#8C9D3C'), width: 0.8 });
    pdf.circle(x + c, y + c, size * 0.12, { fill: GLOW });
}

function verdict(report) {
    const c = report.score.counts;
    const n = (count, word) => count + ' ' + word + (count === 1 ? '' : 's');
    if (report.score.score === null) { return 'No checks could be counted in this scan.'; }
    if (c.critical) { return n(c.critical, 'critical finding') + ' to fix immediately.'; }
    if (c.high) { return n(c.high, 'high-severity finding') + ' to fix first.'; }
    if (c.medium + c.low) { return 'No critical or high findings. ' + n(c.medium + c.low, 'medium or low finding') + ' to review.'; }
    return 'Nothing to fix in the checks that ran.';
}

function cover(flow, report) {
    const { pdf } = flow;
    const s = report.score;
    pdf.addPage();

    // Masthead.
    logo(pdf, M, 48, 26);
    pdf.text('Hotaru', M + 36, 66, { font: 'bold', size: 15, color: INK });
    flow.label('Website security report', flow.right, 58, MUTED, 'right');
    pdf.text(report.startedAt.slice(0, 10), flow.right, 71, { size: 9, color: MUTED, align: 'right' });

    // What was scanned.
    let size = 30;
    while (size > 15 && pdf.textWidth(report.target.host, 'bold', size) > flow.width) { size -= 1; }
    pdf.text(report.target.host, M, 142, { font: 'bold', size, color: INK });
    const how = report.profile.charAt(0).toUpperCase() + report.profile.slice(1) + ' scan, ' + (report.mode === 'page' ? 'run on the site itself' : 'run from outside the site');
    pdf.text(how + '. ' + s.counted + ' checks counted, ' + s.coverage + '% of the full list.', M, 162, { size: 10, color: MUTED });
    pdf.line(M, 184, flow.right, 184, { color: RULE, width: 0.75 });

    // Score.
    const cx = M + 58;
    const cy = 262;
    const color = gradeColor(s.score);
    pdf.circle(cx, cy, 52, { color: RULE, width: 9 });
    if (s.score) { pdf.arc(cx, cy, 52, 0, Math.max(5, (s.score / 100) * 360), { color, width: 9 }); }
    pdf.text(s.score === null ? '-' : String(s.score), cx, cy + 9, { font: 'bold', size: 38, color: INK, align: 'center' });
    pdf.text('out of 100', cx, cy + 24, { size: 8, color: MUTED, align: 'center' });

    const tx = M + 150;
    pdf.text('Grade ' + s.grade + (s.partial ? ' (partial)' : ''), tx, 248, { font: 'bold', size: 30, color });
    pdf.text(verdict(report), tx, 270, { size: 11.5, color: BODY });
    let dotX = tx;
    for (const sev of ['critical', 'high', 'medium', 'low']) {
        const on = s.counts[sev] > 0;
        pdf.circle(dotX + 3, 289.5, 3, { fill: on ? SEVERITY[sev] : RULE });
        const text = s.counts[sev] + ' ' + sev;
        pdf.text(text, dotX + 11, 293, { size: 9.5, color: on ? INK : FAINT, font: on ? 'bold' : 'regular' });
        dotX += pdf.textWidth(text, on ? 'bold' : 'regular', 9.5) + 26;
    }
    let noteY = 312;
    const notes = [];
    if (report.shared) { notes.push('This report was opened from a link. It was not produced by a scan in the browser that made this file, and the link could have been edited.'); }
    if (report.sample) { notes.push('Sample report from a test site built to fail. It is not a scan of a real site.'); }
    if (s.capped) { notes.push(s.capReason); }
    if (report.cancelled) { notes.push('The scan was stopped early, so this report is partial.'); }
    if (report.mode === 'remote') { notes.push('This scan ran from outside the site, so it covers DNS, email, certificates and public services only. Run Hotaru on the site itself to check headers, scripts, cookies and files.'); }
    for (const note of notes) {
        for (const line of pdf.wrap(note, 'regular', 8.5, flow.right - tx)) {
            pdf.text(line, tx, noteY, { size: 8.5, color: MUTED });
            noteY += 11.5;
        }
        noteY += 3;
    }

    // Areas.
    flow.y = Math.max(352, noteY + 14);
    flow.label('Score by area', M, flow.y);
    flow.y += 12;
    for (const c of s.categories) {
        const y = flow.y;
        const none = c.score === null;
        pdf.text(c.title, M, y + 9, { size: 10, color: none ? FAINT : BODY });
        const barX = M + 200;
        const barW = flow.right - barX - 124;
        pdf.roundRect(barX, y + 3, barW, 5, 2.5, { fill: PAPER });
        if (!none && c.score > 0) { pdf.roundRect(barX, y + 3, Math.max(5, (barW * c.score) / 100), 5, 2.5, { fill: gradeColor(c.score) }); }
        pdf.text(none ? 'not checked' : String(c.score), barX + barW + 12, y + 9, { font: none ? 'regular' : 'bold', size: none ? 8.5 : 10, color: none ? FAINT : INK });
        const aside = [c.failed ? c.failed + ' fail' : '', c.warned ? c.warned + ' warn' : '', c.skipped ? c.skipped + ' not run' : ''].filter(Boolean).join(', ');
        if (!none && aside) { pdf.text(aside, flow.right, y + 9, { size: 7.5, color: MUTED, align: 'right' }); }
        flow.y += 19;
    }

    // What to fix first.
    flow.y += 18;
    flow.label('What to fix first', M, flow.y);
    flow.y += 8;
    const byId = new Map(report.results.map((r) => [r.id, r]));
    const top = report.priorities.slice(0, 6).map((id) => byId.get(id));
    if (!top.length) {
        flow.y += 6;
        flow.para('Nothing needs fixing in the checks that ran.', { color: MUTED });
    }
    // Only as many as fit on this page. The rest are in the pages that follow.
    for (let i = 0; i < top.length; i++) {
        const r = top[i];
        const action = pdf.wrap(r.actions[0] || r.summary, 'regular', 9, flow.width - 22).slice(0, 2);
        if (flow.y + 30 + action.length * 12.5 > flow.bottom) { break; }
        pdf.line(M, flow.y, flow.right, flow.y, { color: RULE });
        const y = flow.y + 9;
        pdf.text(String(i + 1), M, y + 9, { font: 'bold', size: 10, color: FAINT });
        pdf.text(r.title, M + 22, y + 9, { font: 'bold', size: 10.5, color: INK });
        flow.label(r.severity, flow.right, y + 8.5, SEVERITY[r.severity], 'right');
        action.forEach((line, n) => pdf.text(line, M + 22, y + 22.5 + n * 12.5, { size: 9, color: MUTED }));
        flow.y = y + 18 + action.length * 12.5;
    }
}

function evidenceBox(flow, lines) {
    const { pdf } = flow;
    const wrapped = [];
    for (const line of lines) { wrapped.push(...pdf.wrap(line, 'mono', 7.5, flow.width - 24)); }
    let rest = wrapped;
    while (rest.length) {
        // Keep at least three lines together, then fill what is left of the page.
        flow.need(Math.min(rest.length, 3) * 10.5 + 16);
        const room = Math.max(3, Math.floor((flow.bottom - flow.y - 16) / 10.5));
        const part = rest.slice(0, room);
        rest = rest.slice(room);
        const height = part.length * 10.5 + 14;
        pdf.roundRect(M, flow.y, flow.width, height, 5, { fill: PAPER });
        part.forEach((line, i) => pdf.text(line, M + 12, flow.y + 15 + i * 10.5, { font: 'mono', size: 7.5, color: MUTED }));
        flow.y += height + (rest.length ? 4 : 10);
    }
}

function finding(flow, r) {
    const { pdf } = flow;
    const st = STATUS[r.status];
    const problem = r.status === 'fail' || r.status === 'warn';
    flow.need(problem ? 74 : 44);
    const y = flow.y;
    const color = problem ? SEVERITY[r.severity] : st.color;
    pdf.circle(M + 3, y + 5, 3, { fill: color });
    flow.label(st.label + (problem ? '  /  ' + r.severity : ''), M + 12, y + 7.6, color);
    flow.y += 15;
    pdf.text(r.title, M, flow.y + 10, { font: 'bold', size: 11.5, color: INK });
    flow.y += 18;
    flow.para(r.summary, { size: 9.5, gap: 7 });
    if (r.evidence.length) {
        const shown = r.evidence.slice(0, 14);
        if (r.evidence.length > 14) { shown.push('... and ' + (r.evidence.length - 14) + ' more in the JSON export'); }
        evidenceBox(flow, shown);
    }
    if (r.actions.length) {
        flow.need(30);
        flow.label('What to do', M, flow.y + 6);
        flow.y += 13;
        r.actions.forEach((action, i) => flow.para(action, { size: 9.5, indent: 16, bullet: String(i + 1), gap: 2.5 }));
        flow.y += 3;
    }
    for (const ref of r.refs.slice(0, 3)) { flow.para(ref, { size: 8, color: LINK, link: ref, gap: 0 }); }
    flow.y += 12;
    pdf.line(M, flow.y, flow.right, flow.y, { color: RULE });
    flow.y += 14;
}

function findings(flow, report) {
    const order = ['fail', 'warn', 'pass', 'info', 'error'];
    for (const category of CATEGORIES) {
        const mine = report.results.filter((r) => r.category === category.id);
        if (!mine.length) { continue; }
        const shown = mine.filter((r) => r.status !== 'skip').sort((a, b) => order.indexOf(a.status) - order.indexOf(b.status));
        const skipped = mine.filter((r) => r.status === 'skip');
        const cat = report.score.categories.find((c) => c.id === category.id);
        flow.section(category.title, cat.score === null ? '' : cat.score + ' / 100', gradeColor(cat.score));
        shown.forEach((r) => finding(flow, r));
        if (skipped.length) {
            flow.need(30);
            flow.label('Not checked in this scan', M, flow.y + 6, FAINT);
            flow.y += 14;
            for (const r of skipped) { flow.para(r.title + '. ' + r.summary, { size: 8.5, color: MUTED, gap: 1 }); }
            flow.y += 8;
        }
    }
}

function inventory(flow, report) {
    const inv = report.results.find((r) => r.id === 'scripts.inventory');
    const rows = inv && inv.data && inv.data.scripts;
    if (!rows || !rows.length) { return; }
    const { pdf } = flow;
    flow.section('Appendix A: script inventory');
    flow.para('Every script on the page when it was scanned. Keep this list, write down why each script is there, and compare it with the next report. The hash is the SHA-256 of the script text, where the browser was allowed to read it.', { size: 9.5, color: MUTED, gap: 10 });
    const cols = [M, flow.right - 178, flow.right - 132, flow.right - 92];
    const head = () => {
        flow.need(34);
        ['Source', 'Party', 'Pinned', 'SHA-256, first 16'].forEach((h, i) => flow.label(h, cols[i], flow.y + 7));
        flow.y += 13;
        pdf.line(M, flow.y, flow.right, flow.y, { color: RULE });
        flow.y += 5;
    };
    head();
    for (const row of rows.slice(0, 250)) {
        const lines = pdf.wrap(row.source + (row.dynamic ? '  (added by script)' : ''), 'mono', 7, cols[1] - M - 14).slice(0, 3);
        if (flow.y + lines.length * 9.5 + 6 > flow.bottom) { flow.newPage(); head(); }
        lines.forEach((line, i) => pdf.text(line, cols[0], flow.y + 7.5 + i * 9.5, { font: 'mono', size: 7, color: BODY }));
        pdf.text(row.party, cols[1], flow.y + 7.5, { size: 8, color: row.party === 'third' ? STATUS.warn.color : BODY });
        pdf.text(row.party === 'inline' ? '-' : (row.integrity ? 'yes' : 'no'), cols[2], flow.y + 7.5, { size: 8, color: BODY });
        pdf.text(row.sha256 ? row.sha256.slice(0, 16) : 'not readable', cols[3], flow.y + 7.5, { font: 'mono', size: 7, color: MUTED });
        flow.y += lines.length * 9.5 + 5;
        pdf.line(M, flow.y - 1.5, flow.right, flow.y - 1.5, { color: PAPER });
    }
    flow.y += 10;
}

function method(flow, report) {
    flow.section('Appendix B: how this report was made');
    const active = report.capabilities.includes('active');
    const parts = [
        ['Where it ran', report.shared ? 'The contents of this report came from a share link, not from a scan in the browser that made this file. Hotaru cannot confirm who ran the scan or that the findings were not edited. To rely on them, run the scan again.' : 'Hotaru ran in the web browser of the person who started the scan. Every request went from that browser to the site or to a public service. No scanning server was involved, and this file was generated on the same device.'],
        ['How the score works', 'Each check that passed, warned or failed counts with a weight: a pass scores 1, a warning 0.5 and a failure 0, unless the check gives a partial score. An area score is the weighted average of its checks. The overall score is the weighted average of the areas that were checked. One critical failure caps the score at 39 and one high failure at 69. Grades: A+ from 95, A from 85, B from 70, C from 55, D from 40, F below.'],
        ['What was not checked', 'A browser can read response headers, cookies and scripts only for the site it is running on, so a scan from outside covers DNS, email, certificates and public services. Checks that did not run are listed as "not checked" and count neither for nor against the score.'],
        ['Limits', 'This is an automated review of configuration and of what a browser can see. It does not log in, exploit anything or test server-side code, so it cannot find SQL injection, broken access control or flaws in business logic. Script findings come from pattern matching and need a person to confirm them. Malicious scripts often act only for some visitors or at certain hours, so a clean scan does not prove a site is clean. Cookies with the HttpOnly flag and the TLS configuration are not visible to a script in the page.'],
        ['File probes', active ? 'The person scanning confirmed they are allowed to test this site, and Hotaru requested a fixed list of well-known file paths on it. Each response was matched against a signature and then discarded.' : 'Not run. Hotaru made no requests for sensitive file paths.']
    ];
    for (const [title, text] of parts) {
        flow.need(44);
        flow.label(title, M, flow.y + 6);
        flow.y += 13;
        flow.para(text, { size: 9.5, gap: 12 });
    }
    if (report.capabilities.includes('external') || report.capabilities.includes('dns')) {
        flow.need(50);
        flow.label('Public services contacted from the browser', M, flow.y + 6);
        flow.y += 13;
        const dns = report.capabilities.includes('dns');
        if (dns) { flow.para('DNS over HTTPS (cloudflare-dns.com, dns.google): receives the domain names that were looked up.', { size: 9.5, indent: 16, bullet: '-', gap: 2 }); }
        if (report.capabilities.includes('external')) {
            // A local or private host name is never sent to a service that would be given the name.
            for (const s of EXTERNAL_SERVICES.filter((x) => dns || x.sends === 'nothing about the site')) { flow.para(s.name + ' (' + s.host + '): receives ' + s.sends + '. Used for ' + s.why + '.', { size: 9.5, indent: 16, bullet: '-', gap: 2 }); }
        }
    }
}

function footers(pdf, report) {
    const total = pdf.pages.length;
    pdf.pages.forEach((page, i) => {
        pdf.page = page;
        const y = pdf.height - 36;
        const host = report.target.host.length > 60 ? report.target.host.slice(0, 57) + '...' : report.target.host;
        pdf.text('Hotaru ' + report.version + '   ' + host + '   ' + report.finishedAt.slice(0, 10), M, y, { size: 7.5, color: FAINT });
        pdf.text('Page ' + (i + 1) + ' of ' + total, pdf.width - M, y, { size: 7.5, color: FAINT, align: 'right' });
        if (i === 0) { pdf.text('Automated findings. Have a person confirm them before acting.', pdf.width / 2, y - 11, { size: 7.5, color: FAINT, align: 'center' }); }
    });
}

/* Returns the PDF as a Uint8Array. */
export function buildPdf(report) {
    const pdf = new Pdf({ title: 'Hotaru security report: ' + report.target.host, subject: 'Website security scan of ' + report.target.url });
    const flow = new Flow(pdf, report);
    cover(flow, report);
    flow.newPage();
    flow.y -= 14;
    findings(flow, report);
    inventory(flow, report);
    method(flow, report);
    footers(pdf, report);
    return pdf.build();
}

export function reportFileName(report, extension) {
    return 'hotaru-' + report.target.host.replace(/[^a-z0-9.-]/gi, '_') + '-' + report.finishedAt.slice(0, 10) + '.' + extension;
}
