// A report packed into a URL fragment, so it can be sent to a colleague with
// no server holding it. The part of a URL after "#" is never sent to a server.
//
// What comes back out of a link is untrusted: anyone can craft one. decode()
// rebuilds the report from the check list in this build and keeps only
// well-formed text, and the interface shows it with textContent.

import { STATUSES, SEVERITIES } from './result.js';

export const SHARE_PREFIX = 'r=';
// Chat tools and some browsers cut long links. Past this size the evidence is dropped, then sharing is refused.
export const SHARE_LIMIT = 24000;

const toBase64Url = (bytes) => {
    let s = '';
    for (let i = 0; i < bytes.length; i += 8192) { s += String.fromCharCode.apply(null, bytes.subarray(i, i + 8192)); }
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};
const fromBase64Url = (text) => {
    const s = atob(text.replace(/-/g, '+').replace(/_/g, '/'));
    const bytes = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) { bytes[i] = s.charCodeAt(i); }
    return bytes;
};

// No real report is near this size. A link that inflates past it is a compression bomb.
const MAX_INFLATED = 2000000;

async function pump(bytes, stream) {
    const writer = stream.writable.getWriter();
    // Damaged input makes these reject as well as the read below. The read is the one that reports it.
    writer.write(bytes).catch(() => {});
    writer.close().catch(() => {});
    const reader = stream.readable.getReader();
    const chunks = [];
    let size = 0;
    for (;;) {
        const { done, value } = await reader.read();
        if (done) { break; }
        size += value.length;
        if (size > MAX_INFLATED) {
            reader.cancel().catch(() => {});
            throw new Error('too large');
        }
        chunks.push(value);
    }
    const out = new Uint8Array(size);
    let at = 0;
    for (const chunk of chunks) { out.set(chunk, at); at += chunk.length; }
    return out;
}

function pack(report, evidenceLines) {
    return {
        v: 1,
        t: report.target, m: report.mode, p: report.profile, a: report.authorized ? 1 : 0, x: report.cancelled ? 1 : 0,
        s: report.startedAt, f: report.finishedAt, d: report.durationMs, q: report.requests, c: report.capabilities, hv: report.version,
        r: report.results.map((r) => [r.id, STATUSES.indexOf(r.status), SEVERITIES.indexOf(r.severity), r.summary, r.evidence.slice(0, evidenceLines).map((e) => String(e).slice(0, 200)), r.actions, r.refs.slice(0, 2), typeof r.score === 'number' ? r.score : null])
    };
}

/* Returns the text to put after "#". Throws if the report cannot be made small enough. */
export async function encodeShare(report) {
    for (const evidenceLines of [8, 3, 0]) {
        const json = new TextEncoder().encode(JSON.stringify(pack(report, evidenceLines)));
        const text = SHARE_PREFIX + toBase64Url(await pump(json, new CompressionStream('deflate-raw')));
        if (text.length <= SHARE_LIMIT) { return text; }
    }
    throw new Error('This report is too large for a link. Send the JSON or PDF file.');
}

const count = (v) => (Number.isFinite(Number(v)) && Number(v) > 0 ? Math.min(Math.round(Number(v)), 1e9) : 0);
const str = (v, max = 2000) => (typeof v === 'string' ? v.slice(0, max) : '');
const list = (v, max, each) => (Array.isArray(v) ? v.slice(0, max).map((x) => str(x, each)).filter(Boolean) : []);

/*
 * Rebuilds a report from a fragment. `checks` is the check list of this build
 * and `finalize(report)` adds the score. Returns null if the text is not a share link.
 */
export async function decodeShare(fragment, checks, finalize) {
    const text = String(fragment || '').replace(/^#/, '');
    if (!text.startsWith(SHARE_PREFIX) || text.length > SHARE_LIMIT * 2) { return null; }
    let data;
    try {
        const bytes = await pump(fromBase64Url(text.slice(SHARE_PREFIX.length)), new DecompressionStream('deflate-raw'));
        data = JSON.parse(new TextDecoder().decode(bytes));
    } catch (e) {
        return null;
    }
    if (!data || data.v !== 1 || !Array.isArray(data.r) || !data.t) { return null; }
    let url;
    try {
        url = new URL(str(data.t.url, 500));
    } catch (e) {
        return null;
    }
    if (url.protocol !== 'https:' && url.protocol !== 'http:') { return null; }
    const known = new Map(checks.map((c) => [c.id, c]));
    const results = [];
    for (const row of data.r.slice(0, 200)) {
        const check = Array.isArray(row) ? known.get(row[0]) : null;
        // Indexes only: a name such as "toString" would otherwise find a method of the array.
        const status = check && Number.isInteger(row[1]) ? STATUSES[row[1]] : null;
        const severity = check && Number.isInteger(row[2]) ? SEVERITIES[row[2]] : null;
        // One row per check: repeated rows would inflate the count of checks that ran.
        if (!check || !status || !severity || results.some((r) => r.id === check.id)) { continue; }
        results.push({
            id: check.id, category: check.category, title: check.title, weight: check.weight === undefined ? 1 : check.weight, long: Boolean(check.long),
            status, severity, summary: str(row[3]), evidence: list(row[4], 12, 300), actions: list(row[5], 10, 600),
            refs: list(row[6], 3, 300).filter((r) => /^https:\/\/[a-z0-9.-]+(\/|$)/i.test(r)),
            ...(typeof row[7] === 'number' && row[7] >= 0 && row[7] <= 1 ? { score: row[7] } : {}),
            durationMs: 0
        });
    }
    const date = (v) => (/^\d{4}-\d{2}-\d{2}T[\d:.]+Z$/.test(str(v, 40)) ? v : new Date(0).toISOString());
    return finalize({
        tool: 'Hotaru', version: str(data.hv, 20) || '?',
        target: { url: url.origin + url.pathname, host: url.hostname, origin: url.origin },
        mode: data.m === 'page' ? 'page' : 'remote',
        profile: ['quick', 'standard', 'deep'].includes(data.p) ? data.p : 'standard',
        authorized: data.a === 1, capabilities: list(data.c, 10, 20), cancelled: data.x === 1,
        startedAt: date(data.s), finishedAt: date(data.f),
        durationMs: count(data.d), requests: count(data.q),
        results, shared: true
    });
}
