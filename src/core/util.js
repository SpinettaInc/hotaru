// Small helpers shared by the checks. No DOM access here.

export const VERSION = '0.1.0';

// Second-level labels that act as a public suffix under a two-letter TLD (co.jp, com.au, ...).
const SECOND_LEVEL = new Set(['co', 'com', 'net', 'org', 'ac', 'go', 'ne', 'or', 'gov', 'edu', 'gob', 'mil', 'ltd', 'plc', 'gr', 'lg', 'ed']);
// Hosting domains where every subdomain belongs to a different customer.
const SHARED_HOSTS = ['github.io', 'gitlab.io', 'pages.dev', 'workers.dev', 'netlify.app', 'vercel.app', 'herokuapp.com', 'web.app', 'firebaseapp.com', 'azurewebsites.net', 'cloudfront.net', 'amazonaws.com', 'blogspot.com', 'myshopify.com', 'wordpress.com', 'appspot.com', 'onrender.com', 'fly.dev'];

export function cleanHost(host) {
    return String(host || '').trim().toLowerCase().replace(/\.$/, '');
}

export function isIp(host) {
    return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':');
}

/*
 * The "site" a host belongs to, used to tell first-party from third-party.
 * This is a heuristic and not the full Public Suffix List, which would add
 * 200 KB to the bundle. It is right for the common cases.
 */
export function siteOf(host) {
    const h = cleanHost(host);
    if (!h || isIp(h)) { return h; }
    const parts = h.split('.');
    if (parts.length <= 2) { return h; }
    for (const shared of SHARED_HOSTS) {
        if (h.endsWith('.' + shared)) {
            return parts.slice(-(shared.split('.').length + 1)).join('.');
        }
    }
    const tld = parts[parts.length - 1];
    const n = tld.length === 2 && SECOND_LEVEL.has(parts[parts.length - 2]) ? 3 : 2;
    return parts.slice(-n).join('.');
}

export function hostOfUrl(url, base) {
    try {
        return cleanHost(new URL(url, base).hostname);
    } catch (e) {
        return '';
    }
}

/* Accepts "example.com", "example.com/path" or a full URL. Returns a URL or throws. */
export function normalizeTarget(input) {
    let text = String(input || '').trim();
    if (!text) { throw new Error('Enter a domain or a URL.'); }
    if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) { text = 'https://' + text; }
    let url;
    try {
        url = new URL(text);
    } catch (e) {
        throw new Error('That does not look like a domain or a URL.', { cause: e });
    }
    if (url.protocol !== 'https:' && url.protocol !== 'http:') { throw new Error('Only http and https sites can be scanned.'); }
    if (!url.hostname || !/^[a-z0-9.-]+$|^\[[0-9a-f:]+\]$/i.test(url.hostname)) { throw new Error('That host name is not valid.'); }
    url.hash = '';
    return url;
}

/* Shows that a secret exists without repeating it in the report. */
export function maskSecret(value) {
    const s = String(value || '');
    if (s.length <= 8) { return '*'.repeat(s.length); }
    return s.slice(0, 4) + '... (' + s.length + ' characters)';
}

/* Blanks the value of URL parameters that usually carry credentials, so reports can be shared. */
export function redactUrlSecrets(text) {
    return String(text).replace(/([?&;#][a-z0-9_.-]*(?:token|key|secret|password|passwd|auth|session|sig|signature|code|jwt|credential)[a-z0-9_.-]*=)[^&#\s"'<>\\]+/gi, '$1[redacted]');
}

export function truncate(text, max = 120) {
    const s = String(text === null || text === undefined ? '' : text).replace(/\s+/g, ' ').trim();
    return s.length > max ? s.slice(0, max - 3) + '...' : s;
}

export function levenshtein(a, b) {
    if (a === b) { return 0; }
    if (!a.length) { return b.length; }
    if (!b.length) { return a.length; }
    let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
    for (let i = 1; i <= a.length; i++) {
        const row = [i];
        for (let j = 1; j <= b.length; j++) {
            row[j] = Math.min(prev[j] + 1, row[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
        }
        prev = row;
    }
    return prev[b.length];
}

/*
 * Compares versions such as 1.12.4, 3.5 and 1.13.0-rc1. Returns -1, 0 or 1.
 * A missing part counts as 0 (3.5 equals 3.5.0), build metadata after "+" is
 * ignored, and a pre-release sorts before its release (1.13.0-2 < 1.13.0).
 */
export function compareVersions(a, b) {
    const parse = (v) => {
        const [main, ...pre] = String(v).split('+')[0].split('-');
        return { core: main.split('.').map((p) => (/^\d+$/.test(p) ? Number(p) : p)), pre: pre.join('-') };
    };
    const order = (x, y) => {
        if (x === y) { return 0; }
        if (typeof x === 'number' && typeof y === 'number') { return x < y ? -1 : 1; }
        if (typeof x === 'number') { return 1; }
        if (typeof y === 'number') { return -1; }
        return String(x) < String(y) ? -1 : 1;
    };
    const pa = parse(a);
    const pb = parse(b);
    for (let i = 0; i < Math.max(pa.core.length, pb.core.length); i++) {
        const c = order(pa.core[i] === undefined ? 0 : pa.core[i], pb.core[i] === undefined ? 0 : pb.core[i]);
        if (c) { return c; }
    }
    if (pa.pre === pb.pre) { return 0; }
    if (!pa.pre) { return 1; }
    if (!pb.pre) { return -1; }
    // Inside a pre-release, a number sorts before text (1.0.0-1 < 1.0.0-beta), and rc2 sorts before rc10.
    const parts = (pre) => pre.split('.').flatMap((p) => p.match(/\d+|\D+/g) || []).map((p) => (/^\d+$/.test(p) ? Number(p) : p));
    const xa = parts(pa.pre);
    const xb = parts(pb.pre);
    for (let i = 0; i < Math.max(xa.length, xb.length); i++) {
        if (xa[i] === undefined) { return -1; }
        if (xb[i] === undefined) { return 1; }
        if (xa[i] === xb[i]) { continue; }
        if (typeof xa[i] === 'number' && typeof xb[i] === 'number') { return xa[i] < xb[i] ? -1 : 1; }
        if (typeof xa[i] === 'number') { return -1; }
        if (typeof xb[i] === 'number') { return 1; }
        return xa[i] < xb[i] ? -1 : 1;
    }
    return 0;
}

export async function sha256Hex(text) {
    const subtle = globalThis.crypto && globalThis.crypto.subtle;
    if (!subtle) { return ''; }
    const bytes = new TextEncoder().encode(text);
    const digest = await subtle.digest('SHA-256', bytes);
    return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

export function sleep(ms, signal) {
    return new Promise((resolve, reject) => {
        if (signal && signal.aborted) { reject(new Error('Scan cancelled')); return; }
        const timer = setTimeout(resolve, ms);
        if (signal) {
            signal.addEventListener('abort', () => { clearTimeout(timer); reject(new Error('Scan cancelled')); }, { once: true });
        }
    });
}

export function plural(n, word, many) {
    return n + ' ' + (n === 1 ? word : (many || word + 's'));
}

export function unique(list) {
    return Array.from(new Set(list));
}
