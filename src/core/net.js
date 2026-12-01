// Network access for the checks: fetch with a time limit, and DNS over HTTPS.
// Every request leaves from the visitor's browser. Nothing is proxied.

import { cleanHost } from './util.js';

export const DNS_TYPES = { A: 1, NS: 2, CNAME: 5, SOA: 6, MX: 15, TXT: 16, AAAA: 28, TLSA: 52, CAA: 257 };

// Public resolvers that answer JSON and allow cross-origin requests.
export const DOH_PROVIDERS = [
    { name: 'Cloudflare', url: 'https://cloudflare-dns.com/dns-query', headers: { accept: 'application/dns-json' } },
    { name: 'Google', url: 'https://dns.google/resolve', headers: {} }
];

export function createNet({ fetchImpl, signal, timeout = 12000, providers = DOH_PROVIDERS } = {}) {
    const doFetch = fetchImpl || globalThis.fetch.bind(globalThis);
    const dnsCache = new Map();
    let requests = 0;

    /* Runs fn(abortSignal) and aborts it on timeout or when the scan is cancelled. */
    async function limited(fn, ms) {
        const ctl = new AbortController();
        const onAbort = () => ctl.abort();
        if (signal) {
            if (signal.aborted) { throw new Error('Scan cancelled'); }
            signal.addEventListener('abort', onAbort, { once: true });
        }
        const timer = setTimeout(() => ctl.abort(), ms || timeout);
        try {
            requests++;
            return await fn(ctl.signal, ctl);
        } catch (e) {
            if (signal && signal.aborted) { throw new Error('Scan cancelled', { cause: e }); }
            if (ctl.signal.aborted) { throw new Error('Timed out', { cause: e }); }
            throw e;
        } finally {
            clearTimeout(timer);
            if (signal) { signal.removeEventListener('abort', onAbort); }
        }
    }

    /* Plain fetch with the time limit. The body is not read. */
    function request(url, init = {}, ms) {
        return limited((s) => doFetch(url, { ...init, signal: s }), ms);
    }

    /* Fetches and reads the whole body as text. */
    function text(url, init = {}, ms) {
        return limited(async (s) => {
            const res = await doFetch(url, { ...init, signal: s });
            return { ok: res.ok, status: res.status, url: res.url || String(url), redirected: res.redirected, headers: res.headers, text: await res.text() };
        }, ms);
    }

    async function json(url, init = {}, ms) {
        const res = await text(url, init, ms);
        if (!res.ok) { throw new Error('HTTP ' + res.status + ' from ' + new URL(url).hostname); }
        return JSON.parse(res.text);
    }

    /* Reads at most maxBytes of the body, then drops the connection. */
    function peek(url, maxBytes = 2048, init = {}, ms) {
        return limited(async (s, ctl) => {
            const res = await doFetch(url, { ...init, signal: s });
            const out = { ok: res.ok, status: res.status, url: res.url || String(url), redirected: res.redirected, headers: res.headers, text: '' };
            if (!res.body || !res.body.getReader) {
                out.text = (await res.text()).slice(0, maxBytes);
                return out;
            }
            const reader = res.body.getReader();
            const decoder = new TextDecoder('utf-8', { fatal: false });
            let size = 0;
            while (size < maxBytes) {
                const { done, value } = await reader.read();
                if (done) { break; }
                size += value.length;
                out.text += decoder.decode(value, { stream: true });
            }
            try { await reader.cancel(); } catch (e) { /* already closed */ }
            ctl.abort();
            out.text = out.text.slice(0, maxBytes);
            return out;
        }, ms);
    }

    async function dohOnce(provider, name, type) {
        const url = provider.url + '?name=' + encodeURIComponent(name) + '&type=' + type + '&do=1';
        const data = await json(url, { headers: provider.headers, credentials: 'omit', referrerPolicy: 'no-referrer' });
        const tidy = (list) => (list || []).map((r) => ({ name: cleanHost(r.name), type: r.type, ttl: r.TTL, data: String(r.data) }));
        return { status: data.Status, ad: Boolean(data.AD), answers: tidy(data.Answer), authority: tidy(data.Authority), provider: provider.name };
    }

    /* One DNS question. Answers are cached for the length of the scan. */
    function doh(name, type) {
        const host = cleanHost(name);
        const key = host + '|' + type;
        if (!dnsCache.has(key)) {
            dnsCache.set(key, (async () => {
                let lastError;
                for (const provider of providers) {
                    try {
                        return await dohOnce(provider, host, type);
                    } catch (e) {
                        lastError = e;
                        if (signal && signal.aborted) { break; }
                    }
                }
                throw new Error('DNS lookup failed: ' + (lastError ? lastError.message : 'no resolver'));
            })());
        }
        return dnsCache.get(key);
    }

    /* Records of one type, as their data strings. */
    async function records(name, type) {
        const res = await doh(name, type);
        const want = DNS_TYPES[type];
        return res.answers.filter((r) => r.type === want).map((r) => r.data);
    }

    /* TXT records with the quoted chunks joined, the way a mail server reads them. */
    async function txt(name) {
        const list = await records(name, 'TXT');
        return list.map((data) => {
            const chunks = data.match(/"((?:[^"\\]|\\.)*)"/g);
            return chunks ? chunks.map((c) => c.slice(1, -1).replace(/\\(.)/g, '$1')).join('') : data;
        });
    }

    return { request, text, json, peek, doh, records, txt, stats: () => ({ requests }) };
}
