// Test helpers: a fake fetch that answers DNS-over-HTTPS and a few HTTP paths.

export function dnsAnswer(records, extra = {}) {
    return { Status: 0, AD: false, Answer: records, ...extra };
}

const TYPE = { A: 1, NS: 2, CNAME: 5, SOA: 6, MX: 15, TXT: 16, AAAA: 28, CAA: 257 };

/*
 * zone: { 'example.com|TXT': ['"v=spf1 -all"'], 'x.example.com|A': { status: 3, cname: 'gone.azurewebsites.net' } }
 * http: { 'https://example.com/.env': { status: 200, body: 'DB_PASSWORD=x' } }
 */
export function fakeFetch({ zone = {}, http = {}, ad = false, log = [] } = {}) {
    return async (url, init = {}) => {
        const u = new URL(url);
        log.push((init.method || 'GET') + ' ' + url);
        if (u.hostname === 'cloudflare-dns.com' || u.hostname === 'dns.google') {
            const name = u.searchParams.get('name');
            const type = u.searchParams.get('type');
            const entry = zone[name + '|' + type];
            let body;
            if (entry && !Array.isArray(entry)) {
                body = { Status: entry.status || 0, AD: ad, Answer: entry.cname ? [{ name, type: 5, TTL: 60, data: entry.cname + '.' }] : [], Authority: entry.authority || [] };
            } else {
                body = { Status: 0, AD: ad, Answer: (entry || []).map((data) => ({ name, type: TYPE[type], TTL: 60, data })) };
            }
            return respond(200, JSON.stringify(body), { 'content-type': 'application/dns-json' }, url);
        }
        const hit = http[url] || http[u.origin + u.pathname];
        if (!hit) { return respond(404, 'Not found', { 'content-type': 'text/plain' }, url); }
        // A real browser refuses to hand over a cross-origin response unless the server allows it.
        if (hit.throws || (init.mode === 'cors' && !hit.cors)) { throw new TypeError('Failed to fetch'); }
        return respond(hit.status || 200, hit.body || '', hit.headers || { 'content-type': 'text/html' }, url);
    };
}

function respond(status, body, headers) {
    return new Response(body, { status, headers });
}

export function basePage(overrides = {}) {
    return {
        url: 'https://shop.example/', origin: 'https://shop.example', host: 'shop.example', protocol: 'https:', title: 'Shop',
        headers: { 'content-type': 'text/html' }, html: '<html></html>', metaCsp: '', metaReferrer: '',
        scripts: [], styles: [], iframes: [], forms: [], mixed: [], inlineHandlers: 0, jsUrls: 0, links: [], assets: [],
        cookies: [], storage: [], libs: [], resources: [], surface: null,
        ...overrides
    };
}
