// HTTPS and response header checks.
// A browser may only read the response headers of its own origin, so most of
// these need Hotaru to run on the site being scanned.

import { pass, warn, fail, info, skip, fromIssues } from '../result.js';
import { evaluateCsp } from '../csp.js';
import { truncate } from '../util.js';

const MDN = 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/';
const SIX_MONTHS = 15552000;

function header(ctx, name) {
    const headers = ctx.page && ctx.page.headers;
    if (!headers) { return undefined; }
    const value = headers[name];
    return value === undefined || value === null ? null : String(value);
}

const noHeaders = () => skip('The response headers of this page could not be read.');

async function https(ctx) {
    const target = ctx.target.url;
    if (ctx.page) {
        if (ctx.page.protocol === 'https:') { return pass('The page is served over HTTPS.'); }
        if (/^(localhost|127\.|\[::1\])/.test(ctx.target.host)) { return info('Local development address, HTTPS not expected.'); }
        return fail('critical', 'The page is served over plain HTTP. Anyone on the network path can read and change it.', {
            actions: [
                'Install a certificate. Let\'s Encrypt issues them free and most hosts automate it.',
                'Redirect every http:// URL to https:// with a 301.',
                'Then add the Strict-Transport-Security header.'
            ],
            refs: ['https://letsencrypt.org/getting-started/']
        });
    }
    if (target.protocol === 'http:') {
        return warn('high', 'You asked for an http:// address. Check that the site redirects to HTTPS.', { actions: ['Scan the https:// address, and redirect http:// to it with a 301.'] });
    }
    // Remote: an opaque request is enough to show that TLS and the certificate work in this browser.
    try {
        await ctx.net.request(ctx.target.origin + '/', { mode: 'no-cors', credentials: 'omit', cache: 'no-store', redirect: 'follow' });
        return pass('HTTPS works and this browser accepts the certificate.');
    } catch (e) {
        if (ctx.signal && ctx.signal.aborted) { throw e; }
        return fail('high', 'This browser could not open ' + ctx.target.origin + '/. The certificate may be invalid, expired or for another name, or the site may be down.', {
            evidence: [String(e.message || e)],
            actions: ['Open the address in a browser tab and read the certificate error.', 'Renew or reissue the certificate so it covers this exact host name.']
        });
    }
}

export function parseHsts(value) {
    const out = { maxAge: null, includeSubDomains: false, preload: false };
    for (const part of String(value || '').split(';')) {
        const p = part.trim().toLowerCase();
        if (p.startsWith('max-age=')) { out.maxAge = Number(p.slice(8).replace(/"/g, '')); }
        if (p === 'includesubdomains') { out.includeSubDomains = true; }
        if (p === 'preload') { out.preload = true; }
    }
    return out;
}

async function hsts(ctx) {
    const value = header(ctx, 'strict-transport-security');
    if (value === undefined) { return noHeaders(); }
    if (ctx.page.protocol !== 'https:') { return skip('HSTS only applies to HTTPS pages.'); }
    const ref = [MDN + 'Strict-Transport-Security', 'https://hstspreload.org/'];
    if (!value) {
        return fail('medium', 'No Strict-Transport-Security header. The first visit and any typed http:// link can be intercepted.', {
            actions: [
                'Send: Strict-Transport-Security: max-age=31536000; includeSubDomains',
                'Start with max-age=300 if you are unsure every subdomain supports HTTPS, then raise it.',
                'When stable, add preload and submit the domain at hstspreload.org.'
            ],
            refs: ref
        });
    }
    const parsed = parseHsts(value);
    const issues = [];
    if (!parsed.maxAge) {
        issues.push({ severity: 'medium', text: 'max-age is missing or 0, which switches HSTS off.', action: 'Set max-age=31536000.' });
    } else if (parsed.maxAge < SIX_MONTHS) {
        issues.push({ severity: 'low', text: 'max-age is ' + parsed.maxAge + ' seconds, under the six months browsers and auditors expect.', action: 'Raise max-age to 31536000 (one year).' });
    }
    if (!parsed.includeSubDomains) {
        issues.push({ severity: 'low', text: 'includeSubDomains is not set, so subdomains can still be reached over HTTP.', action: 'Add includeSubDomains once every subdomain serves HTTPS.' });
    }
    return fromIssues(issues, 'HSTS is set for ' + Math.round(parsed.maxAge / 86400) + ' days' + (parsed.includeSubDomains ? ', including subdomains' : '') + (parsed.preload ? ', with preload' : '') + '.', { evidence: ['Strict-Transport-Security: ' + value], refs: ref });
}

async function csp(ctx) {
    const enforced = header(ctx, 'content-security-policy');
    if (enforced === undefined) { return noHeaders(); }
    const reportOnly = header(ctx, 'content-security-policy-report-only');
    const meta = ctx.page.metaCsp || '';
    const policy = enforced || meta;
    const refs = [MDN + 'Content-Security-Policy', 'https://web.dev/articles/strict-csp', 'https://csp-evaluator.withgoogle.com/'];
    if (!policy) {
        const actions = [
            "Start in report-only mode: Content-Security-Policy-Report-Only: script-src 'nonce-<random per response>' 'strict-dynamic'; object-src 'none'; base-uri 'none'",
            'Add the same nonce to every <script> tag your server renders.',
            'Watch the reports, fix what breaks, then rename the header to Content-Security-Policy.',
            "Add frame-ancestors 'none' and form-action 'self' to the enforced policy."
        ];
        if (reportOnly) {
            return warn('medium', 'CSP is in report-only mode. Violations are reported but nothing is blocked.', { evidence: ['Content-Security-Policy-Report-Only: ' + truncate(reportOnly, 300)], actions: ['When the reports are quiet, send the same policy as Content-Security-Policy.'], refs });
        }
        return fail('high', 'No Content-Security-Policy. If any script injection gets through, nothing stops it from running.', { actions, refs });
    }
    const result = evaluateCsp(policy);
    const evidence = [(enforced ? 'Content-Security-Policy: ' : '<meta> policy: ') + truncate(policy, 400)];
    if (!enforced && meta) {
        result.issues.push({ severity: 'low', text: 'The policy is set in a <meta> tag. frame-ancestors, sandbox and reporting only work in the HTTP header.', action: 'Send the policy as an HTTP response header.' });
    }
    const scored = result.issues.filter((i) => i.severity !== 'info');
    const worst = scored.some((i) => i.severity === 'high' || i.severity === 'critical');
    const out = fromIssues(result.issues.filter((i) => i.severity !== 'info' || scored.length), 'A strict Content-Security-Policy is enforced.' + (result.trustedTypes ? ' Trusted Types are required.' : ''), {
        evidence,
        refs,
        summary: scored.length ? (worst ? 'A CSP is set but it can be bypassed.' : 'A CSP is enforced, with gaps.') : undefined,
        status: scored.length ? undefined : 'pass',
        score: scored.length ? (worst ? 0.25 : (result.strict ? 0.85 : 0.6)) : 1
    });
    if (!scored.length) { out.severity = 'info'; }
    return out;
}

async function clickjacking(ctx) {
    const xfo = header(ctx, 'x-frame-options');
    if (xfo === undefined) { return noHeaders(); }
    const policy = header(ctx, 'content-security-policy');
    const ancestors = policy ? evaluateCsp(policy).frameAncestors : null;
    if (ancestors) {
        const open = ancestors.some((v) => v === '*' || v === 'https:' || v === 'http:');
        if (open) {
            return warn('medium', 'frame-ancestors allows any site to frame this page.', { evidence: ['frame-ancestors ' + ancestors.join(' ')], actions: ["Restrict it to 'none', 'self' or the specific sites that embed you."] });
        }
        return pass('Framing is restricted with CSP frame-ancestors.', { evidence: ['frame-ancestors ' + ancestors.join(' ')] });
    }
    if (xfo && /^(deny|sameorigin)$/i.test(xfo.trim())) {
        return pass('Framing is restricted with X-Frame-Options: ' + xfo.trim() + '.', { actions: ['Also add frame-ancestors to your CSP. It replaces X-Frame-Options in current browsers.'] });
    }
    return fail('medium', 'Any site can load this page in an invisible frame and trick visitors into clicking on it (clickjacking).', {
        evidence: xfo ? ['X-Frame-Options: ' + xfo + ' (not a valid value)'] : [],
        actions: ["Send Content-Security-Policy: frame-ancestors 'none' (or 'self' if you frame your own pages).", 'Also send X-Frame-Options: DENY for older browsers.'],
        refs: [MDN + 'X-Frame-Options']
    });
}

async function nosniff(ctx) {
    const value = header(ctx, 'x-content-type-options');
    if (value === undefined) { return noHeaders(); }
    if (value && value.trim().toLowerCase() === 'nosniff') { return pass('X-Content-Type-Options: nosniff is set.'); }
    return warn('low', 'X-Content-Type-Options is missing. Browsers may guess a file\'s type and run an upload as script.', {
        actions: ['Send X-Content-Type-Options: nosniff on every response.', 'Check that every file is served with the correct Content-Type.'],
        refs: [MDN + 'X-Content-Type-Options']
    });
}

async function referrer(ctx) {
    const value = header(ctx, 'referrer-policy');
    if (value === undefined) { return noHeaders(); }
    const policy = (value || ctx.page.metaReferrer || '').split(',').pop().trim().toLowerCase();
    const ref = [MDN + 'Referrer-Policy'];
    if (!policy) {
        return warn('low', 'No Referrer-Policy. Current browsers default to a safe value, older ones send the full URL to other sites.', { actions: ['Send Referrer-Policy: strict-origin-when-cross-origin (or no-referrer).'], refs: ref });
    }
    if (policy === 'unsafe-url' || policy === 'no-referrer-when-downgrade' || policy === 'origin-when-cross-origin') {
        const origin = policy === 'origin-when-cross-origin';
        return warn(origin ? 'low' : 'medium', origin ? 'Referrer-Policy "origin-when-cross-origin" still sends the site\'s address to plain HTTP pages.' : 'Referrer-Policy "' + policy + '" sends full page URLs, including any tokens in them, to other sites.', { evidence: ['Referrer-Policy: ' + policy], actions: ['Change it to strict-origin-when-cross-origin or no-referrer.'], refs: ref });
    }
    return pass('Referrer-Policy is ' + policy + '.');
}

async function permissions(ctx) {
    const value = header(ctx, 'permissions-policy');
    if (value === undefined) { return noHeaders(); }
    if (value) { return pass('A Permissions-Policy limits which browser features the page and its frames can use.', { evidence: ['Permissions-Policy: ' + truncate(value, 200)] }); }
    return warn('low', 'No Permissions-Policy. Embedded third-party content can ask for the camera, microphone, location and payment features.', {
        actions: ['Send a policy that switches off what you do not use, for example: Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()'],
        refs: [MDN + 'Permissions-Policy']
    });
}

async function isolation(ctx) {
    const coop = header(ctx, 'cross-origin-opener-policy');
    if (coop === undefined) { return noHeaders(); }
    const corp = header(ctx, 'cross-origin-resource-policy');
    const coep = header(ctx, 'cross-origin-embedder-policy');
    const evidence = [['Cross-Origin-Opener-Policy', coop], ['Cross-Origin-Resource-Policy', corp], ['Cross-Origin-Embedder-Policy', coep]].map(([k, v]) => k + ': ' + (v || '(not set)'));
    if (coop && /same-origin/i.test(coop)) { return pass('Cross-Origin-Opener-Policy (' + coop.trim().toLowerCase() + ') keeps pages from other origins from holding a handle to this window.', { evidence }); }
    return warn('low', 'No Cross-Origin-Opener-Policy. Pages that open this one keep a handle to its window.', {
        evidence,
        actions: ['Send Cross-Origin-Opener-Policy: same-origin (use same-origin-allow-popups if you rely on OAuth or payment pop-ups).', 'Send Cross-Origin-Resource-Policy: same-origin on private resources.'],
        refs: [MDN + 'Cross-Origin-Opener-Policy']
    });
}

async function leaks(ctx) {
    if (header(ctx, 'content-type') === undefined) { return noHeaders(); }
    const found = [];
    for (const name of ['server', 'x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version', 'x-generator', 'x-version']) {
        const value = header(ctx, name);
        if (!value) { continue; }
        // A product name alone is fine. A version number tells an attacker which exploits to try.
        if (name === 'server' && !/\d+\.\d+/.test(value)) { continue; }
        found.push(name + ': ' + truncate(value, 80));
    }
    if (!found.length) { return pass('Response headers do not reveal software versions.'); }
    return warn('low', 'Response headers reveal the software' + (found.some((f) => /\d+\.\d+/.test(f)) ? ' and its version' : '') + ' behind the site.', {
        evidence: found,
        actions: ['Remove these headers or strip the version (ServerTokens Prod in Apache, server_tokens off in nginx, expose_php = Off in PHP).', 'Keep the software patched: hiding the version is not a fix.']
    });
}

async function cors(ctx) {
    // On the site itself: read what the document response says.
    if (ctx.page && ctx.page.headers) {
        const acao = header(ctx, 'access-control-allow-origin');
        const acac = header(ctx, 'access-control-allow-credentials');
        if (!acao) { return pass('The page does not open itself to other origins with CORS.'); }
        if (acao.trim() === '*' && acac && /true/i.test(acac)) {
            return warn('low', 'The page sends Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: true. Browsers refuse that pair, so the configuration does not do what was intended.', {
                evidence: ['Access-Control-Allow-Origin: *', 'Access-Control-Allow-Credentials: ' + acac],
                actions: ['If other sites need logged-in access, answer with a fixed list of origins instead of *. If they do not, remove Access-Control-Allow-Credentials.']
            });
        }
        if (acao.trim() === '*' && !(acac && /true/i.test(acac))) {
            return info('Access-Control-Allow-Origin: * on the page. Fine for public content, wrong for anything that depends on who is logged in.', { evidence: ['Access-Control-Allow-Origin: *'] });
        }
        // From inside the site Hotaru cannot send a foreign Origin header, so it cannot tell an allow-list from an echo.
        return info('The page allows one named origin to read it. Hotaru cannot test from here whether the server echoes any Origin it is given, so check that by hand.', {
            evidence: ['Access-Control-Allow-Origin: ' + acao, 'Access-Control-Allow-Credentials: ' + (acac || '(not set)')],
            actions: ['Compare the Origin header against a fixed allow-list on the server.', 'Never combine a reflected origin with Access-Control-Allow-Credentials: true.']
        });
    }
    // From another origin: if a credentialed read works, the site trusts any origin.
    const url = ctx.target.url.href;
    // The request with cookies is only sent when the person scanning says they may test the site.
    try {
        if (!ctx.options.authorized) { throw new Error('not authorised'); }
        const res = await ctx.net.request(url, { mode: 'cors', credentials: 'include', cache: 'no-store' });
        return fail('high', 'The site let an unrelated origin read a response with cookies attached. Any website a logged-in user visits can read their data.', {
            evidence: ['Credentialed cross-origin request from ' + ctx.scannerOrigin + ' succeeded with status ' + res.status + '.'],
            actions: ['Stop reflecting the Origin request header into Access-Control-Allow-Origin.', 'Allow only a fixed list of origins you control, and send Vary: Origin.'],
            refs: ['https://portswigger.net/web-security/cors']
        });
    } catch (e) { /* blocked, which is the safe outcome, or not attempted */ }
    try {
        await ctx.net.request(url, { mode: 'cors', credentials: 'omit', cache: 'no-store' });
        return info('The site allows any origin to read its public responses (Access-Control-Allow-Origin: *), without cookies. Fine for public content.');
    } catch (e) {
        if (/Timed out|cancelled/i.test(String(e && e.message))) { throw e; }
        // A blocked read and an unreachable site look the same to a script, so reachability is checked separately.
        try {
            await ctx.net.request(ctx.target.origin + '/', { mode: 'no-cors', credentials: 'omit' });
        } catch (unreachable) {
            return info('The site could not be reached, so cross-origin access was not tested.');
        }
        return pass('Other origins cannot read responses from this site.' + (ctx.options.authorized ? '' : ' Tested without cookies. Tick the permission box and run a standard or deep scan to also test a request that carries them.'));
    }
}

export const headerChecks = [
    { id: 'transport.https', category: 'transport', title: 'HTTPS', weight: 6, run: https },
    { id: 'transport.hsts', category: 'transport', title: 'Strict-Transport-Security (HSTS)', weight: 4, needs: ['page'], run: hsts },
    { id: 'headers.csp', category: 'headers', title: 'Content-Security-Policy', weight: 8, needs: ['page'], run: csp },
    { id: 'headers.framing', category: 'headers', title: 'Clickjacking protection', weight: 4, needs: ['page'], run: clickjacking },
    { id: 'headers.nosniff', category: 'headers', title: 'X-Content-Type-Options', weight: 2, needs: ['page'], run: nosniff },
    { id: 'headers.referrer', category: 'headers', title: 'Referrer-Policy', weight: 2, needs: ['page'], run: referrer },
    { id: 'headers.permissions', category: 'headers', title: 'Permissions-Policy', weight: 1, needs: ['page'], run: permissions },
    { id: 'headers.isolation', category: 'headers', title: 'Cross-origin isolation', weight: 1, needs: ['page'], run: isolation },
    { id: 'headers.cors', category: 'headers', title: 'Cross-origin access (CORS)', weight: 4, run: cors },
    { id: 'exposure.versions', category: 'exposure', title: 'Software versions in headers', weight: 1, needs: ['page'], run: leaks }
];
