// Static analysis of JavaScript source and script URLs. Pure functions.
//
// This is pattern matching, not a verdict. A script is run through a list of
// signals taken from published skimmer, cloaker and affiliate-fraud cases, and
// each signal adds points. The report shows which signals fired so a person can
// read the script and decide.

import { siteOf, cleanHost, levenshtein, compareVersions, maskSecret } from './util.js';

/*
 * Domains published as indicators of compromise.
 * Sources: Cloudflare client-side security report (2026), the polyfill.io
 * supply-chain attack (2024), and long-lived browser miner hosts.
 */
export const IOC_DOMAINS = [
    'adtargett.com', 'gdataroute.com', 'scrprime.com', 'searchvalidation.com', 'sugabit.net', 'youronlinesearches.com', 'hublosk.com', 'jullyambery.net', 'votetoda.com', 'hanstrackr.com', 'adrs.me', 'youradexchange.com', 'cdnpps.us', 'sdk-amazonaws.com', 'maper.info', 'buking.com',
    'polyfill.io', 'bootcss.com', 'bootcdn.net', 'staticfile.net', 'staticfile.org', 'unionadjs.com', 'xhsbpza.com', 'macoms.la', 'newcrbpc.com',
    'coinhive.com', 'coin-hive.com', 'crypto-loot.com', 'jsecoin.com', 'webminepool.com', 'minero.cc', 'authedmine.com'
];

// Widely used script hosts. A domain that looks like one of these, but is not, is suspicious.
const WELL_KNOWN = ['googleapis.com', 'gstatic.com', 'google-analytics.com', 'googletagmanager.com', 'googlesyndication.com', 'doubleclick.net', 'cloudflare.com', 'cloudflareinsights.com', 'cloudfront.net', 'amazonaws.com', 'jsdelivr.net', 'unpkg.com', 'jquery.com', 'bootstrapcdn.com', 'fontawesome.com', 'facebook.net', 'facebook.com', 'twitter.com', 'linkedin.com', 'stripe.com', 'paypal.com', 'paypalobjects.com', 'hotjar.com', 'clarity.ms', 'segment.com', 'shopify.com', 'shopifycdn.com', 'hubspot.com', 'hs-scripts.com', 'intercom.io', 'zendesk.com', 'recaptcha.net', 'hcaptcha.com', 'sentry.io', 'newrelic.com', 'optimizely.com', 'adtarget.com', 'booking.com', 'microsoft.com', 'azureedge.net', 'akamaihd.net', 'fastly.net', 'typekit.net', 'youtube.com', 'vimeo.com', 'tiktok.com', 'criteo.com', 'taboola.com', 'outbrain.com'];

export function iocMatch(host) {
    const h = cleanHost(host);
    return IOC_DOMAINS.find((d) => h === d || h.endsWith('.' + d)) || null;
}

/* Returns the well-known domain that `host` imitates, or null. */
// Real domains that contain a well-known name and belong to the same company or are simply legitimate.
const NOT_LOOKALIKE = ['sentry-cdn.com', 'youtube-nocookie.com', 'cloudflare-dns.com', 'cloudflare-ipfs.com', 'hubspot-inbox.com', 'paypal-communication.com', 'stripe-terminal.com'];
// Vendors whose scripts are expected to read form fields, wrap the console or manage other tags.
// Only companies that serve their own code. Shared CDNs and storage hosts (jsdelivr, unpkg, googleapis,
// cloudfront, tag managers) are left out on purpose: anyone can publish a script there.
const TRUSTED_VENDORS = ['stripe.com', 'stripe.network', 'paypal.com', 'paypalobjects.com', 'braintreegateway.com', 'braintree-api.com', 'adyen.com', 'squareup.com', 'squarecdn.com', 'klarna.com', 'shopifycdn.com', 'google.com', 'google-analytics.com', 'googlesyndication.com', 'googleadservices.com', 'doubleclick.net', 'recaptcha.net', 'hcaptcha.com', 'hotjar.com', 'clarity.ms', 'segment.com', 'sentry.io', 'sentry-cdn.com', 'newrelic.com', 'nr-data.net', 'optimizely.com', 'datadoghq.com', 'datadoghq-browser-agent.com', 'logrocket.com', 'fullstory.com', 'mouseflow.com', 'intercom.io', 'intercomcdn.com', 'zendesk.com', 'hubspot.com', 'hs-scripts.com', 'cookiebot.com', 'onetrust.com', 'cookielaw.org', 'usercentrics.eu', 'consentmanager.net', 'iubenda.com', 'facebook.net', 'linkedin.com', 'twitter.com', 'tiktok.com', 'criteo.com', 'taboola.com', 'outbrain.com', 'bing.com', 'youtube.com', 'vimeo.com'];

function trustedVendor(host) {
    return TRUSTED_VENDORS.includes(siteOf(host));
}

export function lookalikeOf(host) {
    const site = siteOf(host);
    if (!site || WELL_KNOWN.includes(site) || NOT_LOOKALIKE.includes(site)) { return null; }
    const name = site.split('.')[0];
    for (const known of WELL_KNOWN) {
        const knownName = known.split('.')[0];
        if (knownName.length < 6) { continue; }
        // sdk-amazonaws.com, amazonaws-cdn.net: a real brand used as one word of another domain.
        if (name !== knownName && name.split('-').includes(knownName)) { return known; }
        // adtargett.com: one or two typos away from the real name. Short names are skipped,
        // because ordinary words sit one letter away from them (cooking.com, booking.com).
        if (knownName.length < 8) { continue; }
        const distance = levenshtein(site, known);
        if (distance > 0 && distance <= (known.length >= 14 ? 2 : 1)) { return known; }
    }
    return null;
}

const count = (text, re) => (text.match(re) || []).length;

const SIGNALS = [
    {
        id: 'obfuscator', points: 25, label: 'Machine-obfuscated code (obfuscator-style _0x identifiers)',
        test: (t) => count(t, /\b_0x[a-f0-9]{4,6}\b/g) > 20
    },
    {
        id: 'eval-decode', points: 40, label: 'Decodes a hidden string and runs it (eval/Function with atob, unescape or fromCharCode)',
        test: (t) => /\b(eval|Function)\s*\(\s*(window\.)?(atob|unescape|decodeURIComponent)\s*\(|\beval\s*\(\s*String\.fromCharCode|new\s+Function\s*\(\s*(window\.)?atob\s*\(/.test(t)
    },
    {
        id: 'escapes', points: 20, label: 'Most strings are written as hex or unicode escapes',
        test: (t) => count(t, /\\x[0-9a-f]{2}/gi) > 200 || count(t, /\\u00[0-9a-f]{2}/gi) > 200
    },
    {
        id: 'split-names', points: 35, label: 'API names assembled one character at a time to hide them from scanners',
        test: (t) => /(['"][A-Za-z]['"]\s*\+\s*){6,}['"][A-Za-z]['"]/.test(t)
    },
    {
        id: 'hidden-frame', points: 35, label: 'Builds an off-screen iframe with the referrer suppressed',
        test: (t) => /iframe/i.test(t) && /-9{3,}px/.test(t) && /no-referrer/.test(t)
    },
    {
        id: 'click-hijack', points: 25, label: 'Opens a new tab and then redirects the current one (click hijacking)',
        test: (t) => /window\.open\s*\([^)]{0,200}['"]_blank['"][\s\S]{0,400}(location\.href\s*=|location\.replace\s*\(|location\.assign\s*\()/.test(t) && /preventDefault|stopPropagation/.test(t)
    },
    {
        id: 'console-mask', vendorDoes: true, points: 15, label: 'Replaces console methods to hide its own output',
        test: (t) => /console\s*(\.\s*(log|warn|error|info|debug)|\[[^\]]{1,30}\])\s*=\s*(function|\(\s*\)\s*=>)/.test(t)
    },
    {
        id: 'debugger-trap', points: 20, label: 'Anti-debugging trap (debugger statement in a timer or constructed function)',
        test: (t) => /(setInterval|constructor)\s*\([^)]{0,80}debugger/.test(t) || /['"]debu['"]\s*\+\s*['"]gger['"]/.test(t)
    },
    {
        id: 'kills-analytics', vendorDoes: true, points: 35, label: 'Removes analytics and session-recording tags from the page',
        test: (t) => count(t, /hotjar|clarity\.ms|logrocket|bugsnag|newrelic|NREUM|optimizely|luckyorange|segment\.(com|io)/gi) >= 3 && /\.remove\s*\(\s*\)|removeChild\s*\(/.test(t) && /querySelectorAll\s*\(\s*['"]script/.test(t)
    },
    {
        id: 'ad-swap', vendorDoes: true, points: 30, label: 'Rewrites Google ad slots or publisher IDs',
        test: (t) => /google_ad_modifications/.test(t) || (/adsbygoogle/.test(t) && /ca-pub-\d{10,}/.test(t) && /(replace|removeAttribute|remove)\s*\(/.test(t))
    },
    {
        id: 'geo-gate', vendorDoes: true, points: 10, label: 'Looks up the visitor\'s IP location before deciding what to do',
        test: (t) => /ipapi\.co|ip-api\.com|ipinfo\.io|api\.ipify\.org|ipgeolocation\.io|api\.ipdata\.co|geoplugin\.net|ipwho\.is|ipregistry\.co/.test(t)
    },
    {
        id: 'visitor-gate', vendorDoes: true, points: 15, label: 'Only acts for paid-campaign mobile visitors (utm_medium plus viewport checks)',
        test: (t) => /utm_medium/.test(t) && /innerWidth|screen\.width/.test(t) && /(ppc|cpc|paid)/.test(t) && /document\.cookie/.test(t)
    },
    {
        id: 'miner', points: 80, label: 'Browser cryptocurrency miner',
        test: (t) => /coinhive|coin-hive|cryptonight|jsecoin|crypto-loot|webminepool|deepminer|CryptoNoter|minero\.cc/i.test(t)
    },
    {
        id: 'card-exfil', vendorDoes: true, points: 30, thirdPartyOnly: true, label: 'Reads payment card fields and sends data out',
        test: (t) => /cc[-_]?num|card[-_]?number|cardnumber|\bcvv\b|\bcvc\b|card[-_]?cvc|exp(iry)?[-_]?(month|date)/i.test(t) &&
            /new\s+Image\s*\(\s*\)\s*\.src|sendBeacon\s*\(|XMLHttpRequest|\bfetch\s*\(|WebSocket\s*\(/.test(t) && /\bbtoa\s*\(|JSON\.stringify\s*\(|encodeURIComponent\s*\(/.test(t)
    },
    {
        id: 'key-capture', vendorDoes: true, points: 15, thirdPartyOnly: true, label: 'Listens to every key press on the page and has a way to send data out',
        test: (t) => /(document|window)\.addEventListener\s*\(\s*['"]key(down|press|up)['"]/.test(t) && /sendBeacon\s*\(|new\s+Image\s*\(\s*\)\s*\.src|WebSocket\s*\(/.test(t)
    },
    {
        id: 'password-read', vendorDoes: true, points: 25, thirdPartyOnly: true, label: 'Third-party code that reads password fields',
        test: (t) => /input\[type=["']?password["']?\]/.test(t) && /\.value\b/.test(t) && /sendBeacon\s*\(|XMLHttpRequest|\bfetch\s*\(|new\s+Image/.test(t)
    }
];

/*
 * Scores one script.
 *   script: { src, host, text, thirdParty }
 * Returns { points, signals: [{ id, label, points }] }.
 */
export function analyzeScript(script) {
    const signals = [];
    const text = script.text || '';
    const add = (id, label, points) => signals.push({ id, label, points });

    if (script.host) {
        const ioc = iocMatch(script.host);
        if (ioc) { add('ioc-host', 'Loaded from ' + ioc + ', a domain published as an indicator of compromise', 100); }
        const fake = !ioc && script.thirdParty ? lookalikeOf(script.host) : null;
        if (fake) { add('lookalike', 'Host ' + siteOf(script.host) + ' looks like ' + fake + ' but is a different domain', 35); }
        if (script.thirdParty && /^\d{1,3}(\.\d{1,3}){3}$/.test(script.host)) { add('ip-host', 'Loaded from a bare IP address', 20); }
    }
    if (text) {
        // Whole domain names only: "adrs.me" must not match "adrs.merge(".
        const mentioned = IOC_DOMAINS.find((d) => cleanHost(script.host) !== d && new RegExp('(^|[^a-z0-9-])' + d.replace(/\./g, '\\.') + '($|[^a-z0-9-])', 'i').test(text));
        if (mentioned) { add('ioc-ref', 'The code refers to ' + mentioned + ', a domain published as an indicator of compromise', 60); }
        const vendor = Boolean(script.host) && trustedVendor(script.host);
        // Analysing megabytes of bundle with regular expressions freezes the tab. The head and tail hold loaders and appended payloads.
        const sample = text.length > 400000 ? text.slice(0, 200000) + '\n' + text.slice(-200000) : text;
        for (const signal of SIGNALS) {
            if (signal.thirdPartyOnly && !script.thirdParty && !script.inline) { continue; }
            // Payment, replay, consent and ad vendors do these things as their job.
            if (vendor && signal.vendorDoes) { continue; }
            let hit;
            try { hit = signal.test(sample); } catch (e) { hit = false; }
            if (hit) { add(signal.id, signal.label, signal.points); }
        }
    }
    return { points: signals.reduce((sum, s) => sum + s.points, 0), signals };
}

export const SUSPICIOUS_AT = 30;
export const MALICIOUS_AT = 60;

/* --- Libraries with known vulnerabilities --- */

// A short offline list of well-documented cases. With third-party lookups on,
// the retire.js database replaces it.
export const OFFLINE_ADVISORIES = [
    { lib: 'jquery', below: '1.9.0', severity: 'medium', id: 'CVE-2012-6708', summary: 'XSS through selector strings that look like HTML' },
    { lib: 'jquery', below: '3.0.0', severity: 'medium', id: 'CVE-2015-9251', summary: 'cross-domain ajax responses run as script' },
    { lib: 'jquery', below: '3.5.0', severity: 'medium', id: 'CVE-2020-11022', summary: 'XSS when untrusted HTML is passed to .html(), .append() and similar' },
    { lib: 'jquery-ui', below: '1.13.2', severity: 'medium', id: 'CVE-2022-31160', summary: 'XSS in checkboxradio labels' },
    { lib: 'bootstrap', below: '3.4.1', severity: 'medium', id: 'CVE-2019-8331', summary: 'XSS in tooltip and popover data-template' },
    { lib: 'bootstrap', atOrAbove: '4.0.0', below: '4.3.1', severity: 'medium', id: 'CVE-2019-8331', summary: 'XSS in tooltip and popover data-template' },
    { lib: 'angularjs', below: '2.0.0', severity: 'medium', id: 'end-of-life', summary: 'AngularJS 1.x reached end of life in January 2022 and gets no security fixes' },
    { lib: 'lodash', below: '4.17.21', severity: 'high', id: 'CVE-2021-23337', summary: 'command injection in template()' },
    { lib: 'lodash', below: '4.17.19', severity: 'high', id: 'CVE-2020-8203', summary: 'prototype pollution in zipObjectDeep' },
    { lib: 'underscore', below: '1.12.1', severity: 'medium', id: 'CVE-2021-23358', summary: 'code injection through template()' },
    { lib: 'underscore', atOrAbove: '1.13.0-0', below: '1.13.0-2', severity: 'medium', id: 'CVE-2021-23358', summary: 'code injection through template()' },
    { lib: 'moment', below: '2.29.4', severity: 'medium', id: 'CVE-2022-31129', summary: 'denial of service when parsing long date strings' },
    { lib: 'handlebars', below: '4.7.7', severity: 'high', id: 'CVE-2021-23369', summary: 'remote code execution when compiling untrusted templates' },
    { lib: 'dompurify', below: '2.5.4', severity: 'medium', id: 'CVE-2024-45801', summary: 'sanitizer bypass through deep nesting and prototype pollution' },
    { lib: 'dompurify', atOrAbove: '3.0.0', below: '3.1.3', severity: 'medium', id: 'CVE-2024-45801', summary: 'sanitizer bypass through deep nesting and prototype pollution' },
    { lib: 'dompurify', below: '3.2.4', severity: 'medium', id: 'CVE-2025-26791', summary: 'sanitizer bypass (mutation XSS) through template literals' },
    { lib: 'bootstrap', below: '5.0.0', severity: 'low', id: 'end-of-life', summary: 'Bootstrap 3 and 4 are end of life and get no security fixes' },
    { lib: 'vue', below: '3.0.0', severity: 'low', id: 'end-of-life', summary: 'Vue 2 reached end of life in December 2023 and gets no security fixes' }
];

const URL_LIBS = ['jquery-ui', 'jquery', 'bootstrap', 'angular', 'angularjs', 'lodash', 'underscore', 'moment', 'handlebars', 'dompurify', 'vue', 'react', 'backbone', 'knockout', 'ember', 'tinymce', 'ckeditor', 'swiper', 'axios', 'dojo', 'mustache', 'pdfjs-dist'];

/* Guesses library names and versions from a script URL such as /jquery@3.3.1/ or jquery-3.3.1.min.js. */
export function libsFromUrl(url) {
    const found = [];
    const path = String(url).split('?')[0].toLowerCase();
    for (const name of URL_LIBS) {
        const re = new RegExp('(?:^|[/@_.-])' + name.replace('-', '[-.]?') + '(?:\\.js)?(?:[/@-]|\\.)v?(\\d+\\.\\d+(?:\\.\\d+)?)(?![\\d])');
        const m = path.match(re);
        if (m) {
            found.push({ name: name === 'angular' && m[1].startsWith('1.') ? 'angularjs' : name, version: m[1], source: 'URL' });
            if (name === 'jquery-ui') { break; }
        }
    }
    // jquery-ui matches the jquery pattern too. Keep the more specific name.
    return found.some((f) => f.name === 'jquery-ui') ? found.filter((f) => f.name !== 'jquery') : found;
}

function inRange(version, rule) {
    if (rule.atOrAbove && compareVersions(version, rule.atOrAbove) < 0) { return false; }
    return compareVersions(version, rule.below) < 0;
}

/* Converts the retire.js repository into the advisory format used here. */
export function advisoriesFromRetire(repo) {
    const out = [];
    for (const [lib, entry] of Object.entries(repo || {})) {
        for (const v of entry.vulnerabilities || []) {
            // No fixed version: every release from atOrAbove on is affected.
            const ids = v.identifiers || {};
            out.push({
                lib: lib.toLowerCase(),
                below: v.below || '999999',
                atOrAbove: v.atOrAbove,
                severity: ['critical', 'high', 'medium', 'low'].includes(v.severity) ? v.severity : 'medium',
                id: (ids.CVE && ids.CVE[0]) || ids.githubID || ids.issue || 'advisory',
                summary: ids.summary || 'known vulnerability',
                ref: (v.info || [])[0]
            });
        }
    }
    return out;
}

/* Finds library versions with the retire.js URL and file-name patterns. */
/* "3.5.0.min" is version 3.5.0: the build name that file names carry after the version is not part of it. */
function cleanVersion(version) {
    return String(version).replace(/[.-](?:min|slim|prod|production|dev|development|bundle|esm|umd|cjs|module|global|browser)(?:[.-][a-z.]*)?$/i, '').replace(/[-.]$/, '');
}

export function libsFromRetire(repo, url, head) {
    const found = [];
    const VERSION = '[0-9][0-9.a-z_\\-]+';
    for (const [lib, entry] of Object.entries(repo || {})) {
        const ex = entry.extractors || {};
        const tryList = (list, subject, wrap) => {
            for (const pattern of list || []) {
                if (pattern.length > 300) { continue; }
                try {
                    // The first placeholder becomes a named group, so a group earlier in the pattern cannot be taken for the version.
                    let named = false;
                    const source = pattern.replace(/\(§§version§§\)|§§version§§/g, () => {
                        if (named) { return '(?:' + VERSION + ')'; }
                        named = true;
                        return '(?<v>' + VERSION + ')';
                    });
                    const m = new RegExp(wrap(source)).exec(subject);
                    const version = m && ((m.groups && m.groups.v) || m[1]);
                    if (version) { return version; }
                } catch (e) { /* a pattern this engine cannot compile */ }
            }
            return null;
        };
        const file = String(url).split('?')[0].split('/').pop();
        const version = tryList(ex.uri, url, (p) => p) || tryList(ex.filename, file, (p) => '^' + p + '$') || (head ? tryList(ex.filecontent, head, (p) => p) : null);
        if (version) { found.push({ name: lib.toLowerCase(), version: cleanVersion(version), source: 'retire.js pattern' }); }
    }
    return found;
}

export function vulnerableLibs(libs, advisories) {
    const out = [];
    const seen = new Set();
    for (const lib of libs) {
        const key = lib.name + '@' + lib.version;
        if (seen.has(key)) { continue; }
        seen.add(key);
        const hits = advisories.filter((a) => a.lib === lib.name && inRange(lib.version, a));
        if (hits.length) { out.push({ ...lib, advisories: hits }); }
    }
    return out;
}

/* --- Secrets in source and storage --- */

const SECRET_PATTERNS = [
    { kind: 'Private key', severity: 'critical', re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/g },
    { kind: 'AWS access key ID', severity: 'high', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
    { kind: 'Stripe secret key', severity: 'critical', re: /\b[sr]k_live_[0-9a-zA-Z]{20,}\b/g },
    { kind: 'GitHub token', severity: 'critical', re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b/g },
    { kind: 'Slack token', severity: 'high', re: /\bxox[baprs]-[A-Za-z0-9-]{20,}\b/g },
    { kind: 'SendGrid API key', severity: 'critical', re: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g },
    { kind: 'AI provider API key', severity: 'critical', re: /\bsk-(?:ant|proj)-[A-Za-z0-9_-]{24,}\b/g },
    { kind: 'Google API key', severity: 'low', re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
    { kind: 'JSON Web Token', severity: 'low', re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g },
    { kind: 'Hard-coded password or secret', severity: 'low', re: /\b(?:password|passwd|secret|client_secret|api_secret)["']?\s*[:=]\s*["'][^"'\s]{10,64}["']/gi }
];

/* Returns [{ kind, severity, masked }]. The secret itself is never returned. */
export function findSecrets(text) {
    const out = [];
    const seen = new Set();
    const body = String(text || '');
    if (!body) { return out; }
    for (const pattern of SECRET_PATTERNS) {
        pattern.re.lastIndex = 0;
        let m;
        let hits = 0;
        while ((m = pattern.re.exec(body)) && hits < 5) {
            if (seen.has(m[0])) { continue; }
            seen.add(m[0]);
            hits++;
            out.push({ kind: pattern.kind, severity: pattern.severity, masked: maskSecret(m[0]) });
        }
    }
    return out;
}

/* --- Risky patterns in first-party code --- */

const SINKS = [
    { id: 'dom-xss', severity: 'medium', label: 'Writes part of the URL into the page as HTML (possible DOM XSS)', re: /(innerHTML|outerHTML)\s*\+?=\s*[^;]{0,120}(location\.(hash|search|href)|document\.(URL|referrer)|window\.name)|document\.write(ln)?\s*\([^)]{0,120}(location\.(hash|search|href)|document\.(URL|referrer))|insertAdjacentHTML\s*\([^)]{0,160}location\.(hash|search|href)/ },
    { id: 'eval-url', severity: 'high', label: 'Runs text taken from the URL as code', re: /\b(eval|Function)\s*\(\s*[^)]{0,80}(location\.(hash|search|href)|document\.(URL|referrer)|window\.name)|\bset(Timeout|Interval)\s*\(\s*(?![^,)]*(=>|function))[^,)]{0,60}(location\.(hash|search|href)|document\.(URL|referrer)|window\.name)/ },
    { id: 'open-redirect', severity: 'low', label: 'Redirects to an address taken from the URL (possible open redirect)', re: /location(\.href)?\s*=\s*[^;]{0,60}(URLSearchParams|location\.(hash|search))[^;]{0,60}(get\s*\(\s*['"](url|redirect|next|return|returnurl|goto|dest|destination|continue)['"]|\.slice\(1\))/i }
];

export function findSinks(text) {
    const body = String(text || '');
    const sample = body.length > 400000 ? body.slice(0, 400000) : body;
    const out = SINKS.filter((s) => s.re.test(sample)).map((s) => ({ id: s.id, severity: s.severity, label: s.label }));
    // A message listener that never looks at event.origin accepts commands from any window.
    const listeners = sample.match(/addEventListener\s*\(\s*['"]message['"][\s\S]{0,600}/g) || [];
    if (listeners.some((chunk) => !/\.origin\b/.test(chunk) && !/\.source\s*[!=]==/.test(chunk))) {
        out.push({ id: 'postmessage', severity: 'medium', label: 'Handles postMessage events without checking where they come from' });
    }
    return out;
}
