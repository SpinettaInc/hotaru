// The long-running checks: a same-origin crawl, and watching the page while it runs.
// Both happen in this browser tab. Nothing is sent to a scanning server.

import { pass, fail, info, fromIssues } from '../result.js';
import { plural, sleep, truncate, unique, siteOf, hostOfUrl } from '../util.js';
import { analyzeScript, findSecrets, iocMatch, SUSPICIOUS_AT, MALICIOUS_AT } from '../scripts.js';
import { evaluateCsp } from '../csp.js';

// Links a crawler must never follow: they change state. (One scanner in the
// SpiderSapien evaluation broke its target by clicking "update".)
const UNSAFE_LINK = /log-?out|sign-?out|delete|remove|destroy|unsubscribe|cancel|revoke|deactivate|update|approve|publish|reset|purge|flush|confirm|accept|reject|disable|enable|toggle|\/cart\/add|add-to-cart|[?&](action|do)=|\u524a\u9664|\u30ed\u30b0\u30a2\u30a6\u30c8|\u9000\u4f1a|\u89e3\u9664|\u53d6\u6d88|\u5909\u66f4|\u627f\u8a8d/i;
const NOT_A_PAGE = /\.(png|jpe?g|gif|webp|avif|svg|ico|css|js|mjs|json|xml|pdf|zip|gz|mp4|webm|mp3|woff2?|ttf|eot|csv|docx?|xlsx?|pptx?)(\?|$)/i;

async function sitemapUrls(ctx) {
    const origin = ctx.target.origin;
    try {
        const res = await ctx.net.text(origin + '/sitemap.xml', { credentials: 'omit' });
        if (!res.ok) { return []; }
        return (res.text.match(/<loc>\s*([^<\s]+)\s*<\/loc>/g) || []).map((m) => m.replace(/<\/?loc>|\s/g, '')).filter((u) => u.startsWith(origin + '/') && !/\.xml(\?|$)/.test(u));
    } catch (e) {
        return [];
    }
}

/* Fetches same-origin pages breadth first and takes a light snapshot of each. */
function crawl(ctx) {
    return ctx.memo('crawl', async () => {
        const origin = ctx.target.origin;
        const limit = ctx.options.maxPages;
        const start = ctx.page.url.split('#')[0];
        const seen = new Set([start]);
        const queue = [];
        const push = (url) => {
            let clean;
            try { clean = new URL(url, origin).href.split('#')[0]; } catch (e) { return; }
            // The address is percent-encoded by now, so it is decoded before the words are looked for.
            let readable = clean;
            try { readable = decodeURI(clean); } catch (e) { /* keep the encoded form */ }
            if (!clean.startsWith(origin + '/') || seen.has(clean) || UNSAFE_LINK.test(readable) || NOT_A_PAGE.test(clean)) { return; }
            if (seen.size >= limit * 4) { return; }
            seen.add(clean);
            queue.push(clean);
        };
        (ctx.page.links || []).forEach(push);
        (await sitemapUrls(ctx)).slice(0, limit * 2).forEach(push);
        const pages = [];
        const visited = new Set([ctx.page.url.split('#')[0]]);
        let fetched = 0;
        let busy = 0;
        // A page that enforces Trusted Types refuses the browser's HTML parser, and reports each try to the site's owner.
        const sent = ctx.page.headers || {};
        // Report-only counts too: the parser would work there, but each use sends a report.
        const inert = /require-trusted-types-for/i.test([sent['content-security-policy'], sent['content-security-policy-report-only'], ctx.page.metaCsp].join(' '));
        async function worker() {
            // A worker waits while another is still fetching: that page may add links to an empty queue.
            while (fetched < limit && (queue.length || busy)) {
                if (!queue.length) { await sleep(50, ctx.signal); continue; }
                const url = queue.shift();
                fetched++;
                busy++;
                try {
                    // Without cookies by default: a logged-in crawl could follow a link that changes something.
                    const res = await ctx.net.text(url, { credentials: ctx.options.crawlAsUser ? 'same-origin' : 'omit', redirect: 'follow' }, 20000);
                    const type = res.headers.get('content-type') || '';
                    // Several links can redirect to one page (a login page, usually). It is read once.
                    const final = res.url.split('#')[0];
                    if (res.ok && /html/i.test(type) && res.url.startsWith(origin + '/') && !visited.has(final)) {
                        visited.add(final);
                        const snap = await ctx.parseHtml(res.text, res.url, { inert });
                        const headers = {};
                        res.headers.forEach((value, name) => { headers[name.toLowerCase()] = value; });
                        pages.push({ url: res.url, headers, snap, secrets: findSecrets(res.text) });
                        snap.links.forEach(push);
                    }
                } catch (e) { /* skip pages that fail */ }
                busy--;
                ctx.progress('Crawled ' + pages.length + ' pages, ' + queue.length + ' queued');
                await sleep(ctx.options.crawlDelay, ctx.signal);
            }
        }
        await Promise.all([worker(), worker()]);
        return { pages, queued: queue.length };
    });
}

async function crawlHeaders(ctx) {
    const { pages, queued } = await crawl(ctx);
    if (!pages.length) { return info('No other pages were found to crawl from this page.'); }
    const lacking = { csp: [], weakCsp: [], hsts: [], framing: [] };
    for (const p of pages) {
        const policy = p.headers['content-security-policy'] || p.snap.metaCsp;
        if (!policy) {
            lacking.csp.push(p.url);
        } else if (evaluateCsp(policy).issues.some((i) => i.severity === 'high')) {
            lacking.weakCsp.push(p.url);
        }
        if (ctx.page.protocol === 'https:' && !p.headers['strict-transport-security']) { lacking.hsts.push(p.url); }
        // Only the response header counts: browsers ignore frame-ancestors in a meta tag.
        const ancestors = p.headers['content-security-policy'] ? evaluateCsp(p.headers['content-security-policy']).frameAncestors : null;
        const framable = ancestors ? ancestors.some((v) => v === '*' || v === 'https:' || v === 'http:') : !/^\s*(deny|sameorigin)\s*$/i.test(p.headers['x-frame-options'] || '');
        if (framable) { lacking.framing.push(p.url); }
    }
    const issues = [];
    const sample = (list) => list.slice(0, 3).map((u) => new URL(u).pathname).join(', ') + (list.length > 3 ? ', ...' : '');
    const of = ' of ' + pages.length + ' crawled pages';
    if (lacking.csp.length) { issues.push({ severity: 'medium', text: lacking.csp.length + of + ' have no Content-Security-Policy: ' + sample(lacking.csp), action: 'Set security headers once, at the web server, CDN or framework middleware, so every response gets them. Error pages and legacy sections are the usual gaps.' }); }
    if (lacking.weakCsp.length) { issues.push({ severity: 'low', text: lacking.weakCsp.length + of + ' have a CSP that can be bypassed: ' + sample(lacking.weakCsp), action: 'Apply the same strict policy to every page.' }); }
    if (lacking.framing.length) { issues.push({ severity: 'medium', text: lacking.framing.length + of + ' can be framed by any site: ' + sample(lacking.framing), action: "Send frame-ancestors 'none' (or X-Frame-Options: DENY) on every response." }); }
    if (lacking.hsts.length) { issues.push({ severity: 'low', text: lacking.hsts.length + of + ' lack HSTS: ' + sample(lacking.hsts), action: 'Send Strict-Transport-Security on every HTTPS response.' }); }
    const worstShare = Math.max(lacking.csp.length, lacking.framing.length, lacking.hsts.length) / pages.length;
    return fromIssues(issues, 'Security headers are consistent across ' + plural(pages.length, 'crawled page') + '.', {
        data: { pages: pages.length, queued },
        score: issues.length ? Math.max(0, 1 - worstShare) * 0.8 : 1
    });
}

async function crawlContent(ctx) {
    const { pages } = await crawl(ctx);
    if (!pages.length) { return info('No other pages were found to crawl from this page.'); }
    const startHosts = new Set((ctx.page.scripts || []).map((s) => s.host).filter(Boolean));
    const issues = [];
    const newHosts = new Map();
    let sensitiveForms = 0;
    for (const p of pages) {
        const path = new URL(p.url).pathname;
        for (const s of p.snap.scripts) {
            if (s.host && s.thirdParty && !startHosts.has(s.host) && !newHosts.has(s.host)) { newHosts.set(s.host, path); }
            const scored = analyzeScript(s);
            if (scored.points >= SUSPICIOUS_AT) {
                issues.push({ severity: scored.points >= MALICIOUS_AT ? 'critical' : 'medium', text: path + ': ' + (s.inline ? 'inline script' : truncate(s.src, 70)) + ' - ' + scored.signals[0].label, action: 'Review the flagged scripts on the listed pages, and remove any you cannot account for.' });
            }
        }
        for (const f of p.snap.forms) {
            if (f.password || f.card) { sensitiveForms++; }
            if (f.insecure) { issues.push({ severity: f.password || f.card ? 'critical' : 'medium', text: path + ': a form posts over plain HTTP to ' + truncate(f.action, 60), action: 'Post every form to an https:// address.' }); }
            if (f.crossSite && (f.password || f.card)) { issues.push({ severity: 'medium', text: path + ': a login or payment form posts to ' + f.actionHost, action: 'Confirm each cross-site form target is your own login or payment provider.' }); }
        }
        const active = p.snap.mixed.filter((m) => m.active);
        if (active.length) { issues.push({ severity: 'high', text: path + ': ' + plural(active.length, 'script, stylesheet or frame') + ' loaded over plain HTTP', action: 'Change every http:// resource address to https://.' }); }
        const serious = p.secrets.filter((s) => s.severity === 'critical' || s.severity === 'high');
        if (serious.length) { issues.push({ severity: serious.some((s) => s.severity === 'critical') ? 'critical' : 'high', text: path + ': ' + serious[0].kind + ' in the page source (' + serious[0].masked + ')', action: 'Revoke and reissue every key found in page source, then move the calls that need it to the server.' }); }
    }
    const evidence = newHosts.size ? ['Third-party script hosts seen only on inner pages: ' + Array.from(newHosts, ([h, where]) => h + ' (' + where + ')').slice(0, 10).join(', ')] : [];
    return fromIssues(issues, plural(pages.length, 'page') + ' crawled, ' + plural(sensitiveForms, 'login or payment form') + ' found. No insecure forms, mixed content, leaked keys or flagged scripts.', {
        max: 15,
        evidence,
        data: { pages: pages.map((p) => p.url.split('?')[0]), newHosts: Array.from(newHosts.keys()) }
    });
}

/* Watches what the page does for a while: who it talks to and what gets injected. */
async function runtime(ctx) {
    const seconds = ctx.options.monitorSeconds;
    ctx.progress('Watching the page for ' + seconds + ' s. Use the site normally: open menus, type in forms, add to cart.');
    const seen = await ctx.monitor(seconds * 1000, ctx.signal, (left) => ctx.progress(left + ' s left. Keep using the page.'));
    const origin = ctx.target.origin;
    const known = new Set((ctx.page.resources || []).map((r) => r.host).concat((ctx.page.scripts || []).map((s) => s.host)).filter(Boolean).map(siteOf));
    const issues = [];
    const firstParty = siteOf(ctx.target.host);

    const contacted = unique(seen.requests.map((r) => hostOfUrl(r.url, origin)).filter(Boolean));
    const fresh = contacted.filter((h) => siteOf(h) !== firstParty && !known.has(siteOf(h)));
    for (const host of contacted) {
        const ioc = iocMatch(host);
        if (ioc) { issues.push({ severity: 'critical', text: 'The page contacted ' + host + ', a domain published as an indicator of compromise.', action: 'Find the script that contacts this host and remove it. Treat the site as compromised until you know how it got there.' }); }
    }
    // One request after a key press can be coincidence. A request after several key presses is a pattern.
    for (const leak of seen.sensitive.filter((l) => l.count >= 2)) {
        // Timing only. It can be an analytics heartbeat, so it is a warning to look into and never a failure.
        issues.push({ severity: 'medium', text: leak.count + ' times, within a second of typing in a ' + leak.field + ' field, the page sent a request to ' + leak.host + '. This is a timing match, so it may be a coincidence.', action: 'Check why ' + leak.host + ' is contacted while visitors type passwords or card numbers. Session-recording and analytics tags must be configured to ignore these fields, and nothing else should be listening.' });
    }
    for (const s of seen.scripts) {
        const scored = analyzeScript(s);
        if (scored.points >= SUSPICIOUS_AT) {
            issues.push({ severity: scored.points >= MALICIOUS_AT ? 'critical' : 'medium', text: 'A script added after load was flagged: ' + (s.inline ? 'inline' : truncate(s.src, 70)) + ' - ' + scored.signals[0].label, action: 'Review scripts that are injected after the page loads. This is how tag managers and compromised tags deliver second stages.' });
        }
    }
    for (const f of seen.frames.filter((x) => x.thirdParty && (x.offscreen || x.hidden))) {
        issues.push({ severity: 'high', text: 'A hidden third-party frame was added while the page ran: ' + truncate(f.src, 80), action: 'Find the script that adds the hidden frame. Hidden frames to other sites are used for affiliate and click fraud.' });
    }
    if (seen.navigations.length) {
        issues.push({ severity: 'medium', text: 'A script opened or redirected to another site: ' + truncate(seen.navigations[0], 80), action: 'Check that every script-driven redirect or pop-up is one you intended.' });
    }
    const evidence = [
        'Watched for ' + Math.round(seen.durationMs / 1000) + ' s: ' + plural(seen.requests.length, 'request') + ' to ' + plural(contacted.length, 'host') + ', ' + plural(seen.scripts.length, 'script') + ' and ' + plural(seen.frames.length, 'frame') + ' added, ' + plural(seen.violations.length, 'CSP violation') + '.'
    ];
    if (fresh.length) { evidence.push('Hosts contacted only after load: ' + fresh.slice(0, 12).join(', ')); }
    for (const v of seen.violations.slice(0, 5)) { evidence.push('CSP blocked ' + v.directive + ': ' + truncate(v.blocked, 80)); }
    const data = { requests: seen.requests.length, hosts: contacted, newHosts: fresh, addedScripts: seen.scripts.map((s) => s.src || '(inline)'), violations: seen.violations.length };
    if (!issues.length) {
        const out = pass('Nothing hostile seen while the page ran for ' + Math.round(seen.durationMs / 1000) + ' s.', { evidence, data });
        if (fresh.length) { out.actions = ['Add the hosts contacted after load to your script inventory, or remove the tags that call them.']; }
        return out;
    }
    const order = ['critical', 'high', 'medium', 'low'];
    const worst = order.find((sev) => issues.some((i) => i.severity === sev));
    const built = fromIssues(issues, '', { max: 12, evidence, data, summary: plural(issues.length, 'runtime finding') + ' while watching the page.' });
    return worst === 'medium' ? { ...built, status: 'warn' } : fail(worst, built.summary, built);
}

export const deepChecks = [
    { id: 'headers.crawl', category: 'headers', title: 'Header consistency across pages', weight: 4, needs: ['page', 'crawl'], timeout: 1800000, long: true, run: crawlHeaders },
    { id: 'content.crawl', category: 'content', title: 'Forms, scripts and secrets across pages', weight: 4, needs: ['page', 'crawl'], timeout: 1800000, long: true, run: crawlContent },
    { id: 'runtime.monitor', category: 'runtime', title: 'Runtime monitor', weight: 5, needs: ['page', 'runtime'], timeout: 1800000, long: true, solo: true, run: runtime }
];
