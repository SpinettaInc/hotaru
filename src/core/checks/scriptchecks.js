// Script and supply-chain checks: what runs on the page, where it comes from,
// whether it changed, and whether any of it looks hostile.

import { pass, warn, fail, info } from '../result.js';
import { plural, truncate, unique, siteOf, redactUrlSecrets, isIp } from '../util.js';
import { analyzeScript, SUSPICIOUS_AT, MALICIOUS_AT, OFFLINE_ADVISORIES, libsFromUrl, libsFromRetire, advisoriesFromRetire, vulnerableLibs, findSinks, iocMatch } from '../scripts.js';

const RETIRE_URL = 'https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-v4.json';
const REF_SRI = 'https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity';
const REF_PCI = 'https://www.pcisecuritystandards.org/document_library/';

const scriptsOf = (ctx) => (ctx.page.scripts || []).filter((s) => !s.self);
const nameOf = (s) => (s.inline ? 'inline script #' + s.index : truncate(s.src, 110));

async function inventory(ctx) {
    const scripts = scriptsOf(ctx);
    const external = scripts.filter((s) => !s.inline);
    const third = external.filter((s) => s.thirdParty);
    const hosts = unique(third.map((s) => s.host));
    const sites = unique(hosts.map(siteOf));
    const rows = scripts.map((s) => ({
        source: s.inline ? '(inline #' + s.index + ')' : s.src,
        host: s.host || '',
        party: s.inline ? 'inline' : (s.thirdParty ? 'third' : 'first'),
        integrity: Boolean(s.integrity),
        dynamic: Boolean(s.dynamic),
        size: s.size || 0,
        sha256: s.sha256 || ''
    }));
    return info(plural(scripts.length, 'script') + ' on the page: ' + (external.length - third.length) + ' first-party, ' + third.length + ' third-party from ' + plural(sites.length, 'company', 'companies') + ', ' + scripts.filter((s) => s.inline).length + ' inline.', {
        evidence: sites.slice(0, 20).concat(ctx.page.extensionScripts ? [plural(ctx.page.extensionScripts, 'browser-extension script was', 'browser-extension scripts were') + ' left out. Scan in a private window to keep extensions off the page.'] : []),
        actions: [
            'Keep this list as your script inventory, with a written reason for each entry. PCI DSS 6.4.3 requires this for payment pages.',
            'Remove tags nobody can justify. Each third-party script can read everything on the page.',
            'Run the scan again after releases and marketing changes and compare with the previous report.'
        ],
        refs: [REF_PCI],
        data: { scripts: rows, thirdPartyHosts: hosts }
    });
}

async function sri(ctx) {
    const scripts = scriptsOf(ctx).filter((s) => !s.inline && s.thirdParty);
    const styles = (ctx.page.styles || []).filter((s) => s.thirdParty);
    const missing = scripts.filter((s) => !s.integrity).concat(styles.filter((s) => !s.integrity));
    const total = scripts.length + styles.length;
    if (!total) { return pass('No third-party scripts or stylesheets, so there is nothing to pin.'); }
    if (!missing.length) { return pass(total === 1 ? 'The one third-party file is pinned with Subresource Integrity.' : 'All ' + total + ' third-party scripts and stylesheets are pinned with Subresource Integrity.'); }
    // Versioned CDN files can be pinned. Tag managers and analytics change on purpose and cannot.
    const pinnable = missing.filter((s) => /\d+\.\d+\.\d+|@\d|\/libs?\//.test(s.src || s.href || ''));
    return warn(pinnable.length ? 'medium' : 'low', plural(missing.length, 'third-party file is', 'third-party files are') + ' loaded without an integrity hash. If the host is compromised, the changed file runs on your site.', {
        evidence: missing.slice(0, 10).map((s) => truncate(s.src || s.href, 110)),
        actions: [
            pinnable.length ? plural(pinnable.length, 'of these is a versioned library file', 'of these are versioned library files') + '. Add integrity="sha384-..." and crossorigin="anonymous" to each, or host the file yourself.' : 'Host fixed library files yourself, or add integrity="sha384-..." and crossorigin="anonymous".',
            'Scripts that change by design (tag managers, analytics) cannot be pinned. Limit them with a strict CSP and keep them off login and payment pages.',
            'Generate the hash with: openssl dgst -sha384 -binary file.js | openssl base64 -A'
        ],
        refs: [REF_SRI],
        score: Math.max(0, 1 - missing.length / total) * 0.5 + (pinnable.length ? 0 : 0.25)
    });
}

async function behaviour(ctx) {
    const scripts = scriptsOf(ctx);
    const flagged = [];
    let unread = 0;
    let n = 0;
    for (const s of scripts) {
        if (!s.inline && !s.text) { unread++; }
        const result = analyzeScript(s);
        if (result.points >= SUSPICIOUS_AT) { flagged.push({ script: s, ...result }); }
        // Regular expressions over large bundles are slow. Yield so the page stays usable.
        if (++n % 5 === 0) {
            ctx.progress('Analysed ' + n + ' of ' + scripts.length + ' scripts');
            await new Promise((resolve) => setTimeout(resolve, 0));
        }
    }
    const note = unread ? [plural(unread, 'external script') + ' could not be read. The host names were still checked.'] : [];
    if (!flagged.length) {
        return pass('No known-bad domains or hostile code patterns in ' + plural(scripts.length, 'script') + '.', { evidence: note });
    }
    flagged.sort((a, b) => b.points - a.points);
    const evidence = [];
    for (const f of flagged.slice(0, 8)) {
        evidence.push(nameOf(f.script) + ' (risk ' + f.points + ')');
        for (const sig of f.signals) { evidence.push('  - ' + sig.label); }
    }
    const actions = [
        'Open each flagged script and read it. Work out who added it: your code, your tag manager, a plugin or theme, or nobody you know.',
        'If you cannot account for a script, remove it, then change admin and tag-manager passwords and review recent template edits.',
        'Tag managers are a common delivery path. Review every tag in the container and who can publish.',
        'Enforce a Content-Security-Policy so scripts from unlisted hosts cannot run or send data out.',
        'These scripts often act only for some visitors (mobile, paid traffic, certain hours), so a clean second scan does not clear them.'
    ];
    const worst = flagged[0].points;
    const data = { flagged: flagged.map((f) => ({ source: nameOf(f.script), points: f.points, signals: f.signals.map((s) => s.label) })) };
    const refs = ['https://blog.cloudflare.com/client-side-security-finds-4-malicious-campaigns/'];
    if (worst >= MALICIOUS_AT) {
        const critical = flagged.some((f) => f.signals.some((s) => s.id === 'ioc-host' || s.id === 'miner'));
        return fail(critical ? 'critical' : 'high', plural(flagged.length, 'script matches', 'scripts match') + ' patterns seen in malicious campaigns. Review immediately.', { evidence: evidence.concat(note), actions, refs, data });
    }
    return warn('medium', plural(flagged.length, 'script shows', 'scripts show') + ' unusual patterns such as heavy obfuscation or hidden behaviour. Read the code.', { evidence: evidence.concat(note), actions, refs, data });
}

async function libraries(ctx) {
    const scripts = scriptsOf(ctx);
    let advisories = OFFLINE_ADVISORIES;
    let libs = (ctx.page.libs || []).slice();
    let source = 'built-in list of ' + OFFLINE_ADVISORIES.length + ' well-known advisories';
    let repo = null;
    if (ctx.caps.has('external')) {
        try {
            repo = await ctx.memo('retire', () => ctx.net.json(RETIRE_URL, { credentials: 'omit', referrerPolicy: 'no-referrer' }, 30000));
            advisories = advisoriesFromRetire(repo).concat(OFFLINE_ADVISORIES.filter((a) => a.id === 'end-of-life'));
            source = 'retire.js database';
        } catch (e) { /* fall back to the built-in list */ }
    }
    for (const s of scripts) {
        if (s.inline) { continue; }
        libs = libs.concat(libsFromUrl(s.src));
        if (repo) { libs = libs.concat(libsFromRetire(repo, s.src, s.text ? s.text.slice(0, 2000) : '')); }
    }
    const names = unique(libs.map((l) => l.name + ' ' + l.version));
    const hits = vulnerableLibs(libs, advisories);
    if (!hits.length) {
        return pass(names.length ? plural(names.length, 'library version') + ' identified, none with a known vulnerability (' + source + ').' : 'No known JavaScript libraries were identified by name or version.', { evidence: names.slice(0, 20), data: { libs: names } });
    }
    const order = ['critical', 'high', 'medium', 'low'];
    const worst = order.find((sev) => hits.some((h) => h.advisories.some((a) => a.severity === sev))) || 'medium';
    const evidence = [];
    for (const h of hits) {
        const ids = unique(h.advisories.map((a) => a.id)).slice(0, 4).join(', ');
        const top = h.advisories.slice().sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity))[0];
        evidence.push(h.name + ' ' + h.version + ': ' + top.summary + ' (' + ids + (h.advisories.length > 4 ? ', and more' : '') + ')');
    }
    const result = { evidence, actions: [
        'Upgrade each library listed to its current release and test the pages that use it.',
        'If a library is end-of-life, plan its replacement. No fixes will come.',
        'Track front-end dependencies with a tool that alerts on new advisories (npm audit, Dependabot, Renovate).'
    ], refs: ['https://retirejs.github.io/retire.js/'], data: { libs: names, vulnerable: hits.map((h) => h.name + ' ' + h.version), source } };
    return worst === 'critical' || worst === 'high'
        ? fail(worst, plural(hits.length, 'JavaScript library has', 'JavaScript libraries have') + ' known vulnerabilities.', result)
        : warn(worst, plural(hits.length, 'JavaScript library has', 'JavaScript libraries have') + ' known vulnerabilities.', result);
}

async function sinks(ctx) {
    const found = [];
    for (const s of scriptsOf(ctx)) {
        if (s.thirdParty || !s.text) { continue; }
        for (const hit of findSinks(s.text)) { found.push({ ...hit, where: nameOf(s) }); }
    }
    if (!found.length) { return pass('No risky URL-to-page patterns found in first-party scripts.'); }
    const order = ['high', 'medium', 'low'];
    const worst = order.find((sev) => found.some((f) => f.severity === sev));
    return warn(worst, plural(found.length, 'place') + ' in first-party code where data from the URL or from another window may reach a dangerous function. Check each one in the code: they are leads, not confirmed bugs.', {
        evidence: found.slice(0, 10).map((f) => f.label + ': ' + f.where),
        actions: [
            'Use textContent instead of innerHTML when inserting text. Where HTML is needed, pass it through DOMPurify.',
            'In message event handlers, compare event.origin with the origins you expect before using event.data.',
            'Check redirect targets against an allow-list of paths or hosts.',
            "Add require-trusted-types-for 'script' to your CSP so the browser refuses unsafe writes."
        ],
        refs: ['https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html'],
        score: worst === 'high' ? 0.25 : 0.6
    });
}

async function deadHosts(ctx) {
    const hosts = unique(scriptsOf(ctx).filter((s) => !s.inline && s.thirdParty).map((s) => s.host)
        .concat((ctx.page.iframes || []).filter((f) => f.thirdParty).map((f) => f.host))
        .concat((ctx.page.styles || []).filter((f) => f.thirdParty).map((f) => f.host))).filter(Boolean);
    if (!hosts.length) { return pass('The page loads no third-party scripts, styles or frames.'); }
    const dead = [];
    const listed = hosts.filter((h) => iocMatch(h));
    await Promise.all(hosts.slice(0, 80).map(async (host) => {
        // An IP address is not a name that can expire.
        if (isIp(host)) { return; }
        try {
            const res = await ctx.net.doh(host, 'A');
            if (res.status === 3) { dead.push(host); }
        } catch (e) {
            // Unknown, leave it out. A cancelled scan stops the check.
            if (ctx.signal && ctx.signal.aborted) { throw e; }
        }
    }));
    if (listed.length) {
        return fail('critical', 'The page loads content from ' + plural(listed.length, 'domain') + ' on a published list of compromised or malicious hosts.', {
            evidence: listed,
            actions: ['Remove every reference to these hosts now.', 'If you used the service legitimately (for example polyfill.io), switch to a trusted source or self-host the file.', 'Look for other changes made at the same time.']
        });
    }
    if (dead.length) {
        return fail('high', plural(dead.length, 'third-party host') + ' referenced by the page no longer exists in DNS. Whoever registers the domain next decides what your visitors run.', {
            evidence: dead,
            actions: ['Remove the tags that load from these hosts.', 'If you still need the code, host a reviewed copy yourself.']
        });
    }
    return pass(hosts.length === 1 ? 'The one third-party host the page uses resolves and is not on the built-in list of compromised domains.' : 'All ' + hosts.length + ' third-party hosts the page uses resolve and none is on the built-in list of compromised domains.');
}

/* Compares this scan with the one stored in this browser last time. */
async function drift(ctx) {
    const scripts = scriptsOf(ctx).filter((s) => !s.inline);
    const now = {
        when: new Date().toISOString(),
        scripts: Object.fromEntries(scripts.map((s) => [redactUrlSecrets(s.src.split('#')[0]), s.sha256 || ''])),
        // A nonce changes on every response, so it is masked before comparing.
        // null when the page's own headers could not be read this time. That is not the same as headers being removed.
        headers: !ctx.page.headers ? null : Object.fromEntries(['content-security-policy', 'strict-transport-security', 'x-frame-options', 'referrer-policy', 'permissions-policy'].map((h) => [h, String((ctx.page.headers && ctx.page.headers[h]) || '').replace(/'nonce-[^']+'/g, "'nonce-*'")]))
    };
    const before = ctx.baseline;
    const readable = Boolean(now.headers);
    // Keep the last header values that were read, so the next scan still has something to compare with.
    if (!readable) { now.headers = before && before.headers ? before.headers : null; }
    if (ctx.saveBaseline) { ctx.saveBaseline(now); }
    if (!before || !before.scripts) {
        return info('First scan of this page in this browser. The script list and header values were saved here, on your device, to compare against next time.', { data: { baseline: now } });
    }
    const added = Object.keys(now.scripts).filter((src) => !(src in before.scripts));
    const removed = Object.keys(before.scripts).filter((src) => !(src in now.scripts));
    const changed = Object.keys(now.scripts).filter((src) => src in before.scripts && now.scripts[src] && before.scripts[src] && now.scripts[src] !== before.scripts[src]);
    const headers = readable ? Object.keys(now.headers).filter((h) => before.headers && h in before.headers && before.headers[h] !== now.headers[h]) : [];
    const total = added.length + removed.length + changed.length + headers.length;
    const since = ' since the scan of ' + String(before.when).slice(0, 10);
    const compared = readable && Boolean(before.headers);
    if (!total) { return pass('No scripts were added, removed or changed' + (compared ? ' and the security headers are the same' : '') + since + '.' + (compared ? '' : ' The headers could not be compared.')); }
    const evidence = []
        .concat(added.map((s) => 'New script: ' + truncate(s, 100)))
        .concat(changed.map((s) => 'Content changed: ' + truncate(s, 100)))
        .concat(removed.map((s) => 'Removed script: ' + truncate(s, 100)))
        .concat(headers.map((h) => 'Header changed: ' + h + (now.headers[h] ? '' : ' (now missing)')));
    const lostHeader = headers.some((h) => !now.headers[h]);
    return warn(lostHeader ? 'medium' : 'low', plural(total, 'change') + since + '. Scripts: ' + added.length + ' new, ' + changed.length + ' changed, ' + removed.length + ' removed. ' + (compared ? 'Headers: ' + headers.length + ' changed.' : readable ? 'The headers could not be compared.' : 'The headers could not be read this time.'), {
        evidence: evidence.slice(0, 20),
        actions: ['Match each change to a release or a marketing request you know about.', 'Investigate anything nobody asked for. Unexpected script changes are how skimmers arrive.', 'PCI DSS 11.6.1 asks for this comparison at least weekly on payment pages.'],
        refs: [REF_PCI],
        score: lostHeader ? 0.4 : 0.8
    });
}

export const scriptChecks = [
    { id: 'scripts.inventory', category: 'scripts', title: 'Script inventory', weight: 0, needs: ['page'], run: inventory },
    { id: 'scripts.behaviour', category: 'scripts', title: 'Malicious and suspicious scripts', weight: 8, needs: ['page'], timeout: 120000, run: behaviour },
    { id: 'scripts.hosts', category: 'scripts', title: 'Third-party hosts', weight: 5, needs: ['page', 'dns'], timeout: 60000, run: deadHosts },
    { id: 'scripts.libraries', category: 'scripts', title: 'Libraries with known vulnerabilities', weight: 5, needs: ['page'], timeout: 60000, run: libraries },
    { id: 'scripts.sri', category: 'scripts', title: 'Subresource Integrity', weight: 3, needs: ['page'], run: sri },
    { id: 'scripts.sinks', category: 'scripts', title: 'Risky code patterns', weight: 2, needs: ['page'], run: sinks },
    { id: 'scripts.drift', category: 'scripts', title: 'Changes since the last scan', weight: 2, needs: ['page'], run: drift }
];
