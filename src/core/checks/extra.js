// Checks added after the first release: service workers, domain registration,
// BIMI and DANE, CMS-specific exposure, and trackers that load before consent.

import { pass, warn, info, fromIssues } from '../result.js';
import { plural, sleep, siteOf, truncate, unique } from '../util.js';
import { zoneApex } from './dns.js';

async function serviceWorkers(ctx) {
    const list = ctx.page.serviceWorkers || [];
    const caches = ctx.page.cacheNames || 0;
    if (!list.length) { return info('No service worker is registered for this site in this browser.' + (caches ? ' ' + plural(caches, 'cache') + ' in Cache Storage.' : '')); }
    return info(plural(list.length, 'service worker is', 'service workers are') + ' registered. A service worker sits between the page and the network and keeps running after the page that installed it is gone.', {
        evidence: list.slice(0, 8).map((w) => 'scope ' + truncate(w.scope, 70) + '  script ' + truncate(w.script, 70)),
        actions: [
            'Check that each script listed is one you deployed.',
            'After cleaning up a compromised site, also unregister its service workers (DevTools, Application, Service workers) or ship an empty one, or visitors keep running the old code.',
            'Serve service worker files with a short cache lifetime so a fix reaches visitors quickly.'
        ],
        data: { workers: list, caches }
    });
}

async function registration(ctx) {
    const apex = await zoneApex(ctx);
    let data;
    try {
        data = await ctx.net.json('https://rdap.org/domain/' + encodeURIComponent(apex), { credentials: 'omit', referrerPolicy: 'no-referrer' }, 20000);
    } catch (e) {
        return info('The registry record for ' + apex + ' could not be read from the browser. Some registries do not allow it.');
    }
    const event = (name) => ((data.events || []).find((e) => e.eventAction === name) || {}).eventDate;
    const expires = event('expiration');
    // Registries write the same status as "client transfer prohibited" or "clientTransferProhibited".
    const status = (data.status || []).map((s) => String(s).toLowerCase());
    const locked = status.some((s) => /transferprohibited/.test(s.replace(/[\s_-]/g, '')));
    const evidence = ['Status: ' + (status.join(', ') || 'none listed')];
    const issues = [];
    let until = '';
    if (expires && !Number.isNaN(new Date(expires).getTime())) {
        const days = Math.floor((new Date(expires).getTime() - Date.now()) / 86400000);
        until = String(expires).slice(0, 10);
        evidence.unshift(days < 0 ? 'Registration expired on ' + until : 'Registration expires ' + until + ' (' + plural(days, 'day') + ')');
        if (days < 0) {
            issues.push({ severity: 'high', text: 'The domain registration expired on ' + until + '. The site and its email stop working, and after a grace period anyone can register the name.', action: 'Renew the domain today and turn on automatic renewal.' });
        } else if (days < 7) {
            issues.push({ severity: 'high', text: 'The domain registration expires in ' + plural(days, 'day') + '. An expired domain takes the site and its email offline, and anyone can then register it.', action: 'Renew the domain today and turn on automatic renewal.' });
        } else if (days < 30) {
            issues.push({ severity: 'medium', text: 'The domain registration expires in ' + days + ' days.', action: 'Renew the domain and turn on automatic renewal, with a payment card that will still be valid.' });
        }
    }
    if (status.length && !locked) {
        issues.push({ severity: 'low', text: 'The domain has no transfer lock, so a stolen registrar login is enough to move it to another registrar.', action: 'Turn on the transfer lock (registrar lock) at your registrar, and use two-factor sign-in on that account.' });
    }
    if (!issues.length && !until && !status.length) { return info('The registry record for ' + apex + ' lists neither an expiry date nor a status.'); }
    const ok = (until ? 'The domain registration is current until ' + until : 'The registry lists no expiry date for the domain') + (locked ? ' and locked against transfer.' : '. The registry lists no status, so the transfer lock could not be confirmed.');
    return fromIssues(issues, ok, { evidence, data: { expires: expires || null, status } });
}

async function bimiDane(ctx) {
    const apex = await zoneApex(ctx);
    const [bimi, tlsa] = await Promise.all([
        ctx.net.txt('default._bimi.' + apex).catch(() => []),
        ctx.net.doh('_443._tcp.' + ctx.target.host, 'TLSA').then((r) => r.answers.filter((a) => a.type === 52)).catch(() => [])
    ]);
    const hasBimi = bimi.some((t) => /^v=BIMI1/i.test(t));
    return info((hasBimi ? 'BIMI is published, so mail clients that support it show your logo next to authenticated mail.' : 'No BIMI record.') + ' ' + (tlsa.length ? plural(tlsa.length, 'DANE (TLSA) record is', 'DANE (TLSA) records are') + ' published for ' + ctx.target.host + '. They only protect visitors when the zone is signed with DNSSEC.' : 'No DANE (TLSA) record for the website.'), {
        evidence: bimi.filter((t) => /^v=BIMI1/i.test(t)).map((t) => 'default._bimi.' + apex + ' TXT ' + truncate(t, 120)).concat(tlsa.slice(0, 4).map((r) => '_443._tcp.' + ctx.target.host + ' TLSA ' + truncate(r.data, 80))),
        actions: hasBimi ? [] : ['Optional. BIMI needs DMARC at p=quarantine or p=reject first. It then shows your logo in Gmail, Apple Mail and Yahoo.']
    });
}

/* Requests one path and returns the start of its body when the status is one the caller expects. */
async function probe(ctx, path, { max = 2048, statuses = [200] } = {}) {
    let text = '';
    try {
        const res = await ctx.net.peek(ctx.target.origin + path, max, { credentials: 'omit', cache: 'no-store' });
        text = statuses.includes(res.status) && !res.redirected ? res.text : '';
    } catch (e) {
        if (ctx.signal && ctx.signal.aborted) { throw e; }
    }
    await sleep(ctx.options.probeDelay, ctx.signal);
    return text;
}

async function cms(ctx) {
    const kind = ctx.page.cms;
    const generator = ctx.page.generator || '';
    if (!kind) { return info('No WordPress, Drupal or Shopify site was recognised, so there is nothing platform-specific to check.'); }
    const name = { wordpress: 'WordPress', drupal: 'Drupal', shopify: 'Shopify' }[kind];
    const issues = [];
    if (/\d+\.\d+/.test(generator)) {
        issues.push({ severity: 'low', text: 'The page announces its software and version: "' + truncate(generator, 60) + '".', action: 'Remove the generator meta tag. It tells an attacker which known vulnerabilities to try.' });
    }
    const active = ctx.caps.has('active');
    if (active && kind === 'wordpress') {
        const users = await probe(ctx, '/wp-json/wp/v2/users', { max: 4096 });
        if (/^\s*\[\s*\{/.test(users) && /"slug"\s*:/.test(users)) {
            const count = (users.match(/"slug"\s*:/g) || []).length;
            issues.push({ severity: 'medium', text: 'The WordPress REST API lists user accounts to anyone (at least ' + count + '). Login names are half of what a password-guessing attack needs.', action: 'Block /wp-json/wp/v2/users for visitors who are not logged in, with a security plugin or a rest_endpoints filter.' });
        }
        // WordPress answers a GET with 405 and this sentence. Some hosts turn that into a 200.
        if (/XML-RPC server accepts POST requests only/i.test(await probe(ctx, '/xmlrpc.php', { statuses: [405, 200] }))) {
            issues.push({ severity: 'low', text: 'xmlrpc.php is enabled. It allows many password guesses in one request and is rarely needed.', action: 'Disable XML-RPC unless you use the mobile app or Jetpack, or block /xmlrpc.php at the web server.' });
        }
        // The title of the real file, so a catch-all page that merely mentions WordPress does not match.
        if (/<title>\s*WordPress\s*(&#8250;|&rsaquo;|\u203a)\s*ReadMe/i.test(await probe(ctx, '/readme.html'))) {
            issues.push({ severity: 'low', text: '/readme.html from the WordPress package is public.', action: 'Delete readme.html and license.txt from the web root, or block them.' });
        }
    }
    if (active && kind === 'drupal') {
        for (const path of ['/core/CHANGELOG.txt', '/CHANGELOG.txt', '/core/install.php']) {
            const body = await probe(ctx, path);
            if (path.endsWith('.txt') ? /Drupal \d+\.\d+/.test(body) : /Drupal already installed/i.test(body)) {
                issues.push({ severity: 'low', text: path + ' is public and reveals the Drupal version or install state.', action: 'Block the CHANGELOG, INSTALL and install.php files in the web server configuration.' });
            }
        }
    }
    const note = active || kind === 'shopify' ? [] : ['Platform-specific paths were not requested. Tick the permission box and run a standard scan to check them.'];
    // Nothing was requested, so there is nothing to pass. Shopify has no paths of its own to check.
    if (!issues.length && (!active || kind === 'shopify')) {
        return info(name + ' was recognised. ' + (kind === 'shopify' ? 'Shopify hosts the platform, so there are no platform paths to check.' : 'Its platform-specific paths were not checked.'), { evidence: note, data: { cms: kind, generator, probed: false } });
    }
    return fromIssues(issues, name + ' was recognised and no platform-specific exposure was found.', { evidence: note, data: { cms: kind, generator, probed: active } });
}

// Hosts that exist to measure or advertise. Loading them before a visitor has
// agreed is what consent rules in the EU and UK forbid.
const TRACKERS = ['google-analytics.com', 'doubleclick.net', 'googlesyndication.com', 'googleadservices.com', 'facebook.net', 'facebook.com', 'hotjar.com', 'clarity.ms', 'tiktok.com', 'licdn.com', 'criteo.com', 'criteo.net', 'taboola.com', 'outbrain.com', 'bing.com', 'ads-twitter.com', 'segment.com', 'segment.io', 'mixpanel.com', 'amplitude.com', 'hubspot.com', 'hs-analytics.net', 'fullstory.com', 'mouseflow.com', 'yandex.ru', 'pinterest.com', 'snapchat.com', 'sc-static.net', 'adnxs.com', 'quantserve.com', 'scorecardresearch.com'];

async function consent(ctx) {
    const hosts = unique((ctx.page.resources || []).map((r) => r.host).filter(Boolean));
    const found = unique(hosts.filter((h) => TRACKERS.includes(siteOf(h)) && siteOf(h) !== siteOf(ctx.target.host)).map(siteOf));
    const state = ctx.page.consent || { cmp: null, decided: false };
    if (!found.length) { return pass('No advertising or analytics trackers were loaded on this page.' + (state.cmp ? ' Consent tool: ' + state.cmp + '.' : '')); }
    const evidence = ['Tracker hosts contacted: ' + found.join(', '), 'Consent tool: ' + (state.cmp || 'none recognised')];
    const refs = ['https://ico.org.uk/for-organisations/direct-marketing-and-privacy-and-electronic-communications/guide-to-pecr/cookies-and-similar-technologies/'];
    if (state.decided) {
        return info('Trackers are loaded, and this browser already holds a consent choice for the site, so this scan cannot tell what loads before consent.', {
            evidence,
            actions: ['Open the site in a private window and run the scan again before touching the consent banner.']
        });
    }
    if (state.cmp) {
        return warn('medium', plural(found.length, 'tracker was', 'trackers were') + ' loaded before any consent choice was made, although the site has a consent tool.', {
            evidence,
            actions: [
                'Set each tag to wait for consent: in a tag manager, use the consent trigger or consent mode with analytics and ad storage denied by default.',
                'Tags placed straight in the page template do not obey the consent tool. Move them into the tag manager or load them from the consent callback.',
                'Check again in a private window.'
            ],
            refs
        });
    }
    return warn('low', plural(found.length, 'tracker loads', 'trackers load') + ' and no consent tool was recognised. Visitors in the EU and the UK must be asked first.', {
        evidence,
        actions: ['If you have visitors in the EU or UK, add a consent tool and make the tags wait for it.', 'Remove trackers nobody uses any more. Each one can read everything on the page.'],
        refs
    });
}

export const extraChecks = [
    { id: 'content.consent', category: 'content', title: 'Trackers before consent', weight: 2, needs: ['page'], run: consent },
    { id: 'exposure.cms', category: 'exposure', title: 'WordPress, Drupal and Shopify', weight: 3, needs: ['page'], timeout: 60000, run: cms },
    { id: 'dns.registration', category: 'dns', title: 'Domain registration', weight: 2, needs: ['dns', 'external'], run: registration },
    { id: 'runtime.serviceworkers', category: 'runtime', title: 'Service workers', weight: 0, needs: ['page'], run: serviceWorkers },
    { id: 'email.bimi', category: 'email', title: 'BIMI and DANE', weight: 0, needs: ['dns'], run: bimiDane }
];
