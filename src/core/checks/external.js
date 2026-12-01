// Checks answered by free public services that allow cross-origin requests.
// The browser calls them directly. Only the host name being scanned is sent.

import { pass, warn, fail, info } from '../result.js';
import { plural, unique, cleanHost } from '../util.js';
import { zoneApex } from './dns.js';

const OBSERVATORY = 'https://observatory-api.mdn.mozilla.net/api/v2/scan?host=';
const CERTSPOTTER = 'https://api.certspotter.com/v1/issuances?include_subdomains=true&expand=dns_names&expand=issuer&domain=';

export const EXTERNAL_SERVICES = [
    { name: 'Mozilla HTTP Observatory', host: 'observatory-api.mdn.mozilla.net', sends: 'the host name', why: 'header grades when scanning from outside' },
    { name: 'Cert Spotter (SSLMate)', host: 'api.certspotter.com', sends: 'the domain name', why: 'certificate history and subdomain names' },
    { name: 'RDAP', host: 'rdap.org', sends: 'the domain name', why: 'registration expiry date and transfer lock. rdap.org passes the question on to the registry of the domain' },
    { name: 'retire.js database (GitHub)', host: 'raw.githubusercontent.com', sends: 'nothing about the site', why: 'the list of vulnerable JavaScript library versions' }
];

/* Certificates logged for the domain, from Certificate Transparency. */
export async function loadCertificates(ctx) {
    const apex = await zoneApex(ctx);
    const certs = [];
    let after = '';
    for (let page = 0; page < ctx.options.ctPages; page++) {
        ctx.progress('Reading certificate log, page ' + (page + 1));
        const batch = await ctx.net.json(CERTSPOTTER + encodeURIComponent(apex) + (after ? '&after=' + after : ''), { credentials: 'omit', referrerPolicy: 'no-referrer' }, 30000);
        if (!Array.isArray(batch) || !batch.length) { break; }
        certs.push(...batch);
        after = batch[batch.length - 1].id;
        if (batch.length < 100) { break; }
    }
    const names = unique(certs.flatMap((c) => c.dns_names || []).map((n) => cleanHost(n).replace(/^\*\./, '')).filter((n) => n === apex || n.endsWith('.' + apex)));
    return { apex, certs, names };
}

async function certificates(ctx) {
    const { apex, certs, names } = await ctx.memo('ct', () => loadCertificates(ctx));
    if (!certs.length) { return info('No current certificates for ' + apex + ' were found in the Certificate Transparency logs.'); }
    const host = ctx.target.host;
    const covers = (c) => (c.dns_names || []).some((n) => {
        const name = cleanHost(n);
        return name === host || (name.startsWith('*.') && host.endsWith(name.slice(1)) && host.split('.').length === name.split('.').length);
    });
    const now = Date.now();
    const mine = certs.filter((c) => covers(c) && new Date(c.not_after).getTime() > now);
    const issuers = unique(certs.map((c) => (c.issuer && (c.issuer.friendly_name || c.issuer.name)) || 'unknown issuer'));
    const evidence = ['Issuers in use: ' + issuers.join(', '), plural(names.length, 'host name') + ' appear in public certificates: ' + names.slice(0, 12).join(', ') + (names.length > 12 ? ', ...' : '')];
    const data = { issuers, names, certificates: certs.length };
    if (!mine.length) {
        return info('The logs list ' + plural(certs.length, 'certificate') + ' for ' + apex + ', none of them for ' + host + ' itself. New certificates can take a while to appear.', { evidence, data });
    }
    const latest = Math.max(...mine.map((c) => new Date(c.not_after).getTime()));
    const days = Math.floor((latest - now) / 86400000);
    const until = new Date(latest).toISOString().slice(0, 10);
    if (days < 10) {
        return warn(days < 4 ? 'high' : 'medium', 'The newest certificate for ' + host + ' expires in ' + plural(days, 'day') + ' (' + until + ') and no replacement has been issued yet.', {
            evidence,
            data,
            actions: ['Renew the certificate now.', 'Find out why automatic renewal did not run (most renew 30 days ahead) and fix it.', 'Add an expiry monitor that alerts at 21 days.']
        });
    }
    return pass('A certificate for ' + host + ' is valid until ' + until + ' (' + days + ' days). ' + plural(issuers.length, 'issuer') + ' in use.', {
        evidence,
        data,
        actions: names.length > 1 ? ['Read the list of host names. Every name here is public knowledge, so forgotten test and staging sites need the same care as the main site.'] : []
    });
}

async function observatory(ctx) {
    const data = await ctx.net.json(OBSERVATORY + encodeURIComponent(ctx.target.host), { method: 'POST', credentials: 'omit', referrerPolicy: 'no-referrer' }, 45000);
    if (data.error || data.grade === undefined || data.grade === null) {
        return info('Mozilla Observatory could not scan this host' + (data.message ? ': ' + data.message : '.'));
    }
    const summary = 'Mozilla HTTP Observatory grades the response headers ' + data.grade + ' (' + data.score + '/100, ' + data.tests_passed + ' of ' + data.tests_quantity + ' tests passed).';
    const extra = { evidence: ['Full results: ' + data.details_url], refs: [data.details_url], data: { grade: data.grade, score: data.score } };
    // On the site itself Hotaru reads the headers directly, so this is a second opinion and is not counted twice.
    if (ctx.page && ctx.page.headers) { return info(summary + ' Shown as a second opinion and not counted in the score.', extra); }
    extra.score = Math.max(0, Math.min(1, data.score / 100));
    extra.actions = [
        'Open the full results and fix the failed tests in the order listed.',
        'For exact header values and a per-header review, run Hotaru on the site itself (see "Scan from inside the site").'
    ];
    if (data.score >= 90) { return pass(summary, extra); }
    if (data.score >= 50) { return warn('medium', summary, extra); }
    return fail('high', summary, extra);
}

export const externalChecks = [
    { id: 'transport.certificates', category: 'transport', title: 'Certificates (Certificate Transparency)', weight: 3, needs: ['dns', 'external'], timeout: 120000, run: certificates },
    { id: 'headers.observatory', category: 'headers', title: 'Mozilla HTTP Observatory', weight: 8, needs: ['dns', 'external'], timeout: 60000, run: observatory }
];
