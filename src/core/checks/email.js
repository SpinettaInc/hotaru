// Email authentication: can someone send mail that claims to come from this domain?

import { pass, warn, fail, info, fromIssues } from '../result.js';
import { plural } from '../util.js';
import { zoneApex } from './dns.js';

const REF_SPF = 'https://www.cloudflare.com/learning/dns/dns-records/dns-spf-record/';
const REF_DMARC = 'https://dmarc.org/overview/';
const REF_MTASTS = 'https://datatracker.ietf.org/doc/html/rfc8461';

const DKIM_SELECTORS = ['google', 'default', 'selector1', 'selector2', 'k1', 'k2', 's1', 's2', 'mail', 'dkim', 'smtp', 'mandrill', 'mxvault', 'fm1', 'protonmail', 'zoho', 'sig1', 'key1', 'mta', 'cm'];

export function parseSpf(record) {
    const terms = record.trim().split(/\s+/).slice(1);
    const all = terms.find((t) => /^[+\-~?]?all$/i.test(t));
    const redirect = terms.find((t) => /^redirect=/i.test(t));
    return {
        terms,
        all: all ? (all.length === 3 ? '+' : all[0]) : null,
        redirect: redirect ? redirect.split('=')[1] : null,
        includes: terms.filter((t) => /^[+\-~?]?include:/i.test(t)).map((t) => t.split(':')[1]),
        // Terms that cost a DNS lookup when the receiving server evaluates the record.
        lookups: terms.filter((t) => /^[+\-~?]?(include:|a\b|mx\b|ptr\b|exists:)|^redirect=/i.test(t)).length,
        ptr: terms.some((t) => /^[+\-~?]?ptr\b/i.test(t))
    };
}

export function parseTags(record) {
    const tags = {};
    for (const part of record.split(';')) {
        const eq = part.indexOf('=');
        if (eq > 0) { tags[part.slice(0, eq).trim().toLowerCase()] = part.slice(eq + 1).trim(); }
    }
    return tags;
}

function mailSetup(ctx) {
    return ctx.memo('mail', async () => {
        const apex = await zoneApex(ctx);
        const mx = await ctx.net.records(apex, 'MX');
        const nullMx = mx.length === 1 && /^0\s+\.$/.test(mx[0].trim());
        return { apex, mx, receives: mx.length > 0 && !nullMx };
    });
}

/* Counts SPF lookups across includes and redirects, the way a receiver would. */
export async function countLookups(ctx, domain, seen) {
    if (seen.has(domain) || seen.size > 25) { return 0; }
    seen.add(domain);
    let records;
    try {
        records = (await ctx.net.txt(domain)).filter((t) => /^v=spf1(\s|$)/i.test(t));
    } catch (e) {
        // One included domain that cannot be read should not lose the whole check.
        if (ctx.signal && ctx.signal.aborted) { throw e; }
        return 0;
    }
    if (!records.length) { return 0; }
    const parsed = parseSpf(records[0]);
    let total = parsed.lookups;
    // A redirect only applies when the record has no "all" term.
    for (const next of parsed.includes.concat(parsed.redirect && !parsed.all ? [parsed.redirect] : [])) {
        // A macro such as %{i} is filled in by the receiving server for each message. It cannot be looked up here.
        if (!next || next.includes('%')) { continue; }
        total += await countLookups(ctx, next.toLowerCase(), seen);
    }
    return total;
}

async function spf(ctx) {
    const { apex, receives } = await mailSetup(ctx);
    const records = (await ctx.net.txt(apex)).filter((t) => /^v=spf1(\s|$)/i.test(t));
    if (!records.length) {
        return fail(receives ? 'high' : 'medium', 'No SPF record: any server can send mail claiming to be @' + apex + '.', {
            actions: receives ? [
                'List every service that sends mail for the domain (mailbox provider, newsletter tool, website forms, invoicing).',
                'Publish one TXT record at ' + apex + ', for example: v=spf1 include:_spf.google.com ~all',
                'Once DMARC reports show only your own senders, tighten ~all to -all.'
            ] : [
                'The domain has no mail servers. Publish v=spf1 -all so receivers reject all mail claiming to come from it.'
            ],
            refs: [REF_SPF]
        });
    }
    const evidence = records.map((r) => 'TXT ' + r);
    if (records.length > 1) {
        return fail('high', plural(records.length, 'SPF record') + ' found. Receivers treat more than one as an error and ignore them all.', {
            evidence,
            actions: ['Merge them into a single TXT record that starts with v=spf1.'],
            refs: [REF_SPF]
        });
    }
    let parsed = parseSpf(records[0]);
    const issues = [];
    // redirect= hands the whole decision to another domain's record, so that record's ending is the one that counts.
    for (let hop = 0; hop < 3 && !parsed.all && parsed.redirect; hop++) {
        // A macro such as %{d} can only be expanded by the receiving server.
        if (parsed.redirect.includes('%')) { break; }
        const from = parsed.redirect;
        const target = (await ctx.net.txt(from.toLowerCase())).filter((t) => /^v=spf1(\s|$)/i.test(t));
        if (target.length !== 1) {
            issues.push({ severity: 'high', text: 'The record redirects to ' + from + ', which has no usable SPF record.', action: 'Point redirect= at a domain with one valid SPF record, or list the senders in this record.' });
            break;
        }
        evidence.push(from + ' TXT ' + target[0]);
        parsed = parseSpf(target[0]);
    }
    if (parsed.all === '+') {
        issues.push({ severity: 'critical', text: 'The record ends in +all, which authorises every server on the internet.', action: 'Replace +all with ~all, then -all once your senders are listed.' });
    } else if (parsed.all === '?') {
        issues.push({ severity: 'medium', text: 'The record ends in ?all (neutral), which tells receivers nothing.', action: 'Replace ?all with ~all, then -all once your senders are listed.' });
    } else if (!parsed.all && !parsed.redirect && !issues.length) {
        issues.push({ severity: 'medium', text: 'The record has no "all" term, so unlisted servers are treated as neutral.', action: 'End the record with ~all or -all.' });
    }
    if (parsed.ptr) {
        issues.push({ severity: 'low', text: 'The ptr mechanism is deprecated and slow.', action: 'Remove ptr and list the sending servers with ip4, ip6 or include.' });
    }
    const lookups = await countLookups(ctx, apex, new Set());
    if (lookups > 10) {
        issues.push({ severity: 'medium', text: 'Evaluating the record needs ' + lookups + ' DNS lookups. The limit is 10, after which receivers return a permanent error.', action: 'Remove includes for services you no longer use, or flatten rarely changing ones into ip4/ip6 ranges.' });
    }
    return fromIssues(issues, 'SPF is published and ends in ' + (parsed.all ? parsed.all + 'all' : 'a redirect') + ' (' + plural(lookups, 'DNS lookup') + ').', { evidence, refs: [REF_SPF] });
}

async function dmarc(ctx) {
    const { apex } = await mailSetup(ctx);
    const host = ctx.target.host;
    const names = host === apex ? [apex] : [host, apex];
    let record = null;
    let at = '';
    for (const name of names) {
        const found = (await ctx.net.txt('_dmarc.' + name)).filter((t) => /^v=DMARC1/i.test(t));
        if (found.length > 1) {
            return fail('high', found.length + ' DMARC records found at _dmarc.' + name + '. Receivers treat more than one as no policy at all.', {
                evidence: found.map((r) => '_dmarc.' + name + ' TXT ' + r),
                actions: ['Delete all but one DMARC record.'],
                refs: [REF_DMARC]
            });
        }
        if (found.length) { record = found[0]; at = name; break; }
    }
    if (!record) {
        return fail('high', 'No DMARC record. Receiving mail servers have no policy to reject mail that fakes @' + apex + '.', {
            actions: [
                'Publish a TXT record at _dmarc.' + apex + ': v=DMARC1; p=none; rua=mailto:dmarc@' + apex,
                'Read the aggregate reports for two to four weeks and fix any of your own senders that fail SPF and DKIM.',
                'Move to p=quarantine, then p=reject.'
            ],
            refs: [REF_DMARC]
        });
    }
    const tags = parseTags(record);
    const policy = (tags.p || '').toLowerCase();
    const issues = [];
    if (policy === 'none') {
        issues.push({ severity: 'medium', text: 'Policy is p=none: failures are reported but spoofed mail is still delivered.', action: 'When the reports show your real senders pass, change the policy to p=quarantine and then p=reject.' });
    } else if (policy !== 'quarantine' && policy !== 'reject') {
        issues.push({ severity: 'high', text: 'The record has no valid p= policy.', action: 'Set p=none, p=quarantine or p=reject.' });
    }
    if (tags.pct && Number(tags.pct) < 100 && policy !== 'none') {
        issues.push({ severity: 'low', text: 'pct=' + tags.pct + ': the policy applies to only part of the mail.', action: 'Raise pct to 100 when you are confident in the policy.' });
    }
    if (tags.sp && tags.sp.toLowerCase() === 'none' && policy !== 'none') {
        issues.push({ severity: 'low', text: 'sp=none leaves subdomains unprotected.', action: 'Remove sp=none so subdomains inherit the main policy.' });
    }
    if (!tags.rua) {
        issues.push({ severity: 'low', text: 'No rua address, so you receive no aggregate reports.', action: 'Add rua=mailto:dmarc@' + apex + ' (or a report processing service) to see who sends as your domain.' });
    }
    return fromIssues(issues, 'DMARC is enforced with p=' + policy + '.', { evidence: ['_dmarc.' + at + ' TXT ' + record], refs: [REF_DMARC] });
}

async function dkim(ctx) {
    const { apex } = await mailSetup(ctx);
    const found = [];
    await Promise.all(DKIM_SELECTORS.map(async (selector) => {
        try {
            // Long keys arrive in several quoted chunks; txt() joins them. An empty p= means the key was revoked.
            const records = await ctx.net.txt(selector + '._domainkey.' + apex);
            if (records.some((r) => /p=\s*[A-Za-z0-9+/]{20,}/.test(r))) { found.push(selector); }
        } catch (e) { /* ignore single failures */ }
    }));
    if (found.length) {
        return info('DKIM keys found for ' + plural(found.length, 'common selector') + ': ' + found.sort().join(', ') + '.');
    }
    return info('No DKIM key found under ' + DKIM_SELECTORS.length + ' common selector names. Selectors can have any name, so this does not prove DKIM is missing.', {
        actions: ['Send yourself a message from the domain and look for a DKIM-Signature header with d=' + apex + '.']
    });
}

async function mtaSts(ctx) {
    const { apex, receives } = await mailSetup(ctx);
    if (!receives) { return info(apex + ' does not receive mail, so MTA-STS does not apply.'); }
    const [sts, rpt] = await Promise.all([ctx.net.txt('_mta-sts.' + apex), ctx.net.txt('_smtp._tls.' + apex)]);
    const hasSts = sts.some((t) => /^v=STSv1/i.test(t));
    const hasRpt = rpt.some((t) => /^v=TLSRPTv1/i.test(t));
    if (hasSts) {
        return pass('MTA-STS is published, so sending servers must use TLS when delivering mail to ' + apex + '.' + (hasRpt ? ' TLS reporting is on.' : ''), {
            actions: hasRpt ? [] : ['Add a TLS-RPT record at _smtp._tls.' + apex + ' to get reports of failed deliveries.']
        });
    }
    return warn('low', 'No MTA-STS policy: mail to ' + apex + ' can be downgraded to unencrypted delivery by a network attacker.', {
        actions: [
            'Host a policy file at https://mta-sts.' + apex + '/.well-known/mta-sts.txt in testing mode.',
            'Publish TXT _mta-sts.' + apex + ': v=STSv1; id=<a version number>',
            'Publish TXT _smtp._tls.' + apex + ': v=TLSRPTv1; rua=mailto:tls-reports@' + apex,
            'Switch the policy to enforce mode after the reports are clean.'
        ],
        refs: [REF_MTASTS]
    });
}

export const emailChecks = [
    { id: 'email.spf', category: 'email', title: 'SPF', weight: 4, needs: ['dns'], run: spf },
    { id: 'email.dmarc', category: 'email', title: 'DMARC', weight: 5, needs: ['dns'], run: dmarc },
    { id: 'email.dkim', category: 'email', title: 'DKIM', weight: 0, needs: ['dns'], run: dkim },
    { id: 'email.mtasts', category: 'email', title: 'MTA-STS and TLS reporting', weight: 1, needs: ['dns'], run: mtaSts }
];
