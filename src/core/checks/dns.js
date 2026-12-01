// DNS checks. They work for any domain because public DNS-over-HTTPS
// resolvers allow cross-origin requests.

import { pass, warn, fail, info } from '../result.js';
import { siteOf, isIp, plural, unique } from '../util.js';

const REF_DNSSEC = 'https://www.cloudflare.com/learning/dns/dnssec/how-dnssec-works/';
const REF_CAA = 'https://developer.mozilla.org/en-US/docs/Glossary/CAA';
const REF_TAKEOVER = 'https://developer.mozilla.org/en-US/docs/Web/Security/Subdomain_takeovers';

// Services where a CNAME to a name that no longer exists can often be claimed by someone else.
const CLAIMABLE = ['azurewebsites.net', 'cloudapp.net', 'cloudapp.azure.com', 'trafficmanager.net', 'azureedge.net', 'blob.core.windows.net', 'elasticbeanstalk.com', 'herokuapp.com', 'herokudns.com', 'github.io', 'ghost.io', 'myshopify.com', 'surge.sh', 'bitbucket.io', 'pantheonsite.io', 'readme.io', 'zendesk.com', 'unbouncepages.com', 'helpscoutdocs.com', 'wordpress.com', 's3.amazonaws.com', 'fastly.net', 'netlify.app', 'webflow.io'];

/* The DNS zone the host lives in, found by walking up until a name has its own SOA record. */
export function zoneApex(ctx) {
    return ctx.memo('apex', async () => {
        const host = ctx.target.host;
        if (isIp(host)) { return host; }
        const labels = host.split('.');
        for (let i = 0; i <= labels.length - 2; i++) {
            const name = labels.slice(i).join('.');
            try {
                const res = await ctx.net.doh(name, 'SOA');
                if (res.answers.some((r) => r.type === 6 && r.name === name)) { return name; }
                const auth = res.authority.find((r) => r.type === 6 && (host === r.name || host.endsWith('.' + r.name)) && r.name.includes('.'));
                if (auth) { return auth.name; }
            } catch (e) {
                break;
            }
        }
        return siteOf(host);
    });
}

async function dnssec(ctx) {
    const apex = await zoneApex(ctx);
    const res = await ctx.net.doh(apex, 'SOA');
    if (res.ad) {
        return pass('DNSSEC is on: answers for ' + apex + ' are signed and validated.', { evidence: ['Validated by ' + res.provider + ' (AD flag set).'] });
    }
    return warn('low', 'DNSSEC is not enabled for ' + apex + '.', {
        evidence: ['The resolver did not mark the answer as validated (AD flag not set).'],
        actions: [
            'Turn on DNSSEC at your DNS provider. Most have a single switch for it.',
            'Add the DS record your DNS provider shows to the domain at your registrar.',
            'Check the chain at dnsviz.net before and after the change.'
        ],
        refs: [REF_DNSSEC]
    });
}

async function caa(ctx) {
    const apex = await zoneApex(ctx);
    const host = ctx.target.host;
    // CAA is looked up on the host first, then on each parent up to the zone apex.
    const names = [];
    const labels = host.split('.');
    for (let i = 0; i < labels.length - 1; i++) {
        const name = labels.slice(i).join('.');
        names.push(name);
        if (name === apex) { break; }
    }
    for (const name of names) {
        const records = await ctx.net.records(name, 'CAA');
        // Only issue and issuewild limit who may issue. A record set with iodef alone limits nothing.
        // Cloudflare can answer in hex ("\\# ..."), which is taken as a restriction since it cannot be read here.
        if (!records.some((r) => /issue(?:wild)?\b|^\\#/.test(r))) { continue; }
        const issuers = unique(records.map((r) => (r.match(/issue(?:wild)?\s+"([^"]*)"/) || [])[1]).filter((v) => v !== undefined));
        const evidence = records.map((r) => name + ' CAA ' + r);
        if (!records.some((r) => /iodef/.test(r))) {
            return pass('CAA records limit which certificate authorities may issue for this domain.', {
                evidence,
                actions: ['Optional: add an iodef record so authorities can report refused requests, for example: 0 iodef "mailto:security@' + apex + '".']
            });
        }
        return pass('CAA records limit certificate issuing to ' + (issuers.filter((i) => i && i !== ';').join(', ') || 'nobody') + '.', { evidence });
    }
    return warn('low', 'No CAA record: any certificate authority may issue a certificate for ' + apex + '.', {
        actions: [
            'Find out which authorities issue your certificates today (see the certificate history check).',
            'Add one CAA record per authority at the zone apex, for example: 0 issue "letsencrypt.org".',
            'Add 0 issuewild ";" if you do not use wildcard certificates.'
        ],
        refs: [REF_CAA]
    });
}

async function nameservers(ctx) {
    const apex = await zoneApex(ctx);
    const ns = (await ctx.net.records(apex, 'NS')).map((n) => n.replace(/\.$/, '').toLowerCase());
    if (!ns.length) { return info('No NS records were returned for ' + apex + '.'); }
    const providers = unique(ns.map(siteOf));
    const evidence = ns.map((n) => 'NS ' + n);
    if (ns.length < 2) {
        return warn('medium', 'Only one name server answers for ' + apex + '. If it fails, the whole domain goes offline.', {
            evidence,
            actions: ['Add at least a second name server, ideally on a different network.']
        });
    }
    return pass(plural(ns.length, 'name server') + ' at ' + plural(providers.length, 'provider') + ' (' + providers.join(', ') + ').', { evidence });
}

/* Hosts worth checking for dangling records: the target, the apex, www, and names seen in certificates. */
async function hostsToCheck(ctx) {
    const apex = await zoneApex(ctx);
    const hosts = new Set([ctx.target.host, apex, 'www.' + apex]);
    if (ctx.caps.has('external')) {
        try {
            const ct = await ctx.memo('ct', () => ctx.loadCertificates(ctx));
            for (const name of ct.names) { hosts.add(name); }
        } catch (e) { /* certificate history is optional here */ }
    }
    return Array.from(hosts).slice(0, ctx.options.maxSubdomains);
}

async function takeover(ctx) {
    const hosts = await hostsToCheck(ctx);
    const dangling = [];
    const manual = [];
    let checked = 0;
    const queue = hosts.slice();
    async function worker() {
        while (queue.length) {
            const host = queue.shift();
            checked++;
            if (checked % 10 === 0) { ctx.progress('Checked ' + checked + ' of ' + hosts.length + ' host names'); }
            try {
                const res = await ctx.net.doh(host, 'A');
                const cname = res.answers.filter((r) => r.type === 5).map((r) => r.data.replace(/\.$/, '').toLowerCase());
                if (!cname.length) { continue; }
                const target = cname[cname.length - 1];
                // NXDOMAIN with a CNAME in the answer: the alias points at a name that does not exist.
                const service = CLAIMABLE.find((s) => target === s || target.endsWith('.' + s));
                if (res.status === 3) {
                    dangling.push({ host, target, service });
                } else if (service && siteOf(host) !== siteOf(target)) {
                    // Still resolves, but these services answer in DNS even for sites nobody has claimed.
                    manual.push(host + ' -> ' + target);
                }
            } catch (e) {
                // One failed lookup should not stop the rest. A cancelled scan should.
                if (ctx.signal && ctx.signal.aborted) { throw e; }
            }
        }
    }
    await Promise.all([worker(), worker(), worker(), worker()]);
    const summaryTail = ' (' + plural(hosts.length, 'host name') + ' checked)';
    if (!dangling.length) {
        return pass('No DNS alias points at a name that has stopped resolving' + summaryTail + '.', {
            evidence: manual.length ? ['These aliases point at hosting services that answer in DNS even for unclaimed sites, so DNS cannot confirm them:'].concat(manual.slice(0, 15)) : [],
            actions: manual.length ? ['Open each host listed above in a browser. A provider error page such as "There isn\'t a GitHub Pages site here" or "NoSuchBucket" means the name can be claimed by someone else: delete that DNS record.'] : [],
            data: { hostsChecked: hosts.length, verifyByHand: manual }
        });
    }
    const claimable = dangling.filter((d) => d.service);
    const evidence = dangling.map((d) => d.host + ' -> ' + d.target + (d.service ? ' (does not exist; ' + d.service + ' names can often be registered by anyone)' : ' (does not exist)'));
    const actions = [
        'Delete each DNS record listed here, or point it back at a resource you control.',
        'Make removing the DNS record the first step whenever a cloud resource is retired.',
        'Review DNS for other aliases to retired services on a schedule.'
    ];
    if (claimable.length) {
        return fail('high', plural(claimable.length, 'DNS alias points', 'DNS aliases point') + ' at a cloud resource that no longer exists. Someone else may be able to claim it and serve content on your domain.', { evidence, actions, refs: [REF_TAKEOVER], data: { dangling } });
    }
    return warn('medium', plural(dangling.length, 'DNS alias points', 'DNS aliases point') + ' at a name that does not exist' + summaryTail + '.', { evidence, actions, refs: [REF_TAKEOVER], data: { dangling } });
}

async function ipv6(ctx) {
    const host = ctx.target.host;
    const [a, aaaa] = await Promise.all([ctx.net.records(host, 'A'), ctx.net.records(host, 'AAAA')]);
    return info(host + ' resolves to ' + plural(a.length, 'IPv4 address', 'IPv4 addresses') + ' and ' + plural(aaaa.length, 'IPv6 address', 'IPv6 addresses') + '.', {
        evidence: a.concat(aaaa).slice(0, 8)
    });
}

export const dnsChecks = [
    { id: 'dns.dnssec', category: 'dns', title: 'DNSSEC', weight: 2, needs: ['dns'], run: dnssec },
    { id: 'dns.caa', category: 'dns', title: 'Certificate authority restriction (CAA)', weight: 2, needs: ['dns'], run: caa },
    { id: 'dns.ns', category: 'dns', title: 'Name servers', weight: 1, needs: ['dns'], run: nameservers },
    { id: 'dns.takeover', category: 'dns', title: 'Dangling DNS aliases (subdomain takeover)', weight: 5, needs: ['dns'], timeout: 180000, long: true, run: takeover },
    { id: 'dns.addresses', category: 'dns', title: 'Addresses', weight: 0, needs: ['dns'], run: ipv6 }
];
