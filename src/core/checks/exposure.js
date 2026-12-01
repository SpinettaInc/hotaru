// Files that should not be public, and disclosure files that should be.
// These send GET requests for well-known paths on the scanned origin, so they
// only run when the person scanning has confirmed they are allowed to test it.
// File contents are matched against a signature and then thrown away.

import { pass, warn, fail, info } from '../result.js';
import { plural, sleep, unique } from '../util.js';

// Zip files start with the bytes 50 4B 03 04.
const ZIP_MAGIC = new RegExp('^PK' + String.fromCharCode(3, 4));

const PROBES = [
    { path: '/.git/HEAD', severity: 'critical', what: 'Git repository (full source code and history can be downloaded)', sig: /^(ref: refs\/|[0-9a-f]{40}\s*$)/ },
    { path: '/.git/config', severity: 'critical', what: 'Git configuration', sig: /\[core\]/ },
    { path: '/.env', severity: 'critical', what: 'Environment file (usually database passwords and API keys)', sig: /^[A-Z][A-Z0-9_]{2,}\s*=\s*\S/m },
    { path: '/.env.local', severity: 'critical', what: 'Environment file', sig: /^[A-Z][A-Z0-9_]{2,}\s*=\s*\S/m },
    { path: '/.env.production', severity: 'critical', what: 'Environment file', sig: /^[A-Z][A-Z0-9_]{2,}\s*=\s*\S/m },
    { path: '/.aws/credentials', severity: 'critical', what: 'AWS credentials file', sig: /aws_secret_access_key/i },
    { path: '/id_rsa', severity: 'critical', what: 'SSH private key', sig: /BEGIN (RSA|OPENSSH|EC) PRIVATE KEY/ },
    { path: '/.vscode/sftp.json', severity: 'critical', what: 'Editor deployment settings with server credentials', sig: /"(password|host|username)"\s*:/ },
    { path: '/wp-config.php.bak', severity: 'critical', what: 'WordPress configuration backup', sig: /DB_PASSWORD/ },
    { path: '/wp-config.php~', severity: 'critical', what: 'WordPress configuration backup', sig: /DB_PASSWORD/ },
    { path: '/wp-config.old', severity: 'critical', what: 'WordPress configuration backup', sig: /DB_PASSWORD/ },
    { path: '/backup.sql', severity: 'critical', what: 'Database dump', sig: /CREATE TABLE|INSERT INTO|MySQL dump|PostgreSQL database dump/ },
    { path: '/dump.sql', severity: 'critical', what: 'Database dump', sig: /CREATE TABLE|INSERT INTO|MySQL dump|PostgreSQL database dump/ },
    { path: '/database.sql', severity: 'critical', what: 'Database dump', sig: /CREATE TABLE|INSERT INTO|MySQL dump|PostgreSQL database dump/ },
    { path: '/db.sql', severity: 'critical', what: 'Database dump', sig: /CREATE TABLE|INSERT INTO|MySQL dump|PostgreSQL database dump/ },
    { path: '/backup.zip', severity: 'high', what: 'Site backup archive', sig: ZIP_MAGIC },
    { path: '/site.zip', severity: 'high', what: 'Site backup archive', sig: ZIP_MAGIC },
    { path: '/www.zip', severity: 'high', what: 'Site backup archive', sig: ZIP_MAGIC },
    { path: '/.htpasswd', severity: 'high', what: 'Password file', sig: /^[^\s:<]{1,60}:(\$apr1\$|\$2[aby]\$|\{SHA\})/m },
    { path: '/.svn/wc.db', severity: 'high', what: 'Subversion working copy', sig: /^SQLite format 3/ },
    { path: '/config.php.bak', severity: 'high', what: 'PHP configuration backup', sig: /<\?php/ },
    { path: '/storage/logs/laravel.log', severity: 'high', what: 'Laravel application log', sig: /\[\d{4}-\d{2}-\d{2}[ T][\d:]+\][^\n]{0,40}\.(ERROR|INFO|DEBUG|WARNING)/ },
    { path: '/actuator/env', severity: 'high', what: 'Spring Boot environment endpoint', sig: /"propertySources"/ },
    { path: '/phpinfo.php', html: true, severity: 'medium', what: 'phpinfo() page (server paths, modules and settings)', sig: /phpinfo\(\)|<title>PHP \d|PHP Version \d/ },
    { path: '/info.php', html: true, severity: 'medium', what: 'phpinfo() page', sig: /phpinfo\(\)|<title>PHP \d|PHP Version \d/ },
    { path: '/server-status', html: true, severity: 'medium', what: 'Apache status page (live requests and client addresses)', sig: /Apache Server Status/ },
    { path: '/_profiler/', html: true, severity: 'medium', what: 'Symfony profiler (debug mode is on in production)', sig: /Symfony Profiler/ },
    { path: '/telescope/requests', html: true, severity: 'medium', what: 'Laravel Telescope debug dashboard', sig: /Laravel Telescope|<title>Telescope/ },
    { path: '/elmah.axd', html: true, severity: 'medium', what: 'ELMAH error log', sig: /Error Log for/ },
    { path: '/wp-content/debug.log', severity: 'medium', what: 'WordPress debug log', sig: /PHP (Notice|Warning|Fatal error|Deprecated)/ },
    { path: '/debug.log', severity: 'medium', what: 'Debug log', sig: /PHP (Notice|Warning|Fatal error|Deprecated)|\b(ERROR|Traceback)\b/ },
    { path: '/docker-compose.yml', severity: 'medium', what: 'Docker Compose file', sig: /^services:/m },
    { path: '/.gitlab-ci.yml', severity: 'medium', what: 'CI pipeline definition', sig: /^(stages|image|script|variables):/m },
    { path: '/web.config', severity: 'medium', what: 'IIS configuration file', sig: /<configuration/ },
    { path: '/.DS_Store', severity: 'low', what: 'macOS folder index (lists file names in the folder)', sig: /Bud1/ },
    { path: '/composer.lock', severity: 'low', what: 'PHP dependency list with exact versions', sig: /"packages"\s*:/ },
    { path: '/composer.json', severity: 'low', what: 'PHP dependency list', sig: /"require"\s*:/ },
    { path: '/package.json', severity: 'low', what: 'Node dependency list', sig: /"(dependencies|devDependencies)"\s*:/ },
    { path: '/crossdomain.xml', severity: 'low', what: 'Flash cross-domain policy that allows every site', sig: /allow-access-from\s+domain="\*"/ }
];

export { PROBES };

async function probeAll(ctx) {
    const origin = ctx.target.origin;
    const found = [];
    const queue = PROBES.slice();
    let done = 0;
    let errors = 0;
    async function worker() {
        while (queue.length) {
            const probe = queue.shift();
            try {
                const res = await ctx.net.peek(origin + probe.path, 2048, { credentials: 'omit', cache: 'no-store', redirect: 'follow' });
                // A site that answers every unknown path with its HTML page (most single-page apps) must not
                // match. Only the probes that expect an HTML page accept one.
                const html = /<html|<!doctype html|<head|<body/i.test(res.text);
                if (res.status === 200 && !res.redirected && probe.sig.test(res.text) && (probe.html || !html)) {
                    found.push(probe);
                }
            } catch (e) {
                errors++;
            }
            done++;
            if (done % 8 === 0) { ctx.progress('Checked ' + done + ' of ' + PROBES.length + ' paths'); }
            // Stay well below anything a rate limiter or WAF would notice.
            await sleep(ctx.options.probeDelay, ctx.signal);
        }
    }
    await Promise.all([worker(), worker(), worker()]);
    return { found, errors };
}

async function files(ctx) {
    const { found, errors } = await probeAll(ctx);
    if (errors > PROBES.length / 2) {
        return info('Most requests for well-known paths failed, probably blocked by a firewall or the site\'s own CSP. This check is inconclusive.');
    }
    if (!found.length) { return pass('None of ' + PROBES.length + ' sensitive files and debug endpoints are publicly reachable.'); }
    const order = ['critical', 'high', 'medium', 'low'];
    found.sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity));
    const worst = found[0].severity;
    const evidence = found.map((p) => p.path + ': ' + p.what);
    const secrets = found.some((p) => p.severity === 'critical');
    const actions = [
        'Remove these files from the web root or block them in the web server configuration. Deny every path that starts with a dot except /.well-known/.',
        secrets ? 'Assume every password and key in the exposed files is known to attackers. Change them all today.' : 'Switch off debug pages and status endpoints in production, or restrict them to your office or VPN addresses.',
        'Check the access logs to see who fetched these paths and when.',
        'Deploy from a build folder that contains only public files, so repository and backup files cannot reach the server.'
    ];
    const summary = plural(found.length, 'sensitive file or endpoint is', 'sensitive files or endpoints are') + ' publicly reachable.';
    const extra = { evidence, actions, refs: ['https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information'], data: { paths: found.map((p) => p.path) } };
    return worst === 'low' ? warn('low', summary, extra) : fail(worst, summary, extra);
}

async function securityTxt(ctx) {
    const origin = ctx.target.origin;
    for (const path of ['/.well-known/security.txt', '/security.txt']) {
        let res;
        try {
            res = await ctx.net.peek(origin + path, 4096, { credentials: 'omit' });
        } catch (e) {
            if (ctx.signal && ctx.signal.aborted) { throw e; }
            continue;
        }
        if (res.status !== 200 || !/^contact:/im.test(res.text) || /<html/i.test(res.text)) { continue; }
        const expires = (res.text.match(/^expires:\s*(.+)$/im) || [])[1];
        if (expires && Number.isNaN(new Date(expires.trim()).getTime())) {
            return warn('low', 'security.txt has an Expires field that is not a valid date.', { evidence: [path + ' Expires: ' + expires.trim()], actions: ['Write the date in ISO 8601 form, for example 2027-06-30T00:00:00Z.'] });
        }
        if (expires && new Date(expires.trim()).getTime() < Date.now()) {
            return warn('low', 'security.txt has expired, so researchers cannot trust the contact in it.', { evidence: [path + ' Expires: ' + expires.trim()], actions: ['Update the Expires field to a date less than a year away and check the contact still works.'] });
        }
        if (!expires) {
            return warn('low', 'security.txt has no Expires field, which the standard requires.', { evidence: [path], actions: ['Add an Expires line with a date less than a year away.'] });
        }
        return pass('security.txt is published with a contact and a valid expiry date.', { evidence: [path] });
    }
    return warn('low', 'No security.txt file. Researchers have no published contact for reporting a vulnerability.', {
        actions: [
            'Create /.well-known/security.txt with at least: Contact: mailto:security@' + ctx.target.host.replace(/^www\./, '') + ' and Expires: <a date within a year>.',
            'Make sure the mailbox is read.',
            'Generate the file at securitytxt.org.'
        ],
        refs: ['https://securitytxt.org/']
    });
}

async function sourceMaps(ctx) {
    const scripts = (ctx.page.scripts || []).filter((s) => !s.inline && !s.thirdParty && !s.self && s.text);
    const open = [];
    for (const s of scripts.slice(0, 15)) {
        const m = s.text.slice(-400).match(/\/\/[#@]\s*sourceMappingURL=(\S+)/);
        if (!m || m[1].startsWith('data:')) { continue; }
        try {
            const url = new URL(m[1], s.src).href;
            // Only maps on the scanned site. A map on another host is someone else's to protect.
            if (!url.startsWith(ctx.target.origin + '/')) { continue; }
            const res = await ctx.net.peek(url, 512, { credentials: 'omit' });
            if (res.status === 200 && /"(version|sources|mappings)"\s*:/.test(res.text)) { open.push(url); }
        } catch (e) { /* not reachable */ }
        await sleep(ctx.options.probeDelay, ctx.signal);
    }
    if (!open.length) { return pass('No public source maps found for first-party scripts.'); }
    return warn('low', plural(open.length, 'source map is', 'source maps are') + ' public. They show your original file names, and often the full source code.', {
        evidence: open.slice(0, 8),
        actions: ['Stop deploying .map files, or upload them only to your error tracker.', 'This is low risk on its own, but search the original source for secrets and internal URLs.']
    });
}

async function listings(ctx) {
    const origin = ctx.target.origin;
    const urls = (ctx.page.scripts || []).map((s) => s.src).concat((ctx.page.styles || []).map((s) => s.href), ctx.page.assets || []).filter((u) => u && u.startsWith(origin + '/'));
    const dirs = unique(urls.map((u) => {
        const path = new URL(u).pathname;
        return path.slice(0, path.lastIndexOf('/') + 1);
    }).filter((d) => d.length > 1)).slice(0, 6);
    const open = [];
    for (const dir of dirs) {
        try {
            const res = await ctx.net.peek(origin + dir, 2048, { credentials: 'omit' });
            if (res.status === 200 && /<title>\s*(Index of \/|Directory listing for)|<h1>Index of \//i.test(res.text)) { open.push(dir); }
        } catch (e) { /* ignore */ }
        await sleep(ctx.options.probeDelay, ctx.signal);
    }
    if (!open.length) { return pass('Asset folders do not list their contents' + (dirs.length ? ' (' + plural(dirs.length, 'folder') + ' checked).' : '.')); }
    return warn('medium', plural(open.length, 'folder lists its contents', 'folders list their contents') + ' to anyone who asks.', {
        evidence: open,
        actions: ['Turn off directory listing (Options -Indexes in Apache, autoindex off in nginx).', 'Check the listed folders for files that were never meant to be public.']
    });
}

export const exposureChecks = [
    { id: 'exposure.files', category: 'exposure', title: 'Sensitive files and debug endpoints', weight: 8, needs: ['page', 'active'], timeout: 180000, long: true, run: files },
    { id: 'exposure.listing', category: 'exposure', title: 'Directory listing', weight: 2, needs: ['page', 'active'], timeout: 60000, run: listings },
    { id: 'exposure.sourcemaps', category: 'exposure', title: 'Source maps', weight: 1, needs: ['page', 'active'], timeout: 60000, run: sourceMaps },
    { id: 'exposure.securitytxt', category: 'exposure', title: 'security.txt', weight: 1, needs: ['page'], run: securityTxt }
];
