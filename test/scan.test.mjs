import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { JSDOM } from 'jsdom';
import { scan, ALL_CHECKS } from '../src/core/scan.js';
import { buildPdf } from '../src/core/report/report.js';
import { Pdf, cleanText } from '../src/core/report/pdf.js';
import { snapshotDocument } from '../src/web/collect.js';
import { CATEGORIES } from '../src/core/scoring.js';
import { fakeFetch, basePage } from './helpers.mjs';

const soa = (name) => ({ authority: [{ name, type: 6, TTL: 60, data: 'ns. host. 1 1 1 1 1' }] });
const byId = (report, id) => report.results.find((r) => r.id === id);

test('every check has an id, a known category and a title', () => {
    const ids = new Set();
    const categories = new Set(CATEGORIES.map((c) => c.id));
    for (const c of ALL_CHECKS) {
        assert.ok(!ids.has(c.id), 'duplicate id ' + c.id);
        ids.add(c.id);
        assert.ok(categories.has(c.category), c.id + ' has unknown category');
        assert.ok(c.title && typeof c.run === 'function');
    }
});

test('outside view: a domain with weak email and a dangling alias', async () => {
    const log = [];
    const fetchImpl = fakeFetch({
        log,
        zone: {
            'www.weak.example|SOA': soa('weak.example'),
            'weak.example|SOA': ['ns1.dns.example. host.dns.example. 1 1 1 1 1'],
            'weak.example|MX': ['10 mail.weak.example.'],
            'weak.example|TXT': ['"v=spf1 +all"'],
            'weak.example|NS': ['ns1.dns.example.'],
            'www.weak.example|A': { status: 3, cname: 'oldshop.azurewebsites.net' }
        },
        http: { 'https://www.weak.example/': { throws: true } }
    });
    const report = await scan({ target: 'www.weak.example', profile: 'quick', dns: true, env: { fetchImpl } });
    assert.equal(report.mode, 'remote');
    assert.equal(byId(report, 'email.spf').severity, 'critical');
    assert.equal(byId(report, 'email.dmarc').status, 'fail');
    assert.equal(byId(report, 'dns.takeover').status, 'fail');
    assert.match(byId(report, 'dns.takeover').evidence[0], /azurewebsites/);
    assert.equal(byId(report, 'dns.ns').status, 'warn');
    assert.equal(byId(report, 'dns.dnssec').status, 'warn');
    assert.equal(byId(report, 'transport.https').status, 'fail');
    assert.equal(byId(report, 'headers.csp').status, 'skip');
    assert.equal(byId(report, 'headers.observatory').status, 'skip');
    assert.ok(report.score.score <= 39);
    assert.ok(report.score.counts.critical >= 1);
    // The outside view never asks the target for sensitive paths.
    assert.ok(!log.some((l) => /\.env|\.git/.test(l)));
});

test('outside view: a well configured domain scores high', async () => {
    const fetchImpl = fakeFetch({
        ad: true,
        zone: {
            'good.example|SOA': ['ns1.dns.example. host.dns.example. 1 1 1 1 1'],
            'good.example|MX': ['10 mail.good.example.'],
            'good.example|TXT': ['"v=spf1 include:_spf.mail.example " "-all"'],
            '_spf.mail.example|TXT': ['"v=spf1 ip4:192.0.2.0/24 -all"'],
            '_dmarc.good.example|TXT': ['"v=DMARC1; p=reject; rua=mailto:d@good.example"'],
            '_mta-sts.good.example|TXT': ['"v=STSv1; id=1"'],
            '_smtp._tls.good.example|TXT': ['"v=TLSRPTv1; rua=mailto:t@good.example"'],
            'good.example|NS': ['ns1.dns.example.', 'ns2.other.example.'],
            'good.example|CAA': ['0 issue "letsencrypt.org"', '0 iodef "mailto:s@good.example"'],
            'good.example|A': ['192.0.2.1']
        },
        http: { 'https://good.example/': { status: 200, body: 'ok' } }
    });
    const report = await scan({ target: 'https://good.example', profile: 'quick', dns: true, env: { fetchImpl } });
    for (const id of ['email.spf', 'email.dmarc', 'email.mtasts', 'dns.dnssec', 'dns.caa', 'dns.ns', 'dns.takeover', 'transport.https', 'headers.cors']) {
        assert.equal(byId(report, id).status, 'pass', id + ': ' + byId(report, id).summary);
    }
    assert.match(byId(report, 'email.spf').summary, /1 DNS lookup/);
    assert.equal(report.score.score, 100);
});

function weakPage() {
    return basePage({
        headers: { 'content-type': 'text/html', server: 'Apache/2.4.41 (Ubuntu)', 'x-powered-by': 'PHP/7.2.1' },
        html: '<html><script>var k="sk_live_' + 'b'.repeat(24) + '"</script></html>',
        scripts: [
            { src: 'https://code.jquery.com/jquery-1.12.4.min.js', host: 'code.jquery.com', thirdParty: true, inline: false, text: '/*! jQuery v1.12.4 */', integrity: '', sha256: 'aa' },
            { src: 'https://cdn.polyfill.io/v3/polyfill.min.js', host: 'cdn.polyfill.io', thirdParty: true, inline: false, text: null, integrity: '' },
            { src: '', inline: true, index: 1, host: '', thirdParty: false, text: 'box.innerHTML = location.hash;' }
        ],
        cookies: [{ name: 'PHPSESSID', secure: false, sameSite: 'lax' }, { name: '_ga', secure: true, sameSite: 'lax' }],
        storage: [{ area: 'localStorage', key: 'token', kind: 'JSON Web Token', severity: 'medium' }],
        forms: [{ action: 'http://shop.example/login', actionHost: 'shop.example', method: 'post', insecure: true, crossSite: false, password: true, card: false, fields: 2 }],
        iframes: [{ src: 'https://aff.example.net/x', host: 'aff.example.net', thirdParty: true, sandbox: null, referrerPolicy: 'no-referrer', hidden: true, offscreen: true }],
        mixed: [{ tag: 'script', url: 'http://cdn.example.net/a.js', active: true }],
        links: ['https://shop.example/about', 'https://shop.example/logout']
    });
}

test('inside view: a weak page is found out, with fixes for each finding', async () => {
    const log = [];
    const saved = [];
    const fetchImpl = fakeFetch({
        log,
        zone: { 'shop.example|SOA': ['ns. host. 1 1 1 1 1'], 'cdn.polyfill.io|A': ['192.0.2.9'], 'code.jquery.com|A': ['192.0.2.8'], 'aff.example.net|A': { status: 3 } },
        http: {
            'https://shop.example/.env': { body: 'DB_PASSWORD=hunter2\nAPP_KEY=abc', headers: { 'content-type': 'text/plain' } },
            'https://shop.example/.git/HEAD': { body: 'ref: refs/heads/main\n', headers: { 'content-type': 'text/plain' } },
            'https://shop.example/phpinfo.php': { body: '<html>soft 404 page</html>' },
            'https://shop.example/about': { body: '<html><body><form action="http://x.example/pay"><input autocomplete="cc-number"></form><a href="/contact">c</a></body></html>', headers: { 'content-type': 'text/html' } }
        }
    });
    const parseHtml = (html, url) => snapshotDocument(new JSDOM(html).window.document, url);
    const report = await scan({
        target: 'https://shop.example/', profile: 'standard', dns: true, authorized: true, external: false, probeDelay: 0, crawlDelay: 0, page: weakPage(),
        env: { fetchImpl, parseHtml, saveBaseline: (b) => saved.push(b) }
    });
    assert.equal(report.mode, 'page');
    const expectFail = { 'headers.csp': 'high', 'transport.hsts': 'medium', 'headers.framing': 'medium', 'exposure.files': 'critical', 'exposure.secrets': 'critical', 'content.mixed': 'high', 'content.forms': 'critical', 'scripts.behaviour': 'critical', 'scripts.hosts': 'critical' };
    for (const [id, severity] of Object.entries(expectFail)) {
        const r = byId(report, id);
        assert.equal(r.status, 'fail', id + ': ' + r.summary);
        assert.equal(r.severity, severity, id);
        assert.ok(r.actions.length > 0, id + ' has no actions');
    }
    for (const id of ['headers.nosniff', 'headers.referrer', 'headers.permissions', 'exposure.versions', 'content.cookies', 'content.storage', 'content.frames', 'scripts.libraries', 'scripts.sri', 'scripts.sinks', 'exposure.securitytxt']) {
        assert.equal(byId(report, id).status, 'warn', id + ': ' + byId(report, id).summary);
    }
    assert.deepEqual(byId(report, 'exposure.files').data.paths.sort(), ['/.env', '/.git/HEAD']);
    assert.match(byId(report, 'scripts.libraries').evidence[0], /jquery 1\.12\.4/);
    assert.equal(byId(report, 'content.frames').severity, 'high');
    // Secrets are masked everywhere in the report.
    assert.ok(!JSON.stringify(report).includes('b'.repeat(24)));
    assert.ok(!JSON.stringify(report).includes('hunter2'));
    // The crawler visited /about, found the payment form, and did not follow /logout.
    assert.match(byId(report, 'content.crawl').evidence.join('\n') + byId(report, 'content.crawl').summary, /plain HTTP/);
    assert.ok(!log.some((l) => l.includes('/logout')));
    assert.equal(byId(report, 'scripts.drift').status, 'info');
    assert.equal(saved.length, 1);
    assert.equal(byId(report, 'runtime.monitor').status, 'skip');
    assert.ok(report.score.score <= 39);
    assert.ok(report.score.counts.critical >= 4);
    assert.equal(byId(report, report.priorities[0]).severity, 'critical');
});

test('file probes need both the permission box and a non-quick profile', async () => {
    for (const options of [{ profile: 'standard', authorized: false }, { profile: 'quick', authorized: true }]) {
        const log = [];
        const report = await scan({ target: 'https://shop.example/', ...options, external: false, page: weakPage(), env: { fetchImpl: fakeFetch({ log }), parseHtml: () => basePage() }, crawlDelay: 0 });
        assert.equal(byId(report, 'exposure.files').status, 'skip');
        assert.ok(!log.some((l) => /\.env|\.git|backup/.test(l)), 'probed without permission');
    }
});

test('drift: a changed script and a lost header are reported', async () => {
    const page = basePage({ headers: { 'content-type': 'text/html' }, scripts: [{ src: 'https://shop.example/app.js', host: 'shop.example', thirdParty: false, inline: false, text: 'x', sha256: 'new' }, { src: 'https://t.example.net/tag.js', host: 't.example.net', thirdParty: true, inline: false, text: null, sha256: '' }] });
    const baseline = { when: '2026-11-01T00:00:00Z', scripts: { 'https://shop.example/app.js': 'old' }, headers: { 'content-security-policy': "default-src 'self'" } };
    const report = await scan({ target: 'https://shop.example/', profile: 'quick', dns: false, page, only: ['scripts.drift'], env: { fetchImpl: fakeFetch(), baseline } });
    const r = byId(report, 'scripts.drift');
    assert.equal(r.status, 'warn');
    assert.equal(r.severity, 'medium');
    assert.match(r.evidence.join('\n'), /New script: https:\/\/t\.example\.net\/tag\.js/);
    assert.match(r.evidence.join('\n'), /Content changed: https:\/\/shop\.example\/app\.js/);
    assert.match(r.evidence.join('\n'), /content-security-policy \(now missing\)/);
});

test('runtime monitor result is analysed', async () => {
    const monitor = async () => ({ durationMs: 60000, requests: [{ url: 'https://hanstrackr.com/c', type: 'img' }, { url: 'https://rec.example.net/k', type: 'xhr' }], scripts: [], frames: [{ src: 'https://a.example.org/', host: 'a.example.org', thirdParty: true, offscreen: true, hidden: true }], violations: [], sensitive: [{ host: 'rec.example.net', field: 'password', count: 5 }, { host: 'once.example.net', field: 'card', count: 1 }], navigations: [] });
    const report = await scan({ target: 'https://shop.example/', profile: 'deep', dns: false, external: false, page: basePage(), only: ['runtime.monitor'], env: { fetchImpl: fakeFetch(), monitor } });
    const r = byId(report, 'runtime.monitor');
    assert.equal(r.status, 'fail');
    assert.equal(r.severity, 'critical');
    const text = r.evidence.join('\n');
    assert.match(text, /hanstrackr\.com/);
    assert.match(text, /5 times.*password.*rec\.example\.net/);
    assert.ok(!text.includes('once.example.net'));
    assert.match(text, /hidden third-party frame/);
});

test('collector reads a document without touching form values', () => {
    const html = fs.readFileSync(new URL('./fixtures/site/index.html', import.meta.url), 'utf8');
    const dom = new JSDOM(html, { url: 'https://shop.example/' });
    const snap = snapshotDocument(dom.window.document, 'https://shop.example/');
    assert.equal(snap.scripts.filter((s) => s.inline).length, 2);
    assert.ok(snap.scripts.some((s) => s.host === 'code.jquery.com' && s.thirdParty && !s.integrity));
    assert.ok(snap.scripts.every((s) => !/ld\+json/.test(s.text || '')));
    assert.equal(snap.forms[0].password, true);
    assert.equal(snap.forms[0].insecure, true);
    assert.equal(snap.iframes[0].offscreen, true);
    assert.equal(snap.iframes[0].sandbox, null);
    assert.equal(snap.mixed.length, 2);
    assert.ok(snap.inlineHandlers >= 1);
    assert.ok(snap.links.includes('https://shop.example/about.html'));
    assert.ok(!JSON.stringify(snap).includes('typed-by-visitor'));
});

test('PDF writer produces a valid file with the report text', () => {
    assert.equal(cleanText('caf\u00e9 \u2192 \u65e5\u672c \u2019 \ud83d\ude00'), 'caf\u00e9 -> \u65e5\u672c \u2019 ?');
    const pdf = new Pdf();
    pdf.addPage();
    assert.ok(pdf.textWidth('Hello', 'regular', 10) > 20 && pdf.textWidth('Hello', 'regular', 10) < 26);
    assert.deepEqual(pdf.wrap('aaa bbb ccc', 'mono', 10, 45), ['aaa bbb', 'ccc']);
    assert.ok(pdf.wrap('x'.repeat(200), 'mono', 10, 60).every((l) => l.length <= 10));

    const r = (id, category, extra) => ({ id, category, title: 'Check ' + id, weight: 2, status: 'pass', severity: 'info', summary: 'Summary (with parens) \\ and backslash', evidence: [], actions: [], refs: [], ...extra });
    const results = [
        r('headers.csp', 'headers', { status: 'fail', severity: 'high', actions: ['Do this first', 'Then that'], evidence: ['Content-Security-Policy: ' + 'x'.repeat(300)], refs: ['https://example.org/a b'] }),
        r('scripts.inventory', 'scripts', { status: 'info', data: { scripts: Array.from({ length: 90 }, (_, i) => ({ source: 'https://cdn.example.net/lib/' + i + '.js', party: 'third', integrity: false, dynamic: i % 2 === 0, sha256: 'ab'.repeat(32) })) } }),
        r('email.spf', 'email', { status: 'warn', severity: 'medium', actions: ['Fix SPF'] }),
        r('dns.x', 'dns', { status: 'skip', summary: 'Not run' })
    ];
    const score = { score: 62, grade: 'C', capped: true, capReason: 'Capped at 69 because of a high-severity finding.', coverage: 75, counted: 2, counts: { critical: 0, high: 1, medium: 1, low: 0, info: 0 }, categories: CATEGORIES.map((c) => ({ ...c, score: c.id === 'headers' ? 0 : (c.id === 'email' ? 50 : null), failed: 0, warned: 0 })) };
    const report = { version: '0.1.0', target: { url: 'https://shop.example/', host: 'shop.example' }, mode: 'remote', profile: 'standard', capabilities: ['dns', 'external'], cancelled: false, startedAt: '2026-12-01T01:00:00.000Z', finishedAt: '2026-12-01T01:02:00.000Z', results, score, priorities: ['headers.csp', 'email.spf'] };
    const bytes = buildPdf(report);
    const text = Buffer.from(bytes).toString('latin1');
    assert.ok(text.startsWith('%PDF-1.4'));
    assert.ok(text.trimEnd().endsWith('%%EOF'));
    // Every cross-reference entry must point at the start of its object.
    const xrefAt = Number(text.match(/startxref\n(\d+)/)[1]);
    assert.ok(text.slice(xrefAt).startsWith('xref'));
    const entries = text.slice(xrefAt).match(/\d{10} 00000 n /g);
    entries.forEach((entry, i) => assert.ok(text.slice(Number(entry.slice(0, 10))).startsWith((i + 1) + ' 0 obj'), 'object ' + (i + 1)));
    const pages = (text.match(/\/Type \/Page /g) || []).length;
    assert.ok(pages >= 4, 'expected several pages, got ' + pages);
    assert.match(text, /\/URI \(https:\/\/example\.org\/a%20b\)/);
    // If poppler is installed, check that a real PDF reader agrees.
    let extracted;
    const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'hotaru-')), 'r.pdf');
    fs.writeFileSync(file, bytes);
    try {
        extracted = execFileSync('pdftotext', ['-layout', file, '-'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    } catch (e) {
        return;
    }
    assert.match(extracted, /website security report/i);
    assert.match(extracted, /Grade C/);
    assert.match(extracted, /Do this first/);
    assert.match(extracted, /Summary \(with parens\) \\ and backslash/);
    assert.match(extracted, /Appendix A: script inventory/);
    assert.match(extracted, /Page 1 of \d/);
});

test('PDF text: clean-up is repeatable, and Japanese is drawn with the Japanese font', () => {
    const once = cleanText('Let’s Encrypt — 100€…');
    assert.equal(cleanText(once), once);
    const pdf = new Pdf({ title: '診断レポート' });
    pdf.addPage();
    assert.equal(pdf.textWidth('日本', 'regular', 10), 20);
    assert.deepEqual(pdf.wrap('セキュリティ診断', 'regular', 10, 40), ['セキュリ', 'ティ診断']);
    pdf.text('Let’s 日本語 ok', 50, 50);
    const text = Buffer.from(pdf.build()).toString('latin1');
    assert.match(text, /\(Let\\?\x92s \) Tj \/F4 10 Tf <65E5672C8A9E> Tj \/F1 10 Tf \( ok\) Tj/);
    assert.match(text, /\/UniJIS-UCS2-H/);
    assert.match(text, /\/Title <FEFF8A3A65AD30EC30DD30FC30C8>/);
    // A report with no wide characters carries no extra font.
    const plain = new Pdf();
    plain.addPage();
    plain.text('plain', 10, 10);
    assert.ok(!Buffer.from(plain.build()).toString('latin1').includes('UniJIS'));
});

test('review fixes: single-page apps, script-submitted forms, query strings and partial runs', async () => {
    // A site that answers every path with its HTML shell, which happens to mention SQL.
    const shell = '<!doctype html><html><head><title>SQL tips: INSERT INTO and CREATE TABLE</title></head><body>[core] docs "dependencies": phpinfo()</body></html>';
    const http = {};
    const { PROBES } = await import('../src/core/checks/exposure.js');
    for (const p of PROBES) { http['https://shop.example' + p.path] = { body: shell }; }
    const page = basePage({ url: 'https://shop.example/invite?token=abc123', forms: [{ action: 'https://shop.example/', actionHost: 'shop.example', method: 'get', methodSet: false, insecure: false, crossSite: false, password: true, card: false, fields: 1 }] });
    const report = await scan({ target: page.url, profile: 'standard', authorized: true, external: false, probeDelay: 0, page, only: ['exposure.files', 'content.forms'], env: { fetchImpl: fakeFetch({ http }) } });
    const files = byId(report, 'exposure.files');
    assert.ok(files.status === 'pass' || (files.data.paths || []).every((p) => /phpinfo|info\.php/.test(p)), 'soft 404 matched: ' + JSON.stringify(files.data));
    assert.equal(byId(report, 'content.forms').severity, 'low');
    assert.ok(!JSON.stringify(report.target).includes('abc123'));
    assert.equal(report.score.partial, true);
});

// Review round 4.
test('page reading: script types, and a page whose parser is refused', async () => {
    const { inertDocument } = await import('../src/web/collect.js');
    const html = '<!doctype html><html><head><title>T</title><!-- <script src="//commented.example/x.js"></script> -->'
        + '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'">'
        + '<script type="application/x-javascript" src="https://cdn.example.net/a.js?x=1&amp;y=2"></script>'
        + '<script type="application/ld+json">{"a":"</div>"}</script>'
        + '<script type="text/template"><b>not code</b></script>'
        + '<script>if (a < b) { run("</p>"); }</script></head>'
        + '<body><p>One<p onclick="go()">Two<form action=http://pay.example/charge method=post><input type=password name=pw><input name=cardnumber></form>'
        + '<a href="/about.html">About</a><img src=/logo.png></body></html>';
    // The browser's own parser, and the stand-in used where Trusted Types refuse it, must agree.
    const real = snapshotDocument(new JSDOM(html).window.document, 'https://shop.example/');
    const inert = snapshotDocument(inertDocument(html, new JSDOM('').window.document), 'https://shop.example/');
    for (const snap of [real, inert]) {
        assert.deepEqual(snap.scripts.map((s) => s.src || 'inline'), ['https://cdn.example.net/a.js?x=1&y=2', 'inline']);
        assert.match(snap.scripts[1].text, /run\("<\/p>"\)/);
        assert.equal(snap.metaCsp, "default-src 'self'");
        assert.equal(snap.forms.length, 1);
        assert.ok(snap.forms[0].password && snap.forms[0].card && snap.forms[0].insecure);
        assert.equal(snap.inlineHandlers, 1);
        assert.deepEqual(snap.links, ['https://shop.example/about.html']);
    }
});

test('page reading without the parser: loose quotes, tags left open, and deep pages', async () => {
    const { inertDocument } = await import('../src/web/collect.js');
    const read = (html) => snapshotDocument(inertDocument(html, new JSDOM('').window.document), 'https://shop.example/');
    // An apostrophe in an unquoted value must not swallow the script after it.
    const loose = read('<img alt=don\'t src="/a.png"><script src="https://cdn.example.net/x.js"></script><p>it\'s ok</p>');
    assert.deepEqual(loose.scripts.map((s) => s.src), ['https://cdn.example.net/x.js']);
    // 600 list items and paragraphs left open, then a login form: its fields still belong to it.
    const deep = read('<ul>' + '<li>item'.repeat(600) + '</ul>' + '<p>text'.repeat(600) + '<form action="http://pay.example/login"><input type="password" name="pw"></form><svg><path d="M0 0"/><circle r="1"/></svg><a href="/next.html">Next</a>');
    assert.equal(deep.forms.length, 1);
    assert.ok(deep.forms[0].password && deep.forms[0].insecure);
    assert.deepEqual(deep.links, ['https://shop.example/next.html']);
});

test('the runtime watch leaves WebSocket constants in place', async () => {
    const { monitor } = await import('../src/web/monitor.js');
    const win = new JSDOM('<p>x</p>', { url: 'https://shop.example/', pretendToBeVisual: true }).window;
    assert.equal(win.WebSocket.OPEN, 1);
    const original = win.WebSocket;
    const stop = new AbortController();
    const watching = monitor(win, 5000, stop.signal, () => {});
    // While the watch runs, page code that compares readyState with WebSocket.OPEN must keep working.
    assert.notEqual(win.WebSocket, original);
    assert.equal(win.WebSocket.OPEN, 1);
    assert.equal(win.WebSocket.CLOSED, 3);
    stop.abort();
    await watching.catch(() => {});
    assert.equal(win.WebSocket, original);
});
