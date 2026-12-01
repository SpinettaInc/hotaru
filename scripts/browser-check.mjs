// End-to-end check in a real browser. Needs Google Chrome or Chromium.
//   node scripts/browser-check.mjs [output-folder]
// Serves the built app (with the headers from public/_headers) and the weak
// fixture site, drives both over the DevTools protocol, and saves screenshots
// and a PDF report for a person to look at.

import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const outDir = path.resolve(process.argv[2] || path.join(os.tmpdir(), 'hotaru-browser-check'));
fs.mkdirSync(outDir, { recursive: true });
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.map': 'application/json', '.txt': 'text/plain' };

// Files a careless deploy leaves behind. They are made up here and served from memory, so the
// repository itself holds no .env file, no .git folder and no key-shaped string.
const FAKE_KEY = ['sk', 'live', 'FIXTUREfixtureFIXTUREfixture00'].join('_');
const LEFTOVERS = {
    '/.env': 'DB_PASSWORD=fixture-not-real\nAPP_KEY=fixture\n',
    '/.git/HEAD': 'ref: refs/heads/main\n'
};

function serve(dir, headers = {}, extra = {}, virtual = {}) {
    const server = http.createServer((req, res) => {
        const url = new URL(req.url, 'http://x');
        if (virtual[url.pathname] !== undefined) { res.writeHead(200, { 'content-type': 'text/plain', ...headers }).end(virtual[url.pathname]); return; }
        let file = path.join(dir, decodeURIComponent(url.pathname));
        if (extra[url.pathname]) { file = extra[url.pathname]; }
        if (!file.startsWith(dir) && !extra[url.pathname]) { res.writeHead(403).end(); return; }
        if (fs.existsSync(file) && fs.statSync(file).isDirectory()) { file = path.join(file, 'index.html'); }
        if (!fs.existsSync(file)) { res.writeHead(404, { 'content-type': 'text/html' }).end('<html><body>Not found</body></html>'); return; }
        res.writeHead(200, { 'content-type': TYPES[path.extname(file)] || 'application/octet-stream', ...headers });
        const body = fs.readFileSync(file);
        res.end(path.extname(file) === '.html' ? body.toString().replace('__FAKE_STRIPE_KEY__', FAKE_KEY) : body);
    });
    return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server)));
}

// The "/*" block of public/_headers, so the app is tested under its real policy.
const appHeaders = {};
for (const line of fs.readFileSync(path.join(root, 'public', '_headers'), 'utf8').split('\n/')[0].split('\n').slice(1)) {
    const i = line.indexOf(':');
    if (i > 0 && !/Strict-Transport/.test(line)) { appHeaders[line.slice(0, i).trim()] = line.slice(i + 1).trim(); }
}
const app = await serve(path.join(root, 'public'), appHeaders);
const site = await serve(path.join(root, 'test', 'fixtures', 'site'), {}, { '/hotaru.js': path.join(root, 'public', 'hotaru.js') }, LEFTOVERS);
const appUrl = 'http://127.0.0.1:' + app.address().port + '/';
// A name instead of an IP address, so the example report reads like a real one.
const siteUrl = 'http://weak-shop.test:' + site.address().port + '/';

const chromeBin = ['google-chrome', 'chromium', 'chromium-browser'].find((b) => process.env.PATH.split(':').some((p) => fs.existsSync(path.join(p, b))));
if (!chromeBin) { console.error('Chrome not found'); process.exit(2); }
const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'hotaru-chrome-'));
const chrome = spawn(chromeBin, ['--headless=new', '--remote-debugging-port=0', '--user-data-dir=' + profile, '--no-first-run', '--window-size=1280,1600', '--host-resolver-rules=MAP weak-shop.test 127.0.0.1', 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });
const wsUrl = await new Promise((resolve, reject) => {
    let err = '';
    chrome.stderr.on('data', (d) => { err += d; const m = err.match(/DevTools listening on (ws:\/\/\S+)/); if (m) { resolve(m[1]); } });
    setTimeout(() => reject(new Error('Chrome did not start: ' + err.slice(0, 300))), 20000);
});
const ws = new WebSocket(wsUrl);
await new Promise((resolve) => ws.addEventListener('open', resolve));
let seq = 0;
const waiting = new Map();
const problems = [];
ws.addEventListener('message', (m) => {
    const msg = JSON.parse(m.data);
    if (msg.id && waiting.has(msg.id)) { waiting.get(msg.id)(msg); waiting.delete(msg.id); }
    if (msg.method === 'Runtime.exceptionThrown') { problems.push('exception: ' + (msg.params.exceptionDetails.exception?.description || msg.params.exceptionDetails.text)); }
    if (msg.method === 'Log.entryAdded' && msg.params.entry.level === 'error') { problems.push('console: ' + msg.params.entry.text + ' ' + (msg.params.entry.url || '')); }
});
const send = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
    const id = ++seq;
    waiting.set(id, (msg) => (msg.error ? reject(new Error(method + ': ' + msg.error.message)) : resolve(msg.result)));
    ws.send(JSON.stringify({ id, method, params, sessionId }));
});

async function openPage(url) {
    const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
    const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
    const s = (method, params) => send(method, params, sessionId);
    await s('Page.enable');
    await s('Runtime.enable');
    await s('Log.enable');
    await s('Page.navigate', { url });
    await new Promise((r) => setTimeout(r, 1500));
    const evaluate = async (expression, timeout = 240000) => {
        const r = await s('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true, timeout });
        if (r.exceptionDetails) { throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text); }
        return r.result.value;
    };
    const shot = async (name, full = true) => {
        const r = await s('Page.captureScreenshot', { format: 'png', captureBeyondViewport: full });
        fs.writeFileSync(path.join(outDir, name), Buffer.from(r.data, 'base64'));
    };
    return { evaluate, shot, s };
}

const summary = (r) => r.results.filter((x) => x.status !== 'skip').map((x) => '  ' + x.status.toUpperCase().padEnd(5) + ' ' + (x.status === 'fail' || x.status === 'warn' ? x.severity.padEnd(8) : ''.padEnd(8)) + ' ' + x.id.padEnd(24) + ' ' + x.summary.slice(0, 110)).join('\n');
let failed = false;
const expect = (ok, label) => { console.log((ok ? 'ok   ' : 'FAIL ') + label); if (!ok) { failed = true; } };

try {
    // 1. The web app under its own Content-Security-Policy.
    const appPage = await openPage(appUrl);
    await appPage.shot('app-start.png');
    expect(await appPage.evaluate('Boolean(document.querySelector("#scanner form.ht-form")) && document.getElementById("bookmarklet").href.startsWith("javascript:")'), 'app renders the scanner form and the bookmarklet');
    await appPage.evaluate('(() => { const i = document.querySelector(\'#scanner input[name=target]\'); i.value = \'example.com\'; document.querySelector(\'#scanner input[value=quick]\').checked = true; document.querySelector(\'#scanner form\').requestSubmit(); })()');
    const outside = await appPage.evaluate('new Promise((resolve) => document.getElementById(\'scanner\').addEventListener(\'hotaru:report\', (e) => resolve(e.detail), { once: true }))');
    console.log('\nOutside view of example.com: ' + outside.score.score + ' ' + outside.score.grade + ', ' + outside.requests + ' requests\n' + summary(outside));
    expect(outside.mode === 'remote' && outside.results.find((r) => r.id === 'email.spf').status !== 'error', 'outside scan of example.com ran real DNS checks');
    await appPage.shot('app-report-outside.png');
    const own = await appPage.evaluate('Hotaru.scan({ profile: \'standard\', authorized: true, external: false })');
    console.log('\nInside view of the Hotaru app itself: ' + own.score.score + ' ' + own.score.grade + '\n' + summary(own));
    await appPage.evaluate(`document.getElementById('scanner').replaceChildren(Hotaru.renderReport(document, ${JSON.stringify(own)}, {}))`);
    await appPage.shot('app-report-own.png');
    expect(own.results.find((r) => r.id === 'headers.csp').status === 'pass', 'the app passes its own CSP check');
    expect(own.results.find((r) => r.id === 'scripts.behaviour').status === 'pass', 'the app does not flag itself');

    // 2. The on-page panel on the weak fixture site.
    const sitePage = await openPage(siteUrl);
    await sitePage.evaluate('new Promise((resolve, reject) => { const s = document.createElement(\'script\'); s.src = \'/hotaru.js\'; s.setAttribute(\'data-hotaru\', \'open\'); s.onload = resolve; s.onerror = reject; document.documentElement.appendChild(s); })');
    await sitePage.shot('panel-start.png', false);
    await sitePage.evaluate('(() => { const root = document.querySelector(\'[data-hotaru]\').shadowRoot; root.querySelector(\'input[name=authorized]\').checked = true; root.querySelector(\'input[name=external]\').checked = false; root.querySelector(\'form\').requestSubmit(); })()');
    const inside = await sitePage.evaluate('new Promise((resolve) => document.querySelector(\'[data-hotaru]\').shadowRoot.addEventListener(\'hotaru:report\', (e) => resolve(e.detail), { once: true }))');
    console.log('\nInside view of the weak fixture: ' + inside.score.score + ' ' + inside.score.grade + ', ' + inside.requests + ' requests, ' + Math.round(inside.durationMs / 1000) + ' s\n' + summary(inside));
    await sitePage.shot('panel-report.png', false);
    const status = (id) => inside.results.find((r) => r.id === id).status;
    for (const id of ['headers.csp', 'exposure.files', 'exposure.secrets', 'content.forms']) { expect(status(id) === 'fail', 'fixture: ' + id + ' fails'); }
    for (const id of ['content.cookies', 'content.storage', 'content.frames', 'scripts.libraries', 'scripts.sinks', 'exposure.sourcemaps']) { expect(status(id) === 'warn', 'fixture: ' + id + ' warns (' + status(id) + ')'); }
    expect(inside.results.find((r) => r.id === 'content.surface').data.nonSemantic >= 1, 'fixture: script-only clickable element counted');
    expect(!JSON.stringify(inside).includes('typed-by-visitor') && !JSON.stringify(inside).includes('FIXTUREfixture'), 'report holds no form values and no secret values');

    // 3. A short runtime watch, and the PDF built in the page.
    const watch = await sitePage.evaluate('(async () => { setTimeout(() => { const f = document.createElement(\'iframe\'); f.src = \'https://late.example.org/\'; f.style.cssText = \'position:absolute;left:-9999px;width:1px;height:1px\'; document.body.appendChild(f); new Image().src = \'https://hanstrackr.com/p.gif\'; }, 500); return Hotaru.scan({ profile: \'deep\', external: false, limits: { monitorSeconds: 4, maxPages: 3 }, only: [\'runtime.monitor\'] }); })()');
    const rt = watch.results[0];
    console.log('\nRuntime watch: ' + rt.status + ' ' + rt.severity + ' - ' + rt.summary + '\n  ' + rt.evidence.join('\n  '));
    expect(rt.status === 'fail' && /hanstrackr/.test(rt.evidence.join(' ')) && /hidden third-party frame/.test(rt.evidence.join(' ')), 'runtime watch catches a late beacon to a listed domain and a hidden frame');
    const b64 = await sitePage.evaluate(`(() => { const bytes = Hotaru.buildPdf(${JSON.stringify(inside)}); let s = ''; for (let i = 0; i < bytes.length; i += 8192) { s += String.fromCharCode.apply(null, bytes.subarray(i, i + 8192)); } return btoa(s); })()`);
    fs.writeFileSync(path.join(outDir, 'report.pdf'), Buffer.from(b64, 'base64'));
    fs.writeFileSync(path.join(outDir, 'report.json'), JSON.stringify(inside, null, 2));
    expect(Buffer.from(b64, 'base64').subarray(0, 5).toString() === '%PDF-', 'PDF built in the browser (' + Math.round(b64.length * 0.75 / 1024) + ' KB)');

    // 4. Share link, comparison and the other exports, in the real browser.
    const extras = await sitePage.evaluate(`(async () => {
        const report = ${JSON.stringify(inside)};
        const link = await Hotaru.shareLink(report, 'https://hotaru.example/');
        const back = await Hotaru.reportFromLink(link.slice(link.indexOf('#')));
        const diff = Hotaru.compareReports(report, back);
        const root = document.querySelector('[data-hotaru]').shadowRoot;
        return { length: link.length, sameScore: back.score.score === report.score.score, shared: back.shared === true, results: back.results.length, stillOpen: diff.stillOpen.length, introduced: diff.introduced.length,
            sarif: Hotaru.buildSarif(report).runs[0].results.length, csv: Hotaru.buildCsv(report).split('\\r\\n').length, prompt: Hotaru.buildPrompt(report).length,
            buttons: Array.from(root.querySelectorAll('.ht-buttons button, .ht-buttons label')).map((b) => b.textContent) };
    })()`);
    console.log('\nShare link: ' + extras.length + ' characters. Buttons: ' + extras.buttons.join(' | '));
    expect(extras.sameScore && extras.shared && extras.results === inside.results.length && extras.length < 24000, 'a share link carries the whole report and decodes to the same score');
    expect(extras.introduced === 0 && extras.stillOpen > 5, 'comparing a report with itself shows nothing new');
    expect(extras.sarif > 5 && extras.csv > 40 && extras.prompt > 500, 'SARIF, CSV and the fix prompt are produced');
    expect(extras.buttons.length >= 7 && !extras.buttons.includes('Print'), 'the panel shows the export, share and compare buttons, without Print');
    for (const id of ['runtime.serviceworkers', 'exposure.cms', 'content.consent']) { expect(inside.results.find((r) => r.id === id).status !== 'error', 'new check runs: ' + id + ' (' + inside.results.find((r) => r.id === id).status + ')'); }

    const appProblems = problems.filter((p) => !/net::ERR|Failed to load resource|Mixed Content|blocked by CORS policy|late\.example|hanstrackr|example\.net|aff\.example/.test(p));
    expect(appProblems.length === 0, 'no script errors or CSP violations' + (appProblems.length ? ':\n     ' + appProblems.join('\n     ') : ''));
} catch (e) {
    console.error('FAIL ' + e.stack);
    failed = true;
} finally {
    chrome.kill();
    app.close();
    site.close();
}
console.log('\nScreenshots and report.pdf are in ' + outDir);
process.exit(failed ? 1 : 0);
