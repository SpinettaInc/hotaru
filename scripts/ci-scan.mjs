#!/usr/bin/env node
// Runs a Hotaru scan from the command line, for CI. It opens the address in
// headless Chrome, runs the scanner inside that page (the inside view) and
// exits with 1 when the result is below what you asked for.
//
//   node scripts/ci-scan.mjs https://staging.example.com \
//        --profile standard --authorized --min-score 70 --fail-on high \
//        --json report.json --sarif report.sarif --pdf report.pdf --csv report.csv
//
//   --profile     quick | standard | deep            (default standard)
//   --authorized  you may test this site: enables the file probes
//   --external    allow lookups at public services   (off by default: CI runners share IP rate limits)
//   --min-score   fail when the score is lower than this
//   --fail-on     fail when a finding of this severity or worse exists: critical | high | medium | low
//   --timeout     seconds to wait for the scan       (default 900)
//
// Exit codes: 0 passed, 1 below the threshold, 2 the scan could not run.
// Needs Google Chrome or Chromium, and Node 22 or later.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { buildSarif, buildCsv } from '../src/core/exports.js';
import { buildPdf } from '../src/core/report/report.js';

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const args = process.argv.slice(2);
const flag = (name) => args.includes('--' + name);
const value = (name, fallback) => { const i = args.indexOf('--' + name); return i >= 0 && args[i + 1] ? args[i + 1] : fallback; };
const url = args.find((a) => /^https?:\/\//.test(a));
if (!url) {
    console.error('Usage: node scripts/ci-scan.mjs <url> [--profile standard] [--authorized] [--external] [--min-score N] [--fail-on high] [--json f] [--sarif f] [--pdf f] [--csv f]');
    process.exit(2);
}
const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const failOn = value('fail-on', '');
if (failOn && !SEVERITIES.includes(failOn)) { console.error('--fail-on must be one of ' + SEVERITIES.join(', ')); process.exit(2); }
const options = { profile: value('profile', 'standard'), authorized: flag('authorized'), external: flag('external') };

const chromeBin = process.env.CHROME_BIN || ['google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser'].find((b) => process.env.PATH.split(':').some((p) => fs.existsSync(path.join(p, b))));
if (!chromeBin) { console.error('Chrome or Chromium was not found. Set CHROME_BIN.'); process.exit(2); }
const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hotaru-ci-'));
const chrome = spawn(chromeBin, ['--headless=new', '--remote-debugging-port=0', '--user-data-dir=' + profileDir, '--no-first-run', '--window-size=1280,1600', ...(process.env.CI ? ['--no-sandbox'] : []), 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });

let report;
try {
    const wsUrl = await new Promise((resolve, reject) => {
        let err = '';
        chrome.stderr.on('data', (d) => { err += d; const m = err.match(/DevTools listening on (ws:\/\/\S+)/); if (m) { resolve(m[1]); } });
        setTimeout(() => reject(new Error('Chrome did not start')), 30000);
    });
    const ws = new WebSocket(wsUrl);
    await new Promise((resolve, reject) => { ws.addEventListener('open', resolve); ws.addEventListener('error', reject); });
    let seq = 0;
    const waiting = new Map();
    const loaded = [];
    ws.addEventListener('message', (m) => {
        const msg = JSON.parse(m.data);
        if (msg.id && waiting.has(msg.id)) { waiting.get(msg.id)(msg); waiting.delete(msg.id); }
        if (msg.method === 'Page.loadEventFired') { loaded.forEach((fn) => fn()); }
    });
    const send = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
        const id = ++seq;
        waiting.set(id, (msg) => (msg.error ? reject(new Error(method + ': ' + msg.error.message)) : resolve(msg.result)));
        ws.send(JSON.stringify({ id, method, params, sessionId }));
    });
    const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
    const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
    const s = (method, params) => send(method, params, sessionId);
    await s('Page.enable');
    await s('Runtime.enable');
    const onLoad = new Promise((resolve) => loaded.push(resolve));
    const nav = await s('Page.navigate', { url });
    if (nav.errorText) { throw new Error('Could not open ' + url + ': ' + nav.errorText); }
    await Promise.race([onLoad, new Promise((resolve) => setTimeout(resolve, 30000))]);
    // Give scripts that load after the page a moment to arrive, so they are in the inventory.
    await new Promise((resolve) => setTimeout(resolve, 2000));
    const evaluate = async (expression, seconds) => {
        const r = await s('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true, timeout: seconds * 1000 });
        if (r.exceptionDetails) { throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text); }
        return r.result.value;
    };
    // Evaluated by the debugger, which the page's Content-Security-Policy does not restrict.
    await evaluate(fs.readFileSync(path.join(root, 'public', 'hotaru.js'), 'utf8') + '\n;typeof window.Hotaru', 60);
    report = JSON.parse(await evaluate('window.Hotaru.scan(' + JSON.stringify(options) + ').then((r) => JSON.stringify(r))', Number(value('timeout', '900'))));
} catch (e) {
    console.error('The scan could not run: ' + e.message);
    chrome.kill();
    process.exit(2);
}
chrome.kill();
// Chrome may still be writing its profile as it exits, so a failed clean-up is not an error.
try { fs.rmSync(profileDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch (e) { /* left for the system to clear */ }

const write = (name, content) => { const file = value(name, ''); if (file) { fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true }); fs.writeFileSync(file, content); console.log('wrote ' + file); } };
write('json', JSON.stringify(report, null, 2));
write('sarif', JSON.stringify(buildSarif(report), null, 2));
write('csv', buildCsv(report));
write('pdf', buildPdf(report));

const s = report.score;
console.log('\n' + report.target.host + ': score ' + s.score + ' of 100, grade ' + s.grade + (s.partial ? ' (partial)' : '') + ', ' + s.counted + ' checks counted (' + s.coverage + '% of the list)');
console.log(SEVERITIES.map((sev) => s.counts[sev] + ' ' + sev).join(', '));
for (const id of report.priorities.slice(0, 10)) {
    const r = report.results.find((x) => x.id === id);
    console.log('  ' + r.severity.toUpperCase().padEnd(8) + ' ' + r.title + ': ' + r.summary.slice(0, 120));
}
const reasons = [];
const minScore = Number(value('min-score', '0'));
if (s.score === null || s.score < minScore) { reasons.push('score ' + s.score + ' is below ' + minScore); }
if (failOn) {
    const worse = SEVERITIES.slice(0, SEVERITIES.indexOf(failOn) + 1).filter((sev) => s.counts[sev] > 0);
    if (worse.length) { reasons.push('findings at ' + worse.join(', ') + ' severity'); }
}
if (reasons.length) { console.error('\nFAILED: ' + reasons.join('; ')); process.exit(1); }
console.log('\nPassed.');
