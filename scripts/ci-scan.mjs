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
//   --min-score   fail when the score is lower than this (0 to 100)
//   --fail-on     fail when a finding of this severity or worse exists: critical | high | medium | low
//   --timeout     seconds to wait for the scan       (default 900)
//
// Exit codes: 0 passed, 1 below the threshold, 2 wrong usage or the scan could not run.
// Needs Google Chrome or Chromium, and Node 22 or later.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { launchChrome } from './cdp.mjs';
import { buildSarif, buildCsv } from '../src/core/exports.js';
import { buildPdf } from '../src/core/report/report.js';

const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const PROFILES = ['quick', 'standard', 'deep'];
const SWITCHES = ['authorized', 'external'];
const VALUES = ['profile', 'min-score', 'fail-on', 'timeout', 'json', 'sarif', 'pdf', 'csv'];

/* Reads the command line. Throws with a message a person can act on. */
export function parseArgs(argv) {
    const out = { url: '', profile: 'standard', authorized: false, external: false, minScore: 0, failOn: '', timeout: 900, files: {} };
    for (let i = 0; i < argv.length; i++) {
        const arg = argv[i];
        if (!arg.startsWith('--')) {
            if (out.url) { throw new Error('Only one address can be scanned, got "' + out.url + '" and "' + arg + '".'); }
            out.url = arg;
            continue;
        }
        const name = arg.slice(2);
        if (SWITCHES.includes(name)) { out[name] = true; continue; }
        if (!VALUES.includes(name)) { throw new Error('Unknown option ' + arg + '.'); }
        const value = argv[++i];
        if (value === undefined || value.startsWith('--')) { throw new Error(arg + ' needs a value.'); }
        if (name === 'profile') {
            if (!PROFILES.includes(value)) { throw new Error('--profile must be one of ' + PROFILES.join(', ') + '.'); }
            out.profile = value;
        } else if (name === 'fail-on') {
            if (!SEVERITIES.includes(value)) { throw new Error('--fail-on must be one of ' + SEVERITIES.join(', ') + '.'); }
            out.failOn = value;
        } else if (name === 'min-score' || name === 'timeout') {
            const n = Number(value);
            const ok = /^\d+(\.\d+)?$/.test(value) && (name === 'timeout' ? n > 0 : n <= 100);
            if (!ok) { throw new Error(arg + ' must be a number' + (name === 'min-score' ? ' from 0 to 100' : ' of seconds') + ', got "' + value + '".'); }
            out[name === 'min-score' ? 'minScore' : 'timeout'] = n;
        } else {
            out.files[name] = value;
        }
    }
    if (!/^https?:\/\//.test(out.url)) { throw new Error('Give the address to scan, starting with http:// or https://.'); }
    return out;
}

/* Why a report fails the thresholds. An empty list means it passes. */
export function failures(report, { minScore, failOn }) {
    const s = report.score;
    const reasons = [];
    if (s.score === null) {
        reasons.push('no check could be counted, so there is no score');
    } else if (s.score < minScore) {
        reasons.push('score ' + s.score + ' is below ' + minScore);
    }
    if (failOn) {
        const worse = SEVERITIES.slice(0, SEVERITIES.indexOf(failOn) + 1).filter((sev) => s.counts[sev] > 0);
        if (worse.length) { reasons.push('findings at ' + worse.join(', ') + ' severity'); }
    }
    return reasons;
}

async function main() {
    let options;
    try {
        options = parseArgs(process.argv.slice(2));
    } catch (e) {
        console.error(e.message + '\nUsage: node scripts/ci-scan.mjs <url> [--profile standard] [--authorized] [--external] [--min-score N] [--fail-on high] [--json f] [--sarif f] [--pdf f] [--csv f]');
        return 2;
    }
    const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
    let chrome;
    let report;
    try {
        chrome = await launchChrome();
        const tab = await chrome.openTab(options.url);
        // Give scripts that load after the page a moment to arrive, so they are in the inventory.
        await new Promise((resolve) => setTimeout(resolve, 2000));
        // Evaluated by the debugger, which the page's Content-Security-Policy does not restrict.
        await tab.evaluate(fs.readFileSync(path.join(root, 'public', 'hotaru.js'), 'utf8') + '\n;typeof window.Hotaru', 60);
        const scan = { profile: options.profile, authorized: options.authorized, external: options.external };
        report = JSON.parse(await tab.evaluate('window.Hotaru.scan(' + JSON.stringify(scan) + ').then((r) => JSON.stringify(r))', options.timeout));
    } catch (e) {
        console.error('The scan could not run: ' + e.message);
        return 2;
    } finally {
        if (chrome) { await chrome.close(); }
    }

    const outputs = { json: () => JSON.stringify(report, null, 2), sarif: () => JSON.stringify(buildSarif(report), null, 2), csv: () => buildCsv(report), pdf: () => buildPdf(report) };
    for (const [kind, file] of Object.entries(options.files)) {
        fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true });
        fs.writeFileSync(file, outputs[kind]());
        console.log('wrote ' + file);
    }

    const s = report.score;
    console.log('\n' + report.target.host + ': score ' + s.score + ' of 100, grade ' + s.grade + (s.partial ? ' (partial)' : '') + ', ' + s.counted + ' checks counted (' + s.coverage + '% of the list)');
    console.log(SEVERITIES.map((sev) => s.counts[sev] + ' ' + sev).join(', '));
    for (const id of report.priorities.slice(0, 10)) {
        const r = report.results.find((x) => x.id === id);
        console.log('  ' + r.severity.toUpperCase().padEnd(8) + ' ' + r.title + ': ' + r.summary.slice(0, 120));
    }
    const reasons = failures(report, options);
    if (reasons.length) {
        console.error('\nFAILED: ' + reasons.join('; '));
        return 1;
    }
    console.log('\nPassed.');
    return 0;
}

// Only when run as a command, so the tests can import the helpers above.
if (process.argv[1] === fileURLToPath(import.meta.url)) {
    process.exit(await main());
}
