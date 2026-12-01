/*! Hotaru security scanner. GPL-3.0-or-later. https://spinetta.tech */
// Public API. Everything here runs in the browser.

import { scan as coreScan, finalizeReport, PROFILES, ALL_CHECKS } from './core/scan.js';
import { buildSarif, buildCsv, buildPrompt, compareReports } from './core/exports.js';
import { encodeShare, decodeShare } from './core/share.js';
import { createNet } from './core/net.js';
import { normalizeTarget, VERSION } from './core/util.js';
import { buildPdf, reportFileName } from './core/report/report.js';
import { CATEGORIES, GRADES } from './core/scoring.js';
import { collectPage, parseHtml } from './web/collect.js';
import { monitor } from './web/monitor.js';

function baselineKey(win) {
    return 'hotaru:baseline:' + win.location.pathname;
}

function loadBaseline(win) {
    try {
        return JSON.parse(win.localStorage.getItem(baselineKey(win)) || 'null');
    } catch (e) {
        return null;
    }
}

function saveBaseline(win, data) {
    try {
        win.localStorage.setItem(baselineKey(win), JSON.stringify(data));
    } catch (e) { /* storage full or blocked */ }
}

/*
 * Scans a site from this browser.
 *   Hotaru.scan()                                   scans the page it is running on
 *   Hotaru.scan({ target: 'example.com' })          scans another site (outside view only)
 *   Hotaru.scan({ profile: 'deep', authorized: true, onEvent })
 * Resolves with the report object.
 */
export async function scan(options = {}) {
    const win = options.window || window;
    const url = normalizeTarget(options.target || win.location.href);
    const onPage = url.origin === win.location.origin;
    const emit = options.onEvent || (() => {});
    let page = null;
    if (onPage) {
        emit({ type: 'collect', message: 'Reading the page' });
        const net = createNet({ signal: options.signal });
        page = await collectPage(win, net, (message, values) => emit({ type: 'collect', message, values }));
    }
    return coreScan({
        ...options,
        target: onPage ? win.location.href : url.href,
        page,
        env: {
            parseHtml,
            monitor: (ms, signal, tick) => monitor(win, ms, signal, tick),
            baseline: onPage ? loadBaseline(win) : null,
            saveBaseline: onPage ? (data) => saveBaseline(win, data) : null,
            scannerOrigin: win.location.origin,
            ...(options.env || {})
        }
    });
}

/* Saves bytes or text as a file, from memory. */
export function download(win, content, name, type) {
    const doc = win.document;
    const blob = new Blob([content], { type });
    const url = URL.createObjectURL(blob);
    const a = doc.createElement('a');
    a.href = url;
    a.download = name;
    a.style.display = 'none';
    doc.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 30000);
}

export function downloadPdf(report, win = window) {
    download(win, buildPdf(report), reportFileName(report, 'pdf'), 'application/pdf');
}

export function downloadJson(report, win = window) {
    download(win, JSON.stringify(report, null, 2), reportFileName(report, 'json'), 'application/json');
}

export function downloadSarif(report, win = window) {
    download(win, JSON.stringify(buildSarif(report), null, 2), reportFileName(report, 'sarif'), 'application/sarif+json');
}

export function downloadCsv(report, win = window) {
    // The byte order mark makes Excel read the file as UTF-8.
    download(win, '\ufeff' + buildCsv(report), reportFileName(report, 'csv'), 'text/csv');
}

// Where share links made in the on-page panel open. Set Hotaru.shareBase to use your own copy of the app.
export const DEFAULT_VIEWER = 'https://hotaru.spinetta.tech/';

/* A link that carries the report in its fragment. Nothing is uploaded. */
export async function shareLink(report, baseUrl) {
    return String(baseUrl).split('#')[0] + '#' + await encodeShare(report);
}

/* The report carried by a link made with shareLink(), or null. */
export function reportFromLink(fragment) {
    return decodeShare(fragment, ALL_CHECKS, finalizeReport);
}

export { buildPdf, reportFileName, buildSarif, buildCsv, buildPrompt, compareReports, finalizeReport, PROFILES, ALL_CHECKS, CATEGORIES, GRADES, VERSION };
