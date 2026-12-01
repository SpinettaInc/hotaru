// Puts a scan together: picks the checks, builds the shared context, runs the
// queue and scores the outcome. No DOM access here. The browser layer passes in
// the page snapshot and the functions that need a document.

import { VERSION, normalizeTarget, cleanHost, isIp, redactUrlSecrets } from './util.js';
import { createNet } from './net.js';
import { runChecks, createMemo } from './engine.js';
import { scoreResults, prioritize } from './scoring.js';
import { dnsChecks } from './checks/dns.js';
import { emailChecks } from './checks/email.js';
import { headerChecks } from './checks/headers.js';
import { contentChecks } from './checks/content.js';
import { scriptChecks } from './checks/scriptchecks.js';
import { exposureChecks } from './checks/exposure.js';
import { externalChecks, loadCertificates } from './checks/external.js';
import { deepChecks } from './checks/deep.js';
import { extraChecks } from './checks/extra.js';

export const ALL_CHECKS = [].concat(headerChecks, externalChecks, scriptChecks, contentChecks, exposureChecks, emailChecks, dnsChecks, extraChecks, deepChecks);

export const PROFILES = {
    quick: {
        title: 'Quick', about: 'DNS, email and everything readable from the page. No file probes and no public-service lookups. About 10 seconds.',
        external: false, crawl: false, runtime: false, maxPages: 0, maxSubdomains: 3, ctPages: 1, monitorSeconds: 0
    },
    standard: {
        title: 'Standard', about: 'Adds certificate history, vulnerable-library lookup, file probes and a 20-page crawl. One to three minutes.',
        external: true, crawl: true, runtime: false, maxPages: 20, maxSubdomains: 60, ctPages: 1, monitorSeconds: 0
    },
    deep: {
        title: 'Deep', about: 'Adds a 200-page crawl, up to 400 subdomains and a 60-second runtime watch. Can take 15 minutes or more.',
        external: true, crawl: true, runtime: true, maxPages: 200, maxSubdomains: 400, ctPages: 5, monitorSeconds: 60
    }
};

/* Adds the score and the fix order to a report that has its results. Also used for reports loaded from a link. */
export function finalizeReport(report) {
    report.score = scoreResults(report.results);
    // Coverage is measured against the whole check list, so a run of a few chosen checks is marked partial.
    const full = ALL_CHECKS.filter((c) => c.weight > 0).length;
    report.score.coverage = Math.min(100, Math.round((report.score.counted / full) * 100));
    report.score.partial = report.score.counted / full < 0.5;
    report.priorities = prioritize(report.results).map((r) => r.id);
    return report;
}

/*
 * options:
 *   target       domain or URL (defaults to the current page when a page snapshot is given)
 *   profile      'quick' | 'standard' | 'deep'
 *   authorized   true when the person confirmed they may test the site (enables file probes)
 *   external     false to forbid third-party lookups whatever the profile says
 *   page         snapshot from collectPage(), when Hotaru runs on the scanned origin
 *   env          { parseHtml, monitor, baseline, saveBaseline, scannerOrigin, fetchImpl }
 *   signal       AbortSignal to cancel
 *   onEvent      progress callback
 *   only         list of check ids to run, for tests and custom runs
 *   crawlAsUser  true to crawl with the visitor's cookies (default: anonymous)
 */
export async function scan(options = {}) {
    const env = options.env || {};
    const page = options.page || null;
    const profileName = PROFILES[options.profile] ? options.profile : 'standard';
    const profile = { ...PROFILES[profileName], ...(options.limits || {}) };
    const url = normalizeTarget(options.target || (page && page.url));
    const host = cleanHost(url.hostname);
    const samePage = Boolean(page) && page.origin === url.origin;

    const caps = new Set();
    // DNS and email checks only make sense for a public domain name.
    const publicName = !isIp(host) && host.includes('.') && !/\.(local|localhost|test|internal|lan|home|example)$|^localhost$/.test(host);
    if (options.dns !== false && (publicName || options.dns === true)) { caps.add('dns'); }
    if (samePage) { caps.add('page'); }
    if (profile.external && options.external !== false) { caps.add('external'); }
    if (samePage && options.authorized && profileName !== 'quick') { caps.add('active'); }
    if (samePage && profile.crawl && env.parseHtml) { caps.add('crawl'); }
    if (samePage && profile.runtime && env.monitor) { caps.add('runtime'); }

    const net = createNet({ fetchImpl: env.fetchImpl, signal: options.signal, timeout: options.timeout || 12000, providers: options.dohProviders });
    const ctx = {
        target: { url, host, origin: url.origin },
        page: samePage ? page : null,
        caps,
        net,
        memo: createMemo(),
        signal: options.signal,
        options: {
            maxPages: profile.maxPages,
            maxSubdomains: profile.maxSubdomains,
            ctPages: profile.ctPages,
            monitorSeconds: profile.monitorSeconds,
            crawlAsUser: Boolean(options.crawlAsUser),
            authorized: Boolean(options.authorized) && profileName !== 'quick',
            probeDelay: options.probeDelay === undefined ? 120 : options.probeDelay,
            crawlDelay: options.crawlDelay === undefined ? 200 : options.crawlDelay
        },
        scannerOrigin: env.scannerOrigin || '',
        baseline: env.baseline || null,
        saveBaseline: env.saveBaseline || null,
        parseHtml: env.parseHtml || null,
        monitor: env.monitor || null,
        loadCertificates,
        progress: () => {}
    };

    const checks = options.only ? ALL_CHECKS.filter((c) => options.only.includes(c.id)) : ALL_CHECKS;
    const startedAt = new Date();
    const raw = await runChecks(checks, ctx, { concurrency: options.concurrency || 4, onEvent: options.onEvent });
    // Tokens in query strings (script URLs, form actions, crawled pages) are blanked before anything is kept.
    const results = JSON.parse(redactUrlSecrets(JSON.stringify(raw)));
    const finishedAt = new Date();
    const report = {
        tool: 'Hotaru',
        version: VERSION,
        // The query string is left out: it can hold tokens, and the report gets shared.
        target: { url: url.origin + url.pathname, host, origin: url.origin },
        mode: samePage ? 'page' : 'remote',
        profile: profileName,
        authorized: Boolean(options.authorized),
        capabilities: Array.from(caps),
        cancelled: Boolean(options.signal && options.signal.aborted),
        startedAt: startedAt.toISOString(),
        finishedAt: finishedAt.toISOString(),
        durationMs: finishedAt - startedAt,
        requests: net.stats().requests,
        results
    };
    finalizeReport(report);
    if (options.onEvent) { try { options.onEvent({ type: 'done', report }); } catch (e) { /* listener error */ } }
    return report;
}
