// Runs the checks: a small queue with a concurrency limit, a time limit per
// check, progress events and cancellation. Long scans stay responsive because
// every check is async and the queue yields between them.

import { skip } from './result.js';

/*
 * A check looks like this:
 *   { id, category, title, weight, needs: ['dns' | 'page' | 'active' | 'external' | 'crawl' | 'runtime'],
 *     timeout, run: async (ctx) => result }
 * `needs` lists capabilities. A check whose needs are not all in ctx.caps is
 * skipped with a reason, so the report shows what was not looked at.
 */
const WHY_SKIPPED = {
    dns: 'Needs a public domain name. Local addresses and IP addresses have no DNS or email records to check.',
    page: 'Needs Hotaru to run on the site itself (bookmarklet, console snippet or script tag).',
    active: 'Active probing was not authorised for this scan.',
    external: 'Third-party lookups are switched off.',
    crawl: 'Crawling is switched off in this scan profile.',
    runtime: 'Runtime monitoring is switched off in this scan profile.'
};

function withTimeout(promise, ms, label) {
    let timer;
    const timeout = new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error(label + ' took longer than ' + Math.round(ms / 1000) + ' s')), ms);
    });
    return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

export async function runChecks(checks, ctx, { concurrency = 4, checkTimeout = 30000, onEvent = () => {} } = {}) {
    const results = new Array(checks.length);
    const emit = (event) => { try { onEvent(event); } catch (e) { /* a broken listener must not stop the scan */ } };
    let next = 0;
    let done = 0;

    async function runOne(index) {
        const check = checks[index];
        const base = { id: check.id, category: check.category, title: check.title, weight: check.weight === undefined ? 1 : check.weight, long: Boolean(check.long) };
        const missing = (check.needs || []).filter((need) => !ctx.caps.has(need));
        const started = Date.now();
        let outcome;
        emit({ type: 'check-start', id: check.id, title: check.title, index, total: checks.length });
        if (ctx.signal && ctx.signal.aborted) {
            outcome = skip('Scan cancelled before this check ran.');
        } else if (missing.length) {
            outcome = skip(WHY_SKIPPED[missing[0]] || 'Not available in this scan.');
            outcome.skippedFor = missing[0];
        } else {
            const local = { ...ctx, progress: (message) => emit({ type: 'check-progress', id: check.id, message }) };
            try {
                outcome = await withTimeout(Promise.resolve().then(() => check.run(local)), check.timeout || checkTimeout, check.title);
                // A check that was cut off mid-way may have read its failed requests as findings, so its result is not used.
                // A solo check (the runtime watch) is built to be stopped early and keeps what it saw.
                if (ctx.signal && ctx.signal.aborted && !check.solo) { outcome = skip('Scan cancelled.'); }
            } catch (e) {
                const cancelled = ctx.signal && ctx.signal.aborted;
                outcome = { status: cancelled ? 'skip' : 'error', severity: 'info', summary: cancelled ? 'Scan cancelled.' : 'Could not complete: ' + (e && e.message ? e.message : String(e)), evidence: [], actions: [], refs: [] };
            }
        }
        results[index] = { ...base, ...outcome, durationMs: Date.now() - started };
        done++;
        emit({ type: 'check-end', id: check.id, result: results[index], done, total: checks.length });
    }

    let order = [];
    async function worker() {
        while (next < order.length) {
            const index = order[next++];
            await runOne(index);
            // Let the page paint and handle input between checks.
            await new Promise((resolve) => setTimeout(resolve, 0));
        }
    }

    // Checks marked solo run alone at the end, so their own measurements are not
    // disturbed by requests from the other checks.
    order = checks.map((c, i) => i).filter((i) => !checks[i].solo);
    const solo = checks.map((c, i) => i).filter((i) => checks[i].solo);
    emit({ type: 'start', total: checks.length });
    await Promise.all(Array.from({ length: Math.max(1, Math.min(concurrency, order.length)) }, worker));
    for (const index of solo) { await runOne(index); }
    return results;
}

/* Shares one piece of slow work (a DNS walk, a crawl) between checks. */
export function createMemo() {
    const store = new Map();
    return (key, fn) => {
        if (!store.has(key)) { store.set(key, Promise.resolve().then(fn)); }
        return store.get(key);
    };
}
