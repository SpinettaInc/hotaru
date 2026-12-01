// Watches the live page for a while and records what it does: requests, scripts
// and frames added after load, CSP violations, and requests that follow typing
// in password or card fields. It never reads what is typed.

import { siteOf, hostOfUrl } from '../core/util.js';
import { SELF_ATTRIBUTE, isSensitiveInput } from './collect.js';

export function monitor(win, durationMs, signal, onTick) {
    const doc = win.document;
    const firstSite = siteOf(win.location.hostname);
    const third = (host) => Boolean(host) && siteOf(host) !== firstSite;
    const seen = { durationMs: 0, requests: [], scripts: [], frames: [], violations: [], sensitive: [], navigations: [] };
    const started = Date.now();
    const typed = [];
    const leaks = new Map();
    const cleanup = [];

    const noteRequest = (url, type, startTime) => {
        if (seen.requests.length < 5000) { seen.requests.push({ url, type }); }
        const host = hostOfUrl(url, win.location.href);
        if (!third(host)) { return; }
        // The most recent key press before the request, so each key press in a fast burst is counted.
        let hit = null;
        for (let i = typed.length - 1; i >= 0 && !hit; i--) {
            if (startTime >= typed[i].at && startTime <= typed[i].at + 1000) { hit = typed[i]; }
        }
        if (hit) {
            const key = host + '|' + hit.field;
            const entry = leaks.get(key) || { host, field: hit.field, count: 0, stamps: new Set() };
            // Count key presses followed by a request, not requests.
            entry.stamps.add(hit.at);
            entry.count = entry.stamps.size;
            leaks.set(key, entry);
        }
    };

    // Requests the browser makes, from the Resource Timing buffer.
    try {
        const po = new win.PerformanceObserver((list) => {
            for (const e of list.getEntries()) { noteRequest(e.name, e.initiatorType, e.startTime); }
        });
        po.observe({ type: 'resource', buffered: false });
        cleanup.push(() => po.disconnect());
    } catch (e) { /* not supported */ }

    // WebSockets and scripted navigation do not appear in Resource Timing.
    const wrap = (owner, name, record) => {
        const original = owner && owner[name];
        if (typeof original !== 'function') { return; }
        try {
            owner[name] = function (...args) {
                try { record(args); } catch (e) { /* recording must never break the page */ }
                return new.target ? new original(...args) : original.apply(this, args);
            };
            owner[name].prototype = original.prototype;
            // Statics such as WebSocket.OPEN are inherited from the original, so page code that reads them keeps working.
            Object.setPrototypeOf(owner[name], original);
            cleanup.push(() => { owner[name] = original; });
        } catch (e) { /* frozen by the page */ }
    };
    wrap(win, 'WebSocket', (args) => noteRequest(String(args[0]), 'websocket', win.performance.now()));
    wrap(win, 'open', (args) => {
        const host = args[0] ? hostOfUrl(String(args[0]), win.location.href) : '';
        if (third(host)) { seen.navigations.push(String(args[0])); }
    });

    // Scripts and frames added after load.
    const noteNode = (node) => {
        if (!node || node.nodeType !== 1) { return; }
        if (node.closest && node.closest('[' + SELF_ATTRIBUTE + ']')) { return; }
        const found = [];
        if (node.tagName === 'SCRIPT' || node.tagName === 'IFRAME') { found.push(node); }
        if (node.querySelectorAll) { found.push(...node.querySelectorAll('script, iframe')); }
        for (const el of found) {
            if (el.hasAttribute(SELF_ATTRIBUTE)) { continue; }
            const src = el.src || '';
            const host = /^https?:/.test(src) ? hostOfUrl(src) : '';
            if (el.tagName === 'SCRIPT') {
                const text = src ? null : el.textContent || '';
                if (src || (text && text.trim())) { seen.scripts.push({ src, host, inline: !src, text, thirdParty: third(host) }); }
            } else {
                const rect = el.getBoundingClientRect();
                const cs = win.getComputedStyle(el);
                seen.frames.push({ src, host, thirdParty: third(host), offscreen: rect.right < -1000 || rect.bottom < -1000, hidden: cs.display === 'none' || cs.visibility === 'hidden' || rect.width <= 2 || rect.height <= 2 });
            }
        }
    };
    try {
        const mo = new win.MutationObserver((records) => {
            for (const record of records) { record.addedNodes.forEach(noteNode); }
        });
        mo.observe(doc.documentElement, { childList: true, subtree: true });
        cleanup.push(() => mo.disconnect());
    } catch (e) { /* not supported */ }

    const listen = (target, type, handler, options) => {
        target.addEventListener(type, handler, options);
        cleanup.push(() => target.removeEventListener(type, handler, options));
    };
    listen(doc, 'securitypolicyviolation', (e) => {
        if (seen.violations.length < 200) { seen.violations.push({ directive: e.effectiveDirective || e.violatedDirective, blocked: e.blockedURI || 'inline' }); }
    });
    // Only the fact that a sensitive field changed is recorded, with a timestamp.
    listen(doc, 'input', (e) => {
        const field = isSensitiveInput(e.target);
        if (field) {
            typed.push({ at: win.performance.now(), field });
            if (typed.length > 200) { typed.shift(); }
        }
    }, true);

    return new Promise((resolve) => {
        let finished = false;
        const finish = () => {
            if (finished) { return; }
            finished = true;
            clearInterval(ticker);
            clearTimeout(timer);
            cleanup.forEach((fn) => { try { fn(); } catch (e) { /* ignore */ } });
            seen.durationMs = Date.now() - started;
            seen.sensitive = Array.from(leaks.values()).map((l) => ({ host: l.host, field: l.field, count: l.count }));
            resolve(seen);
        };
        const ticker = setInterval(() => {
            if (onTick) { onTick(Math.max(0, Math.round((durationMs - (Date.now() - started)) / 1000))); }
        }, 1000);
        const timer = setTimeout(finish, durationMs);
        if (signal) {
            if (signal.aborted) { finish(); }
            signal.addEventListener('abort', finish, { once: true });
        }
    });
}
