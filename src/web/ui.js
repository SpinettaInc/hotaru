// The scanner interface: a start form, a progress view and the report.
// Used by the web app and by the on-page panel. All DOM is built with
// createElement and textContent, so it works under Trusted Types and a strict CSP.

import { scan, downloadPdf, downloadJson, downloadCsv, downloadSarif, shareLink, reportFromLink, buildPrompt, compareReports, PROFILES, CATEGORIES, DEFAULT_VIEWER } from '../index.js';
import { normalizeTarget } from '../core/util.js';
import { EXTERNAL_SERVICES } from '../core/checks/external.js';
import { translator } from './i18n.js';

const SVG = 'http://www.w3.org/2000/svg';
const STATUS_LABEL = { fail: 'Fail', warn: 'Warning', pass: 'Pass', info: 'Info', skip: 'Not checked', error: 'Error' };

export function h(doc, tag, attrs, ...children) {
    const el = doc.createElement(tag);
    for (const [key, value] of Object.entries(attrs || {})) {
        if (value === false || value === null || value === undefined) { continue; }
        if (key === 'class') {
            el.className = value;
        } else if (key === 'style') {
            // Through the CSSOM, which a strict style-src allows. A style attribute would be blocked.
            el.style.cssText = value;
        } else if (key.startsWith('on')) {
            el.addEventListener(key.slice(2), value);
        } else if (value === true) {
            el.setAttribute(key, '');
        } else {
            el.setAttribute(key, value);
        }
    }
    for (const child of children.flat()) {
        if (child === null || child === undefined || child === false) { continue; }
        el.appendChild(typeof child === 'string' || typeof child === 'number' ? doc.createTextNode(String(child)) : child);
    }
    return el;
}

function tone(score) {
    if (score === null) { return 'none'; }
    if (score >= 85) { return 'good'; }
    if (score >= 55) { return 'mid'; }
    return 'bad';
}

function ring(doc, score, tr) {
    const svg = doc.createElementNS(SVG, 'svg');
    svg.setAttribute('viewBox', '0 0 120 120');
    svg.setAttribute('class', 'ht-ring ht-tone-' + tone(score));
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', score === null ? tr('No score') : tr('Score {n} out of 100', { n: score }));
    const circle = (cls, dash) => {
        const c = doc.createElementNS(SVG, 'circle');
        c.setAttribute('cx', '60');
        c.setAttribute('cy', '60');
        c.setAttribute('r', '52');
        c.setAttribute('class', cls);
        if (dash) { c.setAttribute('stroke-dasharray', dash); }
        svg.appendChild(c);
    };
    const length = 2 * Math.PI * 52;
    circle('ht-ring-track');
    if (score) { circle('ht-ring-value', (length * score) / 100 + ' ' + length); }
    const text = doc.createElementNS(SVG, 'text');
    text.setAttribute('x', '60');
    text.setAttribute('y', '70');
    text.setAttribute('text-anchor', 'middle');
    text.setAttribute('class', 'ht-ring-number');
    text.textContent = score === null ? '-' : String(score);
    svg.appendChild(text);
    return svg;
}

function findingView(doc, r, tr) {
    const body = [h(doc, 'p', { class: 'ht-summary' }, r.summary)];
    if (r.evidence.length) {
        body.push(h(doc, 'ul', { class: 'ht-evidence' }, r.evidence.slice(0, 20).map((e) => h(doc, 'li', null, e))));
        if (r.evidence.length > 20) { body.push(h(doc, 'p', { class: 'ht-muted' }, tr('and {n} more in the JSON export', { n: r.evidence.length - 20 }))); }
    }
    if (r.actions.length) {
        body.push(h(doc, 'h5', null, tr('What to do')));
        body.push(h(doc, 'ol', { class: 'ht-actions' }, r.actions.map((a) => h(doc, 'li', null, a))));
    }
    // Some links come from outside services, so only plain https links are shown.
    const links = r.refs.filter((ref) => /^https:\/\/[a-z0-9.-]+(\/|$)/i.test(String(ref))).slice(0, 3);
    if (links.length) {
        body.push(h(doc, 'p', { class: 'ht-refs' }, links.map((ref) => h(doc, 'a', { href: ref, target: '_blank', rel: 'noopener noreferrer' }, ref.split('/')[2]))));
    }
    return h(doc, 'details', { class: 'ht-finding ht-' + r.status },
        h(doc, 'summary', null,
            h(doc, 'span', { class: 'ht-pill ht-pill-' + r.status }, tr(STATUS_LABEL[r.status])),
            r.status === 'fail' || r.status === 'warn' ? h(doc, 'span', { class: 'ht-pill ht-sev-' + r.severity }, tr(r.severity)) : null,
            h(doc, 'span', { class: 'ht-finding-title' }, r.title)),
        h(doc, 'div', { class: 'ht-finding-body' }, body));
}

/* Writes text to the clipboard and says so on the button for a moment. */
function copyText(win, text, button, tr) {
    // The real label is kept on the button, so a second click while "Copied" shows does not save "Copied" as the label.
    if (!button.dataset.label) { button.dataset.label = button.textContent; }
    const say = (message) => {
        button.textContent = message;
        win.clearTimeout(Number(button.dataset.timer));
        button.dataset.timer = String(win.setTimeout(() => { button.textContent = button.dataset.label; }, 2200));
    };
    if (!win.navigator.clipboard) { say(tr('Copy was blocked by the browser')); return; }
    win.navigator.clipboard.writeText(text).then(() => say(tr('Copied')), () => say(tr('Copy was blocked by the browser')));
}

/* Prints the report on its own. It is moved to the end of <body> for the print, so the rest of the page takes no space. */
function printReport(win, reportNode) {
    const doc = win.document;
    const home = reportNode.parentNode;
    const host = h(doc, 'div', { class: 'ht-root ht-print-host' });
    reportNode.querySelectorAll('details').forEach((d) => { d.open = true; });
    doc.body.appendChild(host);
    host.appendChild(reportNode);
    doc.documentElement.classList.add('ht-printing');
    win.addEventListener('afterprint', () => {
        home.appendChild(reportNode);
        host.remove();
        doc.documentElement.classList.remove('ht-printing');
    }, { once: true });
    win.print();
}

function comparisonView(doc, diff, old, tr) {
    const item = (e) => h(doc, 'li', null, h(doc, 'span', { class: 'ht-pill ht-sev-' + e.severity }, tr(e.severity)), ' ', e.title);
    const delta = diff.delta === null ? '?' : (diff.delta > 0 ? '+' : '') + diff.delta;
    return h(doc, 'div', { class: 'ht-compare' },
        h(doc, 'h3', null, tr('Changes since {date}', { date: String(diff.before.when).slice(0, 10) })),
        h(doc, 'p', { class: 'ht-compare-score ht-tone-' + (diff.delta > 0 ? 'good' : (diff.delta < 0 ? 'bad' : 'none')) }, tr('Score {before} to {after} ({delta})', { before: diff.before.score === null ? '-' : diff.before.score, after: diff.after.score === null ? '-' : diff.after.score, delta })),
        diff.sameSite ? null : h(doc, 'p', { class: 'ht-note ht-note-bad' }, tr('The earlier report is for a different site ({host}).', { host: old.target.host })),
        diff.sameView ? null : h(doc, 'p', { class: 'ht-note' }, tr('One report is an outside view and the other an inside view, so only the checks that ran in both are compared.')),
        diff.introduced.length ? h(doc, 'div', null, h(doc, 'h5', null, tr('New ({n})', { n: diff.introduced.length })), h(doc, 'ul', { class: 'ht-compare-list' }, diff.introduced.map(item))) : null,
        diff.fixed.length ? h(doc, 'div', null, h(doc, 'h5', null, tr('Fixed ({n})', { n: diff.fixed.length })), h(doc, 'ul', { class: 'ht-compare-list' }, diff.fixed.map(item))) : null,
        h(doc, 'p', { class: 'ht-muted' }, tr('Still open: {n}. Compared {compared} checks.', { n: diff.stillOpen.length, compared: diff.compared }),
            diff.scripts.added.length + diff.scripts.changed.length + diff.scripts.removed.length ? ' ' + tr('Scripts: {added} added, {changed} changed, {removed} removed.', { added: diff.scripts.added.length, changed: diff.scripts.changed.length, removed: diff.scripts.removed.length }) : ''),
        diff.scripts.added.concat(diff.scripts.changed).length ? h(doc, 'ul', { class: 'ht-evidence' }, diff.scripts.added.map((s) => h(doc, 'li', null, '+ ' + s)).concat(diff.scripts.changed.map((s) => h(doc, 'li', null, '~ ' + s)))) : null);
}

/* The lines above the buttons: what kind of report this is and what limits it has. */
function reportNotes(doc, report, tr, { embed, banner }) {
    const s = report.score;
    const bad = (text) => h(doc, 'p', { class: 'ht-note ht-note-bad' }, text);
    const notes = [];
    if (banner) { notes.push(bad(tr(banner))); }
    if (report.shared) { notes.push(bad(tr('This report was opened from a link. It was not produced by a scan in this browser, and the link could have been edited.'))); }
    if (s.capped) { notes.push(bad(tr(s.capReason))); }
    if (report.cancelled) { notes.push(bad(tr('The scan was cancelled, so this report is partial.'))); }
    if (report.mode === 'remote') {
        // The link sits where {link} is, which is a different place in each language.
        const [before, after] = tr('{link} to check the rest.').split('{link}');
        notes.push(h(doc, 'p', { class: 'ht-note' },
            tr('This is the outside view: DNS, email, certificates and public services. A browser cannot read another site\'s headers, scripts or cookies. '),
            ...(embed ? [] : [before, h(doc, 'a', { href: '#inside' }, tr('Scan from inside the site')), after])));
    }
    if (tr.translated) { notes.push(h(doc, 'p', { class: 'ht-muted' }, tr('Findings and fix steps are in English.'))); }
    return notes;
}

/* The buttons under the score: downloads, print, share and compare. Returns the nodes to place there. */
function reportActions(doc, report, tr, { embed, onAgain, getReportNode }) {
    const win = doc.defaultView;
    const compareSlot = h(doc, 'div', null);
    const message = h(doc, 'p', { class: 'ht-muted ht-message', 'aria-live': 'polite' }, '');
    const picker = h(doc, 'input', { type: 'file', accept: '.json,application/json', class: 'ht-file', 'aria-label': tr('Compare with an earlier report'), onchange: () => {
        const file = picker.files && picker.files[0];
        if (!file) { return; }
        file.text().then((text) => {
            const old = JSON.parse(text);
            const usable = old && Array.isArray(old.results) && old.target && typeof old.target.host === 'string' && old.score && 'score' in old.score && typeof old.finishedAt === 'string';
            if (!usable) { throw new Error('not a report'); }
            compareSlot.textContent = '';
            compareSlot.appendChild(comparisonView(doc, compareReports(old, report), old, tr));
            message.textContent = '';
        }).catch(() => { message.textContent = tr('That file is not a Hotaru JSON report.'); });
        picker.value = '';
    } });
    const small = (label, onclick) => h(doc, 'button', { class: 'ht-btn ht-btn-small', type: 'button', onclick }, tr(label));
    const share = (e) => {
        const button = e.currentTarget;
        // A link has to open somewhere that can show a report. In the panel that is the Hotaru site, not the page being scanned.
        const base = (win.Hotaru && win.Hotaru.shareBase) || (embed ? DEFAULT_VIEWER : win.location.href);
        shareLink(report, base).then((link) => {
            copyText(win, link, button, tr);
            message.textContent = tr('The link holds the whole report, including host names and paths. Send it only to people who may see them.');
        }, (err) => { message.textContent = tr(err.message); });
    };
    return [
        h(doc, 'div', { class: 'ht-buttons' },
            h(doc, 'button', { class: 'ht-btn ht-btn-primary', type: 'button', onclick: () => downloadPdf(report, win) }, tr('Download PDF report')),
            // Not offered for a report that came in a link: its text could have been written by anyone.
            report.shared ? null : h(doc, 'button', { class: 'ht-btn', type: 'button', 'data-action': 'prompt', onclick: (e) => copyText(win, buildPrompt(report), e.currentTarget, tr) }, tr('Copy fix prompt for an AI assistant')),
            onAgain ? h(doc, 'button', { class: 'ht-btn', type: 'button', onclick: onAgain }, tr('New scan')) : null),
        h(doc, 'div', { class: 'ht-buttons ht-buttons-small' },
            small('JSON', () => downloadJson(report, win)),
            small('CSV', () => downloadCsv(report, win)),
            small('SARIF', () => downloadSarif(report, win)),
            // The panel lives in a shadow root on someone else's page, where a print stylesheet cannot hide that page.
            embed ? null : small('Print', () => printReport(win, getReportNode())),
            h(doc, 'button', { class: 'ht-btn ht-btn-small', type: 'button', 'data-action': 'share', onclick: share }, tr('Copy share link')),
            h(doc, 'label', { class: 'ht-btn ht-btn-small ht-file-label' }, tr('Compare with an earlier report'), picker)),
        message,
        compareSlot
    ];
}

/*
 * Builds the report view.
 *   onAgain  called by the "New scan" button
 *   embed    true inside the on-page panel (no print, no link to the page's sections)
 *   lang     interface language, defaults to the page's
 *   banner   a line shown at the top, for sample reports
 */
export function renderReport(doc, report, { onAgain, embed, lang, banner } = {}) {
    const tr = translator(lang || doc.documentElement.lang);
    const s = report.score;
    const byId = new Map(report.results.map((r) => [r.id, r]));
    const top = report.priorities.slice(0, 6).map((id) => byId.get(id));
    const order = ['fail', 'warn', 'error', 'pass', 'info', 'skip'];

    const root = h(doc, 'div', { class: 'ht-report' },
        h(doc, 'div', { class: 'ht-score' },
            ring(doc, s.score, tr),
            h(doc, 'div', { class: 'ht-score-text' },
                h(doc, 'p', { class: 'ht-grade ht-tone-' + tone(s.score) }, tr('Grade {grade}', { grade: s.grade }), s.partial ? h(doc, 'span', { class: 'ht-partial' }, tr('partial: {n}% of checks', { n: s.coverage })) : null),
                h(doc, 'p', { class: 'ht-target' }, report.target.host),
                h(doc, 'p', { class: 'ht-counts' },
                    ['critical', 'high', 'medium', 'low'].map((sev) => h(doc, 'span', { class: 'ht-count' + (s.counts[sev] ? ' ht-sev-' + sev : '') }, tr('{n} ' + sev, { n: s.counts[sev] })))),
                h(doc, 'p', { class: 'ht-muted' }, tr('{counted} checks counted, {coverage}% of the full list. {requests} requests in {seconds} s, all from this browser.', { counted: s.counted, coverage: s.coverage, requests: report.requests, seconds: Math.max(1, Math.round(report.durationMs / 1000)) })))),
        reportNotes(doc, report, tr, { embed, banner }),
        reportActions(doc, report, tr, { embed, onAgain, getReportNode: () => root }),
        h(doc, 'h3', null, tr('What to fix first')),
        top.length
            ? h(doc, 'ol', { class: 'ht-top' }, top.map((r) => h(doc, 'li', null,
                h(doc, 'span', { class: 'ht-pill ht-sev-' + r.severity }, tr(r.severity)), ' ',
                h(doc, 'strong', null, r.title),
                h(doc, 'span', { class: 'ht-top-action' }, r.actions[0] || r.summary))))
            : h(doc, 'p', { class: 'ht-muted' }, tr('Nothing needs fixing in the checks that ran.')),
        h(doc, 'h3', null, tr('Score by area')),
        h(doc, 'div', { class: 'ht-areas' }, s.categories.map((c) => h(doc, 'div', { class: 'ht-area' },
            h(doc, 'span', { class: 'ht-area-name' }, tr(c.title), c.skipped && c.score !== null ? h(doc, 'span', { class: 'ht-muted' }, ' (' + tr('{n} not run', { n: c.skipped }) + ')') : null),
            h(doc, 'span', { class: 'ht-bar' }, h(doc, 'span', { class: 'ht-bar-fill ht-tone-' + tone(c.score), style: 'width:' + (c.score || 0) + '%' })),
            h(doc, 'span', { class: 'ht-area-score' }, c.score === null ? tr('n/a') : String(c.score))))),
        h(doc, 'h3', null, tr('All findings')),
        CATEGORIES.map((category) => {
            const mine = report.results.filter((r) => r.category === category.id).sort((a, b) => order.indexOf(a.status) - order.indexOf(b.status));
            if (!mine.length) { return null; }
            return h(doc, 'section', { class: 'ht-category' },
                h(doc, 'h4', null, tr(category.title)),
                mine.map((r) => findingView(doc, r, tr)));
        }));
    return root;
}

/*
 * Mounts the scanner into `root`.
 *   askTarget  true shows a field for the domain (web app); false scans the current page (panel)
 *   embed      true inside the on-page panel
 *   lang       interface language, defaults to the page's
 *   fromLink   true to open a report carried in the page address (#r=...) when there is one
 *   scan       the function that runs the scan; only tests replace it
 */
export function createScannerUi(root, { win = window, askTarget = true, embed = false, lang, fromLink = false, scan: runScan = scan } = {}) {
    const doc = win.document;
    const tr = translator(lang || doc.documentElement.lang);
    let controller = null;
    let stopped = false;

    const show = (...nodes) => {
        root.textContent = '';
        nodes.flat().forEach((n) => n && root.appendChild(n));
    };

    function showReport(report, options) {
        show(renderReport(doc, report, { onAgain: () => form('', options || {}), embed, lang }));
        // Not composed: on someone else's page the event stays inside the panel's shadow root.
        root.dispatchEvent(new win.CustomEvent('hotaru:report', { detail: report, bubbles: true, composed: false }));
    }

    function form(message, previous = {}) {
        // Tells the page around the scanner that the last report is gone.
        root.dispatchEvent(new win.CustomEvent('hotaru:reset', { bubbles: true, composed: false }));
        const target = h(doc, 'input', { class: 'ht-input', type: 'text', name: 'target', placeholder: 'example.com', autocomplete: 'url', spellcheck: 'false', autocapitalize: 'off', value: previous.target || '', 'aria-label': tr('Domain or URL to scan') });
        const profile = previous.profile || 'standard';
        const radios = Object.entries(PROFILES).map(([id, p]) => h(doc, 'label', { class: 'ht-choice' },
            h(doc, 'input', { type: 'radio', name: 'ht-profile', value: id, checked: id === profile }),
            h(doc, 'span', null, h(doc, 'strong', null, tr(p.title)), h(doc, 'span', { class: 'ht-muted' }, tr(p.about)))));
        const authorized = h(doc, 'input', { type: 'checkbox', name: 'authorized', checked: Boolean(previous.authorized) });
        const external = h(doc, 'input', { type: 'checkbox', name: 'external', checked: previous.external !== false });
        const error = h(doc, 'p', { class: 'ht-error', role: 'alert' }, message || '');
        const el = h(doc, 'form', { class: 'ht-form', novalidate: true, onsubmit: (e) => {
            e.preventDefault();
            const chosen = el.querySelector('input[name="ht-profile"]:checked');
            const options = { target: askTarget ? target.value : win.location.href, profile: chosen ? chosen.value : 'standard', authorized: authorized.checked && !authorized.disabled, external: external.checked && !external.disabled };
            try {
                normalizeTarget(options.target);
            } catch (err) {
                error.textContent = tr(err.message);
                target.focus();
                return;
            }
            // The form remembers the boxes as the person left them. A quick scan greys two of them out without unticking them.
            run(options, { ...options, authorized: authorized.checked, external: external.checked });
        } },
        askTarget ? h(doc, 'div', { class: 'ht-row' }, target, h(doc, 'button', { class: 'ht-btn ht-btn-primary', type: 'submit' }, tr('Scan'))) : null,
        error,
        h(doc, 'fieldset', { class: 'ht-choices' }, h(doc, 'legend', null, tr('How thorough')), radios),
        h(doc, 'label', { class: 'ht-check' }, authorized, h(doc, 'span', null, tr('I own this site or have permission to test it. '), h(doc, 'span', { class: 'ht-muted' }, tr('On the site, lets Hotaru request a fixed list of well-known file paths (/.git/HEAD, /.env, backups). From outside, it sends one request with your cookies for that site, to test CORS. Without this it only reads what any visitor is sent.')))),
        h(doc, 'label', { class: 'ht-check' }, external, h(doc, 'span', null, tr('Allow lookups at public services. '), h(doc, 'span', { class: 'ht-muted' }, tr('Your browser sends the domain name to {services}. DNS questions always go to Cloudflare or Google DNS over HTTPS.', { services: EXTERNAL_SERVICES.filter((s) => s.sends !== 'nothing about the site').map((s) => s.name).join(', ') })))),
        askTarget ? null : h(doc, 'button', { class: 'ht-btn ht-btn-primary ht-btn-wide', type: 'submit' }, tr('Scan this page')));
        // A quick scan never probes files or calls public services, so those two choices are switched off for it.
        const sync = () => {
            const chosen = el.querySelector('input[name="ht-profile"]:checked');
            const quick = Boolean(chosen) && chosen.value === 'quick';
            authorized.disabled = quick;
            external.disabled = quick;
            el.classList.toggle('ht-quick', quick);
        };
        el.addEventListener('change', sync);
        sync();
        show(el);
        if (askTarget && !embed && !fromLink) { target.focus({ preventScroll: true }); }
    }

    /* `options` go to the scan. `state` is what the form shows again afterwards. */
    async function run(options, state = options) {
        if (stopped) { return; }
        controller = new AbortController();
        const rows = new Map();
        const bar = h(doc, 'span', { class: 'ht-bar-fill ht-tone-glow', style: 'width:2%' });
        const status = h(doc, 'p', { class: 'ht-progress-text', 'aria-live': 'polite' }, tr('Starting'));
        const list = h(doc, 'ul', { class: 'ht-checklist' });
        const cancel = h(doc, 'button', { class: 'ht-btn', type: 'button', onclick: () => { controller.abort(); cancel.disabled = true; cancel.textContent = tr('Stopping'); } }, tr('Stop and show what was found'));
        show(h(doc, 'div', { class: 'ht-running' },
            h(doc, 'h3', null, tr('Scanning {target}', { target: askTarget ? options.target : win.location.host })),
            h(doc, 'span', { class: 'ht-bar ht-bar-big' }, bar),
            status,
            h(doc, 'p', { class: 'ht-muted' }, tr('The scan runs in this tab. Keep it open. Long scans carry on while you read other tabs, a little slower.')),
            cancel,
            list));
        const onEvent = (event) => {
            if (event.type === 'collect') { status.textContent = tr(event.message, event.values); }
            if (event.type === 'check-start') {
                const row = h(doc, 'li', { class: 'ht-row-running' }, h(doc, 'span', { class: 'ht-dot' }), h(doc, 'span', { class: 'ht-row-title' }, event.title), h(doc, 'span', { class: 'ht-row-note ht-muted' }, ''));
                rows.set(event.id, row);
                list.insertBefore(row, list.firstChild);
            }
            if (event.type === 'check-progress' && rows.has(event.id)) {
                rows.get(event.id).lastChild.textContent = event.message;
                status.textContent = event.message;
            }
            if (event.type === 'check-end') {
                const row = rows.get(event.id);
                row.className = 'ht-row-' + event.result.status;
                row.lastChild.textContent = tr(STATUS_LABEL[event.result.status]);
                bar.style.width = Math.max(2, Math.round((event.done / event.total) * 100)) + '%';
                status.textContent = tr('{done} of {total} checks done', { done: event.done, total: event.total });
            }
        };
        try {
            const report = await runScan({ ...options, window: win, signal: controller.signal, onEvent });
            if (!stopped) { showReport(report, state); }
        } catch (err) {
            if (stopped) { return; }
            form(tr('The scan could not run: ') + (err && err.message ? err.message : String(err)), state);
        }
    }

    form();
    if (fromLink && /^#r=/.test(win.location.hash)) {
        const damaged = () => form(tr('This share link is damaged or cut short, so the report could not be opened.'));
        reportFromLink(win.location.hash).then((report) => { if (!stopped) { (report ? showReport : damaged)(report); } }, () => { if (!stopped) { damaged(); } });
    }
    // stop() is final: the caller is about to put something else in `root`, so nothing more is drawn there.
    return { stop: () => { stopped = true; if (controller) { controller.abort(); } }, showReport };
}
