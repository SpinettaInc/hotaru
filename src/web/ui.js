// The scanner interface: a start form, a progress view and the report.
// Used by the web app and by the on-page panel. All DOM is built with
// createElement and textContent, so it works under Trusted Types and a strict CSP.

import { scan, downloadPdf, downloadJson, PROFILES, CATEGORIES } from '../index.js';
import { normalizeTarget, plural } from '../core/util.js';
import { EXTERNAL_SERVICES } from '../core/checks/external.js';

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

function ring(doc, score) {
    const svg = doc.createElementNS(SVG, 'svg');
    svg.setAttribute('viewBox', '0 0 120 120');
    svg.setAttribute('class', 'ht-ring ht-tone-' + tone(score));
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', score === null ? 'No score' : 'Score ' + score + ' out of 100');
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

function findingView(doc, r, open) {
    const body = [h(doc, 'p', { class: 'ht-summary' }, r.summary)];
    if (r.evidence.length) {
        body.push(h(doc, 'ul', { class: 'ht-evidence' }, r.evidence.slice(0, 20).map((e) => h(doc, 'li', null, e))));
        if (r.evidence.length > 20) { body.push(h(doc, 'p', { class: 'ht-muted' }, 'and ' + (r.evidence.length - 20) + ' more in the JSON export')); }
    }
    if (r.actions.length) {
        body.push(h(doc, 'h5', null, 'What to do'));
        body.push(h(doc, 'ol', { class: 'ht-actions' }, r.actions.map((a) => h(doc, 'li', null, a))));
    }
    // Some links come from outside services, so only plain https links are shown.
    const links = r.refs.filter((ref) => /^https:\/\/[a-z0-9.-]+(\/|$)/i.test(String(ref))).slice(0, 3);
    if (links.length) {
        body.push(h(doc, 'p', { class: 'ht-refs' }, links.map((ref) => h(doc, 'a', { href: ref, target: '_blank', rel: 'noopener noreferrer' }, ref.split('/')[2]))));
    }
    return h(doc, 'details', { class: 'ht-finding ht-' + r.status, open },
        h(doc, 'summary', null,
            h(doc, 'span', { class: 'ht-pill ht-pill-' + r.status }, STATUS_LABEL[r.status]),
            r.status === 'fail' || r.status === 'warn' ? h(doc, 'span', { class: 'ht-pill ht-sev-' + r.severity }, r.severity) : null,
            h(doc, 'span', { class: 'ht-finding-title' }, r.title)),
        h(doc, 'div', { class: 'ht-finding-body' }, body));
}

export function renderReport(doc, report, { onAgain, embed } = {}) {
    const s = report.score;
    const byId = new Map(report.results.map((r) => [r.id, r]));
    const top = report.priorities.slice(0, 6).map((id) => byId.get(id));
    const order = ['fail', 'warn', 'error', 'pass', 'info', 'skip'];
    const win = doc.defaultView;

    const notes = [];
    if (s.capped) { notes.push(h(doc, 'p', { class: 'ht-note ht-note-bad' }, s.capReason)); }
    if (report.cancelled) { notes.push(h(doc, 'p', { class: 'ht-note ht-note-bad' }, 'The scan was cancelled, so this report is partial.')); }
    if (report.mode === 'remote') {
        notes.push(h(doc, 'p', { class: 'ht-note' },
            'This is the outside view: DNS, email, certificates and public services. A browser cannot read another site\'s headers, scripts or cookies. ',
            embed ? null : h(doc, 'a', { href: '#inside' }, 'Scan from inside the site'), embed ? null : ' to check the rest.'));
    }

    return h(doc, 'div', { class: 'ht-report' },
        h(doc, 'div', { class: 'ht-score' },
            ring(doc, s.score),
            h(doc, 'div', { class: 'ht-score-text' },
                h(doc, 'p', { class: 'ht-grade ht-tone-' + tone(s.score) }, 'Grade ' + s.grade, s.partial ? h(doc, 'span', { class: 'ht-partial' }, 'partial: ' + s.coverage + '% of checks') : null),
                h(doc, 'p', { class: 'ht-target' }, report.target.host),
                h(doc, 'p', { class: 'ht-counts' },
                    ['critical', 'high', 'medium', 'low'].map((sev) => h(doc, 'span', { class: 'ht-count' + (s.counts[sev] ? ' ht-sev-' + sev : '') }, s.counts[sev] + ' ' + sev))),
                h(doc, 'p', { class: 'ht-muted' }, s.counted + ' checks counted, ' + s.coverage + '% of the full list. ' + plural(report.requests, 'request') + ' in ' + Math.max(1, Math.round(report.durationMs / 1000)) + ' s, all from this browser.'))),
        notes,
        h(doc, 'div', { class: 'ht-buttons' },
            h(doc, 'button', { class: 'ht-btn ht-btn-primary', type: 'button', onclick: () => downloadPdf(report, win) }, 'Download PDF report'),
            h(doc, 'button', { class: 'ht-btn', type: 'button', onclick: () => downloadJson(report, win) }, 'Download JSON'),
            onAgain ? h(doc, 'button', { class: 'ht-btn', type: 'button', onclick: onAgain }, 'New scan') : null),
        h(doc, 'h3', null, 'What to fix first'),
        top.length
            ? h(doc, 'ol', { class: 'ht-top' }, top.map((r) => h(doc, 'li', null,
                h(doc, 'span', { class: 'ht-pill ht-sev-' + r.severity }, r.severity), ' ',
                h(doc, 'strong', null, r.title),
                h(doc, 'span', { class: 'ht-top-action' }, r.actions[0] || r.summary))))
            : h(doc, 'p', { class: 'ht-muted' }, 'Nothing needs fixing in the checks that ran.'),
        h(doc, 'h3', null, 'Score by area'),
        h(doc, 'div', { class: 'ht-areas' }, s.categories.map((c) => h(doc, 'div', { class: 'ht-area' },
            h(doc, 'span', { class: 'ht-area-name' }, c.title, c.skipped && c.score !== null ? h(doc, 'span', { class: 'ht-muted' }, ' (' + c.skipped + ' not run)') : null),
            h(doc, 'span', { class: 'ht-bar' }, h(doc, 'span', { class: 'ht-bar-fill ht-tone-' + tone(c.score), style: 'width:' + (c.score || 0) + '%' })),
            h(doc, 'span', { class: 'ht-area-score' }, c.score === null ? 'n/a' : String(c.score))))),
        h(doc, 'h3', null, 'All findings'),
        CATEGORIES.map((category) => {
            const mine = report.results.filter((r) => r.category === category.id).sort((a, b) => order.indexOf(a.status) - order.indexOf(b.status));
            if (!mine.length) { return null; }
            return h(doc, 'section', { class: 'ht-category' },
                h(doc, 'h4', null, category.title),
                mine.map((r) => findingView(doc, r, false)));
        }));
}

/*
 * Mounts the scanner into `root`.
 *   askTarget  true shows a field for the domain (web app); false scans the current page (panel)
 */
export function createScannerUi(root, { win = window, askTarget = true, embed = false } = {}) {
    const doc = win.document;
    let controller = null;

    const show = (...nodes) => {
        root.textContent = '';
        nodes.flat().forEach((n) => n && root.appendChild(n));
    };

    function form(message, previous = {}) {
        const target = h(doc, 'input', { class: 'ht-input', type: 'text', name: 'target', placeholder: 'example.com', autocomplete: 'url', spellcheck: 'false', autocapitalize: 'off', value: previous.target || '', 'aria-label': 'Domain or URL to scan' });
        const profile = previous.profile || 'standard';
        const radios = Object.entries(PROFILES).map(([id, p]) => h(doc, 'label', { class: 'ht-choice' },
            h(doc, 'input', { type: 'radio', name: 'ht-profile', value: id, checked: id === profile }),
            h(doc, 'span', null, h(doc, 'strong', null, p.title), h(doc, 'span', { class: 'ht-muted' }, p.about))));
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
                error.textContent = err.message;
                target.focus();
                return;
            }
            run(options);
        } },
        askTarget ? h(doc, 'div', { class: 'ht-row' }, target, h(doc, 'button', { class: 'ht-btn ht-btn-primary', type: 'submit' }, 'Scan')) : null,
        error,
        h(doc, 'fieldset', { class: 'ht-choices' }, h(doc, 'legend', null, 'How thorough'), radios),
        h(doc, 'label', { class: 'ht-check' }, authorized, h(doc, 'span', null, 'I own this site or have permission to test it. ', h(doc, 'span', { class: 'ht-muted' }, 'Lets Hotaru request a fixed list of well-known file paths (/.git/HEAD, /.env, backups) when it runs on the site. Without this it only reads what any visitor is sent.'))),
        h(doc, 'label', { class: 'ht-check' }, external, h(doc, 'span', null, 'Allow lookups at public services. ', h(doc, 'span', { class: 'ht-muted' }, 'Your browser sends the domain name to ' + EXTERNAL_SERVICES.map((s) => s.name).join(', ') + '. DNS questions always go to Cloudflare or Google DNS over HTTPS.'))),
        askTarget ? null : h(doc, 'button', { class: 'ht-btn ht-btn-primary ht-btn-wide', type: 'submit' }, 'Scan this page'));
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
        if (askTarget && !embed) { target.focus({ preventScroll: true }); }
    }

    async function run(options) {
        controller = new AbortController();
        const rows = new Map();
        const bar = h(doc, 'span', { class: 'ht-bar-fill ht-tone-glow', style: 'width:2%' });
        const status = h(doc, 'p', { class: 'ht-progress-text', 'aria-live': 'polite' }, 'Starting');
        const list = h(doc, 'ul', { class: 'ht-checklist' });
        const cancel = h(doc, 'button', { class: 'ht-btn', type: 'button', onclick: () => { controller.abort(); cancel.disabled = true; cancel.textContent = 'Stopping'; } }, 'Stop and show what was found');
        show(h(doc, 'div', { class: 'ht-running' },
            h(doc, 'h3', null, 'Scanning ' + (askTarget ? options.target : win.location.host)),
            h(doc, 'span', { class: 'ht-bar ht-bar-big' }, bar),
            status,
            h(doc, 'p', { class: 'ht-muted' }, 'The scan runs in this tab. Keep it open. Long scans carry on while you read other tabs, a little slower.'),
            cancel,
            list));
        const onEvent = (event) => {
            if (event.type === 'collect') { status.textContent = event.message; }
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
                row.lastChild.textContent = STATUS_LABEL[event.result.status];
                bar.style.width = Math.max(2, Math.round((event.done / event.total) * 100)) + '%';
                status.textContent = event.done + ' of ' + event.total + ' checks done';
            }
        };
        try {
            const report = await scan({ ...options, window: win, signal: controller.signal, onEvent });
            show(renderReport(doc, report, { onAgain: () => form('', options), embed }));
            // Not composed: on someone else's page the event stays inside the panel's shadow root.
            root.dispatchEvent(new win.CustomEvent('hotaru:report', { detail: report, bubbles: true, composed: false }));
        } catch (err) {
            form('The scan could not run: ' + (err && err.message ? err.message : String(err)), options);
        }
    }

    form();
    return { stop: () => controller && controller.abort() };
}
