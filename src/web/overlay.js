// The on-page panel: Hotaru opened on the site being scanned, from a
// bookmarklet, the console or a script tag. It lives in a shadow root so the
// page's CSS cannot restyle it and its own CSS cannot leak out.

import css from './ui.css';
import { createScannerUi, h } from './ui.js';
import { SELF_ATTRIBUTE, setExtensionCookies } from './collect.js';
import { VERSION } from '../core/util.js';
import { translator } from './i18n.js';

const PANEL_CSS = `
:host { all: initial; }
.ht-panel {
    position: fixed; top: 0; right: 0; z-index: 2147483647;
    width: min(480px, 100vw); height: 100vh; height: 100dvh;
    display: flex; flex-direction: column;
    background: #0a0f1f; border-left: 1px solid #26304d;
    box-shadow: -12px 0 40px rgb(0 0 0 / 45%);
}
.ht-panel-head { display: flex; align-items: center; gap: 10px; padding: 14px 18px; border-bottom: 1px solid #26304d; }
.ht-panel-head strong { flex: 1; font-size: 18px; }
.ht-logo { width: 14px; height: 14px; border-radius: 50%; background: #d8f25c; box-shadow: 0 0 14px #d8f25c; }
.ht-panel-body { flex: 1; overflow-y: auto; padding: 18px; }
.ht-panel .ht-ring { width: 110px; height: 110px; }
.ht-panel .ht-grade { font-size: 30px; }
.ht-close { padding: 6px 12px; }
`;

function addStyles(shadow, win, text) {
    // Constructable stylesheets are not subject to the page's style-src policy.
    try {
        const sheet = new win.CSSStyleSheet();
        sheet.replaceSync(text);
        shadow.adoptedStyleSheets = [...shadow.adoptedStyleSheets, sheet];
    } catch (e) {
        const style = win.document.createElement('style');
        style.textContent = text;
        shadow.appendChild(style);
    }
}

let current = null;

/*
 * Opens the panel. `cookies` is the list the browser extension passes in: names and flags of every
 * cookie, including the HttpOnly ones a page script cannot see.
 */
export function open(win = window, { cookies } = {}) {
    if (cookies !== undefined) { setExtensionCookies(cookies); }
    if (current && current.host.isConnected) { return current; }
    const doc = win.document;
    const tr = translator(doc.documentElement.lang);
    const host = doc.createElement('div');
    host.setAttribute(SELF_ATTRIBUTE, '');
    const shadow = host.attachShadow({ mode: 'open' });
    addStyles(shadow, win, css + PANEL_CSS);
    const body = h(doc, 'div', { class: 'ht-panel-body' });
    const close = () => {
        ui.stop();
        host.remove();
        current = null;
    };
    const panel = h(doc, 'div', { class: 'ht-root ht-panel', role: 'dialog', 'aria-label': tr('Hotaru security scanner') },
        h(doc, 'div', { class: 'ht-panel-head' },
            h(doc, 'span', { class: 'ht-logo' }),
            h(doc, 'strong', null, 'Hotaru'),
            h(doc, 'span', { class: 'ht-muted' }, 'v' + VERSION),
            h(doc, 'button', { class: 'ht-btn ht-close', type: 'button', onclick: close }, tr('Close'))),
        body);
    shadow.appendChild(panel);
    (doc.body || doc.documentElement).appendChild(host);
    const ui = createScannerUi(body, { win, askTarget: false, embed: true });
    current = { host, close };
    return current;
}
