// Takes a snapshot of a page for the checks to read. This is the only place
// that touches the document being scanned. It reads; it never changes the page.
//
// Privacy: form values and cookie values are never read. Storage values are matched
// against token patterns in memory and only the key name and the kind of token
// are kept.

import { siteOf, hostOfUrl, sha256Hex, truncate } from '../core/util.js';
import { findSecrets } from '../core/scripts.js';

export const SELF_ATTRIBUTE = 'data-hotaru';

// Set by the browser extension through open(). Held here, not on window, so page scripts cannot read it later.
let extensionCookies = null;
export function setExtensionCookies(list) {
    extensionCookies = Array.isArray(list) ? list : null;
}
// The type values browsers run as JavaScript. Anything else (JSON, templates, import maps) is data.
const SCRIPT_TYPE = /^(?:module|(?:text|application)\/(?:x-)?(?:java|ecma)script|text\/(?:javascript1\.[0-5]|jscript|livescript))$/i;
const CARD_FIELD = /card.?num|cc.?num|ccnum|cardnumber|cvv|cvc|card.?code|security.?code/i;

function abs(url, base) {
    try {
        return new URL(url, base).href;
    } catch (e) {
        return '';
    }
}

function isSensitiveInput(el) {
    if (!el || !el.getAttribute) { return ''; }
    if ((el.getAttribute('type') || '').toLowerCase() === 'password') { return 'password'; }
    const hint = (el.getAttribute('autocomplete') || '') + ' ' + (el.getAttribute('name') || '') + ' ' + (el.id || '');
    return /(^|\s)cc-/.test(hint) || CARD_FIELD.test(hint) ? 'card' : '';
}

export { isSensitiveInput };

/* Every script on the page. Scripts injected by the browser's own extensions are counted and left out. */
function readScripts(context) {
    const { all, baseUrl, third } = context;
    const scripts = [];
    let inlineIndex = 0;
    let extensionScripts = 0;
    for (const el of all('script')) {
        const type = (el.getAttribute('type') || '').split(';')[0].trim();
        if (type && !SCRIPT_TYPE.test(type)) { continue; }
        const srcAttr = el.getAttribute('src');
        const src = srcAttr ? abs(srcAttr, baseUrl) : '';
        // Scripts injected by the scanning person's own browser extensions are not part of the site.
        if (/^(chrome|moz|safari-web)-extension:/.test(src)) { extensionScripts++; continue; }
        const text = src ? null : el.textContent || '';
        if (!src && !text.trim()) { continue; }
        const host = src ? hostOfUrl(src) : '';
        scripts.push({
            src,
            srcAttr: srcAttr || '',
            inline: !src,
            index: src ? 0 : ++inlineIndex,
            text,
            size: text ? text.length : 0,
            host,
            thirdParty: third(host),
            integrity: el.getAttribute('integrity') || '',
            nonce: Boolean(el.nonce || el.getAttribute('nonce')),
            self: el.hasAttribute(SELF_ATTRIBUTE) || /\/hotaru(\.min)?\.m?js(\?|$)/.test(src),
            dynamic: false,
            sha256: ''
        });
    }
    return { scripts, extensionScripts };
}

/* Linked stylesheets. */
function readStyles(context) {
    const { all, baseUrl, third } = context;
    const styles = all('link[rel~="stylesheet"][href]').map((el) => {
        const href = abs(el.getAttribute('href'), baseUrl);
        const host = hostOfUrl(href);
        return { href, host, thirdParty: third(host), integrity: el.getAttribute('integrity') || '' };
    });
    return styles;
}

/* Frames, with whether each is hidden or pushed off screen. Layout is only measured on the live page. */
function readIframes(context) {
    const { all, baseUrl, third, inOwnUi, live, win } = context;
    const iframes = all('iframe').filter((el) => !inOwnUi(el)).map((el) => {
        const src = el.getAttribute('src') ? abs(el.getAttribute('src'), baseUrl) : '';
        const host = /^https?:/.test(src) ? hostOfUrl(src) : '';
        const style = (el.getAttribute('style') || '').replace(/\s/g, '');
        let offscreen = /(left|top|right|bottom|margin-left|margin-top|text-indent):-\d{4,}px/.test(style);
        let hidden = el.hasAttribute('hidden') || /display:none|visibility:hidden|opacity:0(;|$)/.test(style) || ['0', '1'].includes(el.getAttribute('width')) || ['0', '1'].includes(el.getAttribute('height'));
        if (live && win) {
            const rect = el.getBoundingClientRect();
            const cs = win.getComputedStyle(el);
            offscreen = offscreen || rect.right < -1000 || rect.bottom < -1000;
            hidden = hidden || cs.display === 'none' || cs.visibility === 'hidden' || rect.width <= 2 || rect.height <= 2;
        }
        return { src, host, thirdParty: third(host), sandbox: el.hasAttribute('sandbox') ? el.getAttribute('sandbox') : null, referrerPolicy: (el.getAttribute('referrerpolicy') || '').toLowerCase(), hidden, offscreen };
    });
    return iframes;
}

/* Forms: where they post, and whether they hold password or card fields. Values are never read. */
function readForms(context) {
    const { all, baseUrl, third, inOwnUi } = context;
    const forms = all('form').filter((el) => !inOwnUi(el)).map((el) => {
        const action = abs(el.getAttribute('action') || baseUrl, baseUrl);
        const actionHost = hostOfUrl(action);
        const inputs = Array.from(el.querySelectorAll('input, select, textarea'));
        return {
            action,
            actionHost,
            method: (el.getAttribute('method') || 'get').toLowerCase(),
            methodSet: el.hasAttribute('method'),
            insecure: action.startsWith('http://') && !/^(localhost|127\.)/.test(actionHost),
            crossSite: third(actionHost),
            password: inputs.some((i) => isSensitiveInput(i) === 'password'),
            card: inputs.some((i) => isSensitiveInput(i) === 'card'),
            fields: inputs.length
        };
    });
    return forms;
}

/* Resources asked for over plain http on an https page. */
function readMixed(context) {
    const { all, secure } = context;
    const mixed = [];
    if (secure) {
        const look = (selector, attr, active) => {
            for (const el of all(selector)) {
                const url = el.getAttribute(attr) || '';
                if (/^http:\/\//i.test(url) && !/^http:\/\/(localhost|127\.)/i.test(url)) { mixed.push({ tag: el.tagName.toLowerCase(), url, active }); }
            }
        };
        look('script[src]', 'src', true);
        look('link[rel~="stylesheet"][href]', 'href', true);
        look('iframe[src]', 'src', true);
        look('img[src]', 'src', false);
        look('video[src], audio[src], source[src]', 'src', false);
    }
    return mixed;
}

/* Links to other pages of the same site, for the crawler. */
function readLinks(context) {
    const { all, baseUrl, origin } = context;
    const links = [];
    const seenLinks = new Set();
    for (const el of all('a[href]')) {
        const href = abs(el.getAttribute('href'), baseUrl).split('#')[0];
        if (href.startsWith(origin + '/') && !seenLinks.has(href) && links.length < 600) {
            seenLinks.add(href);
            links.push(href);
        }
    }
    return links;
}

/* How many elements carry an inline event handler such as onclick. */
function countInlineHandlers(elements, inOwnUi) {
    let inlineHandlers = 0;
    for (const el of elements.slice(0, 8000)) {
        if (inOwnUi(el)) { continue; }
        for (const attr of Array.from(el.attributes || [])) {
            // inert-on*: how inertDocument() below keeps handlers it must not set for real.
            if (/^(?:inert-)?on[a-z]+$/.test(attr.name)) { inlineHandlers++; break; }
        }
    }
    return inlineHandlers;
}

/*
 * Reads a Document (the live one, or one parsed from fetched HTML) into plain data.
 * With live = true it also measures layout, which a parsed document does not have.
 */
export function snapshotDocument(doc, baseUrl, { live = false, win = null } = {}) {
    const page = new URL(baseUrl);
    const firstSite = siteOf(page.hostname);
    const third = (host) => Boolean(host) && siteOf(host) !== firstSite;
    const all = (selector) => Array.from(doc.querySelectorAll(selector));
    const inOwnUi = (el) => Boolean(el.closest && el.closest('[' + SELF_ATTRIBUTE + ']'));
    const secure = page.protocol === 'https:';

    // One object with what every reader needs, so each takes a single argument.
    const context = { doc, baseUrl, origin: page.origin, third, all, inOwnUi, secure, live, win };
    const { scripts, extensionScripts } = readScripts(context);
    const elements = all('*');
    const meta = (selector) => {
        const el = doc.querySelector(selector);
        return el ? el.getAttribute('content') || '' : '';
    };

    return {
        url: page.href,
        origin: page.origin,
        host: page.hostname.toLowerCase(),
        protocol: page.protocol,
        title: truncate(doc.title || '', 120),
        headers: null,
        html: '',
        metaCsp: meta('meta[http-equiv="Content-Security-Policy" i]'),
        metaReferrer: meta('meta[name="referrer" i]'),
        scripts,
        extensionScripts,
        styles: readStyles(context),
        iframes: readIframes(context),
        forms: readForms(context),
        mixed: readMixed(context),
        inlineHandlers: countInlineHandlers(elements, inOwnUi),
        jsUrls: all('a[href^="javascript:" i]').length,
        links: readLinks(context),
        assets: all('img[src]').slice(0, 40).map((el) => abs(el.getAttribute('src'), baseUrl)),
        cookies: [],
        storage: [],
        libs: [],
        resources: [],
        surface: live && win ? measureSurface(doc, win, elements, inOwnUi) : null
    };
}

/*
 * Counts what a visitor can interact with, including elements that are only
 * clickable because of script or CSS. The method follows the element-detection
 * step of SpiderSapien (arXiv:2609.02532): pointer cursor or a tab stop, visible,
 * and the top element at its own position.
 */
function measureSurface(doc, win, elements, inOwnUi) {
    const SEMANTIC = 'a[href], button, input, select, textarea, summary, label';
    let nonSemantic = 0;
    const examples = [];
    for (const el of elements.slice(0, 4000)) {
        if (inOwnUi(el) || el.matches(SEMANTIC) || el.closest(SEMANTIC)) { continue; }
        const tabStop = el.hasAttribute('tabindex') && el.tabIndex >= 0;
        let pointer = false;
        try {
            // The cursor is inherited, so only the outermost pointer element counts.
            pointer = win.getComputedStyle(el).cursor === 'pointer' && !(el.parentElement && win.getComputedStyle(el.parentElement).cursor === 'pointer');
        } catch (e) { /* detached element */ }
        if (!pointer && !tabStop) { continue; }
        const rect = el.getBoundingClientRect();
        if (rect.width < 2 || rect.height < 2) { continue; }
        const x = rect.left + rect.width / 2;
        const y = rect.top + rect.height / 2;
        if (x >= 0 && y >= 0 && x <= win.innerWidth && y <= win.innerHeight) {
            const top = doc.elementFromPoint(x, y);
            if (top && top !== el && !el.contains(top)) { continue; }
        }
        nonSemantic++;
        if (examples.length < 6) {
            examples.push('<' + el.tagName.toLowerCase() + (el.id ? ' id="' + truncate(el.id, 30) + '"' : '') + (typeof el.className === 'string' && el.className ? ' class="' + truncate(el.className, 40) + '"' : '') + '>');
        }
    }
    return {
        forms: doc.querySelectorAll('form').length,
        inputs: doc.querySelectorAll('input:not([type="hidden"]), select, textarea').length,
        semantic: doc.querySelectorAll('a[href], button').length,
        nonSemantic,
        examples
    };
}

function readLibs(win) {
    const libs = [];
    const add = (name, get) => {
        try {
            const version = get();
            if (typeof version === 'string' && /^\d+\.\d+/.test(version)) { libs.push({ name, version, source: 'page global' }); }
        } catch (e) { /* not present */ }
    };
    const jq = win.jQuery || win.$;
    add('jquery', () => jq.fn.jquery);
    add('jquery-ui', () => jq.ui.version);
    add('bootstrap', () => (win.bootstrap && win.bootstrap.Tooltip.VERSION) || jq.fn.tooltip.Constructor.VERSION);
    add('angularjs', () => win.angular.version.full);
    add(win._ && win._.VERSION && Number(win._.VERSION.split('.')[0]) >= 2 ? 'lodash' : 'underscore', () => win._.VERSION);
    add('moment', () => win.moment.version);
    add('handlebars', () => win.Handlebars.VERSION);
    add('dompurify', () => win.DOMPurify.version);
    add('vue', () => win.Vue.version);
    add('react', () => win.React.version);
    add('backbone', () => win.Backbone.VERSION);
    add('knockout', () => win.ko.version);
    add('ember', () => win.Ember.VERSION);
    add('tinymce', () => win.tinymce.majorVersion + '.' + win.tinymce.minorVersion);
    return libs;
}

async function readCookies(win) {
    try {
        if (win.cookieStore && win.cookieStore.getAll) {
            const list = await win.cookieStore.getAll();
            return list.map((c) => ({ name: c.name, secure: typeof c.secure === 'boolean' ? c.secure : null, sameSite: c.sameSite || null }));
        }
    } catch (e) { /* fall through */ }
    try {
        return win.document.cookie.split(';').map((p) => p.split('=')[0].trim()).filter(Boolean).map((name) => ({ name, secure: null, sameSite: null }));
    } catch (e) {
        return [];
    }
}

function readStorage(win) {
    const out = [];
    for (const area of ['localStorage', 'sessionStorage']) {
        try {
            const store = win[area];
            for (let i = 0; i < store.length && i < 300; i++) {
                const key = store.key(i);
                if (!key || key.startsWith('hotaru:')) { continue; }
                const hit = findSecrets(store.getItem(key) || '')[0];
                if (hit) { out.push({ area, key, kind: hit.kind, severity: hit.kind === 'JSON Web Token' ? 'medium' : hit.severity }); }
            }
        } catch (e) { /* storage blocked */ }
    }
    return out;
}

const CONSENT_TOOLS = [
    ['OneTrust', (w) => w.OneTrust || w.OptanonWrapper], ['Cookiebot', (w) => w.Cookiebot], ['CookieYes', (w) => w.cookieyes || w.getCkyConsent],
    ['Usercentrics', (w) => w.UC_UI || w.usercentrics], ['iubenda', (w) => w._iub], ['Osano', (w) => w.Osano], ['Complianz', (w) => w.cmplz_set_consent || w.complianz],
    ['Didomi', (w) => w.Didomi || w.didomiOnReady], ['Klaro', (w) => w.klaro], ['Termly', (w) => w.Termly], ['a TCF consent tool', (w) => typeof w.__tcfapi === 'function']
];
// Only names that appear after the visitor has answered. OptanonConsent and cookieyes-consent are written on the first page load.
const CONSENT_STORED = /^(OptanonAlertBoxClosed|CookieConsent|euconsent-v2|_iub_cs-|cmplz_|didomi_token|klaro|cookie_consent|cookieconsent_status|osano_consentmanager|termly|uc_user_interaction)/i;

/* Service workers, the CMS behind the page and the state of its consent tool. */
async function readPlatform(win, snap) {
    const doc = win.document;
    const out = { serviceWorkers: [], cacheNames: 0, generator: '', cms: null, consent: { cmp: null, decided: false } };
    try {
        const regs = win.navigator.serviceWorker ? await win.navigator.serviceWorker.getRegistrations() : [];
        out.serviceWorkers = regs.map((r) => ({ scope: r.scope, script: ((r.active || r.waiting || r.installing) || {}).scriptURL || '' }));
    } catch (e) { /* blocked or not a secure page */ }
    try {
        out.cacheNames = win.caches ? (await win.caches.keys()).length : 0;
    } catch (e) { /* blocked */ }
    const meta = doc.querySelector('meta[name="generator" i]');
    out.generator = meta ? truncate(meta.getAttribute('content') || '', 80) : '';
    const sources = snap.scripts.map((s) => s.src).concat(snap.styles.map((s) => s.href)).join(' ');
    if (/wordpress/i.test(out.generator) || /\/wp-(content|includes)\//.test(sources)) {
        out.cms = 'wordpress';
    } else if (/drupal/i.test(out.generator) || win.drupalSettings || win.Drupal || /\/sites\/(default|all)\/|\/core\/misc\/drupal/.test(sources)) {
        out.cms = 'drupal';
    } else if (win.Shopify || /cdn\.shopify\.com/.test(sources)) {
        out.cms = 'shopify';
    }
    for (const [name, test] of CONSENT_TOOLS) {
        let present = false;
        try { present = Boolean(test(win)); } catch (e) { /* guarded property */ }
        if (present) { out.consent.cmp = name; break; }
    }
    let stored = snap.cookies.some((c) => CONSENT_STORED.test(c.name));
    try {
        for (let i = 0; i < win.localStorage.length && !stored; i++) { stored = CONSENT_STORED.test(win.localStorage.key(i) || ''); }
    } catch (e) { /* storage blocked */ }
    out.consent.decided = stored;
    return out;
}

/* Downloads script sources so they can be hashed and analysed. */
async function loadScripts(scripts, origin, net, onProgress) {
    const queue = scripts.filter((s) => !s.self);
    let done = 0;
    async function worker() {
        while (queue.length) {
            const s = queue.shift();
            if (!s.inline) {
                try {
                    const same = s.src.startsWith(origin + '/');
                    const res = await net.text(s.src, same ? { credentials: 'same-origin' } : { mode: 'cors', credentials: 'omit', referrerPolicy: 'no-referrer' }, 15000);
                    if (res.ok && res.text.length < 6000000) {
                        s.text = res.text;
                        s.size = res.text.length;
                    }
                } catch (e) {
                    s.unreadable = true;
                }
            }
            if (s.text) { s.sha256 = await sha256Hex(s.text); }
            done++;
            if (onProgress) { onProgress('Reading scripts: {done} of {total}', { done, total: scripts.length }); }
        }
    }
    await Promise.all([worker(), worker(), worker(), worker()]);
}

/* The full snapshot of the page Hotaru is running on. */
export async function collectPage(win, net, onProgress) {
    const doc = win.document;
    const snap = snapshotDocument(doc, win.location.href, { live: true, win });
    if (onProgress) { onProgress('Reading the page response'); }
    try {
        const res = await net.text(win.location.href, { cache: 'no-store', credentials: 'same-origin' }, 20000);
        snap.headers = {};
        res.headers.forEach((value, name) => { snap.headers[name.toLowerCase()] = value; });
        snap.html = res.text;
    } catch (e) {
        snap.headers = null;
    }
    if (snap.html) {
        // A script tag that is not in the HTML the server sent was added by another script.
        for (const s of snap.scripts) {
            if (!s.inline && s.srcAttr) { s.dynamic = !snap.html.includes(s.srcAttr) && !snap.html.includes(s.srcAttr.replace(/&/g, '&amp;')); }
        }
    }
    snap.cookies = await readCookies(win);
    // The browser extension hands over every cookie with its flags (never the values).
    if (extensionCookies) {
        snap.cookies = extensionCookies.slice(0, 300).map((c) => ({ name: String(c.name || ''), httpOnly: c.httpOnly === true, secure: c.secure === true, sameSite: typeof c.sameSite === 'string' ? c.sameSite.toLowerCase().replace('no_restriction', 'none') : null }));
        snap.cookiesComplete = true;
    }
    Object.assign(snap, await readPlatform(win, snap));
    snap.storage = readStorage(win);
    snap.libs = readLibs(win);
    try {
        snap.resources = win.performance.getEntriesByType('resource').map((r) => ({ url: r.name, host: hostOfUrl(r.name), type: r.initiatorType }));
    } catch (e) {
        snap.resources = [];
    }
    await loadScripts(snap.scripts, snap.origin, net, onProgress);
    return snap;
}

const VOID_TAGS = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'source', 'track', 'wbr']);
const TEXT_TAGS = new Set(['script', 'style', 'textarea', 'title']);
const IMPLIED_END = { li: ['li'], dt: ['dt', 'dd'], dd: ['dt', 'dd'], option: ['option'], optgroup: ['option', 'optgroup'], tr: ['td', 'th', 'tr'], td: ['td', 'th'], th: ['td', 'th'], p: ['p'] };
const BLOCK_TAGS = new Set(['address', 'article', 'aside', 'blockquote', 'div', 'dl', 'fieldset', 'footer', 'form', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'header', 'hr', 'main', 'nav', 'ol', 'pre', 'section', 'table', 'ul']);
const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };
const decode = (text) => text.replace(/&(amp|lt|gt|quot|apos|#39|#x27);/gi, (m, name) => ENTITIES[name.toLowerCase()] || "'");

/*
 * Builds a tree for a crawled page without the browser's HTML parser. A page that enforces Trusted Types
 * refuses DOMParser, innerHTML and document.write. The elements here live in a made-up namespace, so they
 * are plain data: nothing loads, nothing runs, and no Trusted Types rule applies. Selectors and getAttribute
 * work on them as usual, which is all snapshotDocument needs.
 */
export function inertDocument(html, doc) {
    const out = doc.implementation.createHTMLDocument('');
    const stack = [out.body];
    // A quote only starts a quoted span after "=", so an apostrophe in alt=don't cannot swallow the tags after it.
    const tag = /<!--[\s\S]*?(?:-->|$)|<(\/?)([a-zA-Z][^\s/>]*)((?:=\s*(?:"[^"]*"|'[^']*')|[^>])*)>/g;
    let made = 0;
    let m;
    while ((m = tag.exec(html)) && made < 20000) {
        if (!m[2]) { continue; }
        const name = m[2].toLowerCase();
        if (m[1]) {
            // An end tag closes the nearest open element of that name, and whatever was left open inside it.
            for (let i = stack.length - 1; i > 0; i--) {
                if (stack[i].localName === name) { stack.length = i; break; }
            }
            continue;
        }
        let el;
        try {
            el = out.createElementNS('urn:hotaru:inert', name);
        } catch (e) {
            continue;
        }
        const attr = /([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
        let a;
        while ((a = attr.exec(m[3]))) {
            const key = a[1].toLowerCase();
            const value = decode(a[2] !== undefined ? a[2] : a[3] !== undefined ? a[3] : a[4] || '');
            try {
                // Event handlers are stored under another name: they only need to be counted.
                el.setAttribute(/^on[a-z]+$/.test(key) ? 'inert-' + key : key, value);
            } catch (e) { /* a name that is not valid for an attribute */ }
        }
        // HTML lets these be left open: the next one closes the last, and a block element closes an open paragraph.
        const closes = IMPLIED_END[name] || (BLOCK_TAGS.has(name) ? ['p'] : null);
        while (closes && stack.length > 1 && closes.includes(stack[stack.length - 1].localName)) { stack.pop(); }
        stack[stack.length - 1].appendChild(el);
        made++;
        if (TEXT_TAGS.has(name)) {
            const close = new RegExp('</' + name + '[\\s/>]', 'gi');
            close.lastIndex = tag.lastIndex;
            const end = close.exec(html);
            el.textContent = html.slice(tag.lastIndex, end ? end.index : html.length);
            tag.lastIndex = end ? end.index : html.length;
        } else if (!VOID_TAGS.has(name) && !/\/\s*$/.test(m[3]) && stack.length < 500) {
            stack.push(el);
        }
    }
    return out;
}

let parserRefused = false;

/*
 * Reads a crawled page from its HTML text. Nothing in it is loaded or run.
 *   inert  true when the page is known to enforce Trusted Types, so the browser's parser is not even tried
 */
export function parseHtml(html, url, { inert = false } = {}) {
    let doc = null;
    if (!inert && !parserRefused) {
        try {
            doc = new DOMParser().parseFromString(html, 'text/html');
        } catch (e) {
            // Trusted Types are enforced on this page, so the browser's parser is off limits. It is not tried again.
            parserRefused = true;
        }
    }
    return snapshotDocument(doc || inertDocument(html, document), url);
}
