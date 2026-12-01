// Checks on what the page contains: cookies, storage, forms, frames, mixed content.
// They read the snapshot taken by src/web/collect.js and need no network.

import { pass, warn, fail, info, fromIssues } from '../result.js';
import { plural, truncate, unique } from '../util.js';
import { findSecrets } from '../scripts.js';

const SESSION_NAME = /sess|(^|[_-])sid$|auth|token|jwt|login|remember|connect\.sid|logged_in|identity|passport/i;
// Cookies that are meant to be read by script: CSRF tokens, consent state, and the client-side
// identifiers of analytics, payment and chat widgets.
const NOT_SESSION = /csrf|xsrf|consent|cookie_?(notice|banner|policy)|_ga|_gid|_gcl|_fbp|utm|lang|locale|theme|^__stripe|^_hj|^intercom|^ajs_|^amplitude|^mp_|^optimizely|^_cl[cs]k|^hubspot|^__hs|^_pk_|^mf_|^__cf|^_dd_/i;

async function cookies(ctx) {
    const all = ctx.page.cookies || [];
    // A page script only sees cookies without HttpOnly. The browser extension sees every cookie and its flags.
    const complete = Boolean(ctx.page.cookiesComplete);
    const readable = all.filter((c) => c.httpOnly !== true);
    const isSession = (c) => SESSION_NAME.test(c.name) && !NOT_SESSION.test(c.name);
    const issues = [];
    for (const c of readable.filter(isSession)) {
        issues.push({ severity: 'medium', text: 'Cookie "' + c.name + '" looks like a session or login cookie and is readable by JavaScript (no HttpOnly flag).', action: 'Set session cookies with the HttpOnly flag so that injected script cannot steal them.' });
    }
    // Secure and SameSite matter for every cookie, including the HttpOnly ones only the extension can see.
    if (ctx.page.protocol === 'https:') {
        for (const c of all.filter((x) => x.secure === false)) {
            issues.push({ severity: isSession(c) ? 'medium' : 'low', text: 'Cookie "' + c.name + '" is sent without the Secure flag.', action: 'Add the Secure flag to every cookie.' });
        }
    }
    for (const c of all.filter((x) => x.sameSite === 'none' && isSession(x))) {
        issues.push({ severity: 'low', text: 'Cookie "' + c.name + '" uses SameSite=None, so it is sent on requests started by other sites.', action: 'Use SameSite=Lax or Strict unless the cookie must work inside another site.' });
    }
    const note = complete
        ? 'All ' + plural(all.length, 'cookie') + ' and their flags were read through the browser extension, ' + (all.length - readable.length) + ' of them HttpOnly.'
        : 'HttpOnly cookies are hidden from page scripts and are not listed here.';
    if (!issues.length) {
        const seen = complete ? plural(all.length, 'cookie') + ' checked' : plural(readable.length, 'script-readable cookie') + ' checked';
        return pass(all.length ? seen + '. No session cookie is readable by scripts and no flag is missing.' : (complete ? 'No cookies are set for this page.' : 'No cookie that scripts can read is set for this page.'), { evidence: [note] });
    }
    return fromIssues(issues, '', {
        max: 12,
        summary: plural(issues.length, 'cookie issue') + ' across ' + plural(complete ? all.length : readable.length, complete ? 'cookie' : 'script-readable cookie') + '.',
        evidence: [note],
        refs: ['https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies#security']
    });
}

async function storage(ctx) {
    const items = ctx.page.storage || [];
    if (!items.length) { return pass('No tokens or keys found in localStorage or sessionStorage.'); }
    const high = items.some((i) => i.severity === 'critical' || i.severity === 'high');
    return (high ? fail : warn)(high ? 'high' : 'medium', plural(items.length, 'token or key', 'tokens or keys') + ' found in web storage. Every script on the page, including third-party tags, can read web storage.', {
        evidence: items.slice(0, 10).map((i) => i.area + ' key "' + truncate(i.key, 50) + '": ' + i.kind + ' (value not recorded)'),
        actions: [
            'Keep session tokens in HttpOnly, Secure, SameSite cookies instead of web storage.',
            'If a token must live in the browser, keep it in memory, make it short-lived and refresh it through an HttpOnly cookie.',
            'Rotate any long-lived key found here.'
        ],
        refs: ['https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html#local-storage']
    });
}

async function sourceSecrets(ctx) {
    const found = [];
    const add = (where, text) => {
        for (const s of findSecrets(text)) { found.push({ ...s, where }); }
    };
    add('page HTML', ctx.page.html);
    for (const s of ctx.page.scripts || []) {
        if (s.self || !s.text) { continue; }
        // A JWT inside a third-party library is usually sample data.
        if (s.thirdParty) { continue; }
        // An inline script is already inside the page HTML scanned above.
        if (s.inline && ctx.page.html) { continue; }
        add(s.inline ? 'inline script' : truncate(s.src, 80), s.text);
    }
    const serious = found.filter((f) => f.kind !== 'JSON Web Token' && f.kind !== 'Google API key' && f.kind !== 'Hard-coded password or secret');
    const dedup = unique(found.map((f) => f.kind + ' in ' + f.where + ': ' + f.masked));
    if (!found.length) { return pass('No API keys, tokens or private keys found in the page source or first-party scripts.'); }
    const actions = [
        'Treat every key that reached a browser as public: revoke and reissue it.',
        'Move calls that need a secret key to your server and expose only the result.',
        'For keys that are meant to be public (Google Maps, Firebase), restrict them by HTTP referrer and API in the provider console.',
        'Add secret scanning to your build so keys cannot be shipped again.'
    ];
    if (serious.length) {
        const worst = serious.some((s) => s.severity === 'critical') ? 'critical' : 'high';
        return fail(worst, plural(serious.length, 'secret key is', 'secret keys are') + ' published in code that every visitor downloads.', { evidence: dedup.slice(0, 12), actions });
    }
    return warn('low', plural(found.length, 'possible key or token') + ' found in the page source. Check that each is meant to be public.', { evidence: dedup.slice(0, 12), actions: actions.slice(2) });
}

async function mixed(ctx) {
    if (ctx.page.protocol !== 'https:') { return info('The page is not on HTTPS, so mixed content does not apply.'); }
    const list = ctx.page.mixed || [];
    if (!list.length) { return pass('Everything the page loads uses HTTPS.'); }
    const active = list.filter((m) => m.active);
    const evidence = list.slice(0, 10).map((m) => '<' + m.tag + '> ' + truncate(m.url, 100));
    const actions = ['Change each address listed to https://.', 'Add upgrade-insecure-requests to your Content-Security-Policy to catch the ones you miss.'];
    if (active.length) {
        return fail('high', plural(active.length, 'script, stylesheet or frame is', 'scripts, stylesheets or frames are') + ' requested over plain HTTP. Browsers block them, and where they do not, a network attacker controls the page.', { evidence, actions });
    }
    return warn('low', plural(list.length, 'image or media file is', 'images or media files are') + ' requested over plain HTTP.', { evidence, actions });
}

async function forms(ctx) {
    const list = ctx.page.forms || [];
    const issues = [];
    for (const f of list) {
        const what = f.password ? 'A login form' : (f.card ? 'A payment form' : 'A form');
        if (f.insecure) {
            issues.push({ severity: f.password || f.card ? 'critical' : 'medium', text: what + ' submits to ' + truncate(f.action, 80) + ' over plain HTTP.', action: 'Post every form to an https:// address.' });
        }
        if (f.password && f.method === 'get' && f.methodSet !== false) {
            issues.push({ severity: 'high', text: 'A login form uses GET, which puts the password in the URL, the history and server logs.', action: 'Change the form method to POST.' });
        } else if (f.password && f.method === 'get') {
            // No method attribute: usually a form that script submits. It only leaks if that script fails to load.
            issues.push({ severity: 'low', text: 'A login form has no method attribute. If its script fails to load, the browser submits it with GET and the password lands in the URL.', action: 'Add method="post" to login forms, even when JavaScript handles the submit.' });
        }
        if (f.crossSite && (f.password || f.card)) {
            issues.push({ severity: 'medium', text: what + ' posts to another site: ' + f.actionHost + '.', action: 'Confirm ' + f.actionHost + ' is your own login or payment provider. An unexpected host here is how formjacking works.' });
        }
    }
    const sensitive = list.filter((f) => f.password || f.card).length;
    return fromIssues(issues, plural(list.length, 'form') + ' on the page' + (sensitive ? ', ' + sensitive + ' with password or card fields' : '') + '. None posts to an insecure or unexpected address.', { data: { forms: list.length, sensitive } });
}

async function frames(ctx) {
    const list = ctx.page.iframes || [];
    const third = list.filter((f) => f.thirdParty);
    const hidden = third.filter((f) => f.offscreen || (f.hidden && f.referrerPolicy === 'no-referrer'));
    if (hidden.length) {
        return warn('high', plural(hidden.length, 'third-party frame is', 'third-party frames are') + ' positioned off screen or hidden with the referrer suppressed. This is the pattern used for silent affiliate fraud and click fraud.', {
            evidence: hidden.slice(0, 8).map((f) => truncate(f.src, 100) + (f.referrerPolicy ? ' (referrerpolicy=' + f.referrerPolicy + ')' : '')),
            actions: ['Find which script adds each frame (search your tag manager first) and remove it if you did not put it there.', 'Add a frame-src directive to your CSP listing only the frames you expect.']
        });
    }
    const unsandboxed = third.filter((f) => f.sandbox === null);
    if (unsandboxed.length) {
        return warn('low', plural(unsandboxed.length, 'third-party frame has', 'third-party frames have') + ' no sandbox attribute, so the embedded site can navigate the top window and open pop-ups.', {
            evidence: unique(unsandboxed.map((f) => f.host)).slice(0, 10),
            actions: ['Add sandbox="allow-scripts allow-same-origin" (plus only what the embed needs) to each third-party iframe.', 'List expected frame hosts in the CSP frame-src directive.']
        });
    }
    return pass(list.length ? plural(list.length, 'frame') + ' on the page. No third-party frame is hidden or unsandboxed.' : 'The page has no frames.');
}

async function inline(ctx) {
    const handlers = ctx.page.inlineHandlers || 0;
    const jsUrls = ctx.page.jsUrls || 0;
    const inlineScripts = (ctx.page.scripts || []).filter((s) => s.inline && !s.nonce).length;
    if (!handlers && !jsUrls && !inlineScripts) { return pass('No inline scripts or inline event handlers, so a strict CSP will work without changes.'); }
    return info(plural(inlineScripts, 'inline script') + ' without a nonce, ' + plural(handlers, 'inline event handler') + ' and ' + plural(jsUrls, 'javascript: link') + '. Before a strict CSP can be enforced, inline scripts need a nonce or a file of their own, and event handlers and javascript: links have to move into script files.', {
        actions: ['Move inline event handlers (onclick=...) into addEventListener calls in a script file.', 'Give each remaining inline <script> a nonce that matches your CSP.']
    });
}

async function surface(ctx) {
    const s = ctx.page.surface;
    if (!s) { return info('The interactive surface was not measured.'); }
    return info('Interactive elements on this page: ' + plural(s.forms, 'form') + ', ' + plural(s.inputs, 'input') + ', ' + plural(s.semantic, 'link or button', 'links and buttons') + ', plus ' + plural(s.nonSemantic, 'script-clickable element') + ' that link-only scanners miss.', {
        evidence: (s.examples || []).slice(0, 6),
        actions: s.nonSemantic ? ['Make sure any crawler or penetration test drives the page in a real browser. Link-only crawlers miss elements that respond only to script.'] : [],
        refs: ['https://arxiv.org/abs/2609.02532'],
        data: s
    });
}

export const contentChecks = [
    { id: 'content.cookies', category: 'content', title: 'Cookie flags', weight: 4, needs: ['page'], run: cookies },
    { id: 'content.storage', category: 'content', title: 'Tokens in web storage', weight: 3, needs: ['page'], run: storage },
    { id: 'exposure.secrets', category: 'exposure', title: 'Keys and secrets in page source', weight: 6, needs: ['page'], run: sourceSecrets },
    { id: 'content.mixed', category: 'content', title: 'Mixed content', weight: 3, needs: ['page'], run: mixed },
    { id: 'content.forms', category: 'content', title: 'Forms', weight: 4, needs: ['page'], run: forms },
    { id: 'content.frames', category: 'content', title: 'Frames', weight: 2, needs: ['page'], run: frames },
    { id: 'content.inline', category: 'content', title: 'Inline script', weight: 0, needs: ['page'], run: inline },
    { id: 'content.surface', category: 'content', title: 'Interactive surface', weight: 0, needs: ['page'], run: surface }
];
