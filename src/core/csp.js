// Content-Security-Policy parsing and evaluation. Pure functions.
// The rules follow what Google's CSP Evaluator and Mozilla Observatory look for.

// Hosts that serve JSONP endpoints or old script libraries, which let an
// attacker run code even when the host is allow-listed.
const BYPASS_HOSTS = ['ajax.googleapis.com', 'cdnjs.cloudflare.com', 'cdn.jsdelivr.net', 'unpkg.com', 'www.google.com', 'accounts.google.com', 'www.googletagmanager.com', 'cdn.rawgit.com', 'raw.githubusercontent.com', 'gstatic.com', 'www.gstatic.com', 'code.angularjs.org', 'd3js.org', 'yandex.st', 'yastatic.net', 'ajax.aspnetcdn.com', 'www.youtube.com', 'api.twitter.com', 'graph.facebook.com'];

export function parseCsp(header) {
    const directives = new Map();
    for (const part of String(header || '').split(';')) {
        const tokens = part.trim().split(/\s+/).filter(Boolean);
        if (!tokens.length) { continue; }
        const name = tokens[0].toLowerCase();
        // The first occurrence of a directive wins; later ones are ignored by browsers.
        if (!directives.has(name)) { directives.set(name, tokens.slice(1)); }
    }
    return directives;
}

function effective(directives, name) {
    if (directives.has(name)) { return directives.get(name); }
    if (name === 'script-src-elem' || name === 'script-src-attr') { return effective(directives, 'script-src'); }
    const noFallback = ['base-uri', 'form-action', 'frame-ancestors', 'report-uri', 'report-to', 'sandbox'];
    if (noFallback.includes(name)) { return null; }
    return directives.has('default-src') ? directives.get('default-src') : null;
}

const lower = (list) => list.map((v) => v.toLowerCase());

/*
 * Returns { issues, strict, directives }.
 * Each issue is { severity, text, action }.
 */
function evaluateOne(header) {
    const directives = parseCsp(header);
    const issues = [];
    // script-src-elem decides which <script> elements may load. It falls back to script-src.
    const script = effective(directives, 'script-src-elem');

    if (!script) {
        issues.push({ severity: 'high', text: 'No script-src or default-src: the policy does not restrict scripts at all.', action: "Add script-src with nonces or hashes, for example: script-src 'nonce-<random>' 'strict-dynamic'." });
    } else {
        const values = lower(script);
        const hasNonce = values.some((v) => v.startsWith("'nonce-"));
        const hasHash = values.some((v) => /^'sha(256|384|512)-/.test(v));
        const strictDynamic = values.includes("'strict-dynamic'");
        if (values.includes("'unsafe-inline'") && !hasNonce && !hasHash) {
            issues.push({ severity: 'high', text: "script-src allows 'unsafe-inline', so an injected <script> or event handler runs.", action: "Move inline scripts to files, or give each a nonce or hash, then remove 'unsafe-inline'." });
        }
        if (values.includes("'unsafe-eval'")) {
            issues.push({ severity: 'medium', text: "script-src allows 'unsafe-eval' (eval, new Function, string timers).", action: "Remove 'unsafe-eval'. If a library needs it, replace or upgrade the library." });
        }
        if (!strictDynamic) {
            const wild = values.filter((v) => v === '*' || v === 'https:' || v === 'http:' || v === 'data:' || v === 'blob:' || v === 'filesystem:');
            if (wild.length) {
                issues.push({ severity: 'high', text: 'script-src allows scripts from anywhere (' + wild.join(' ') + ').', action: "Replace the wildcard sources with nonces or hashes plus 'strict-dynamic', or with the exact hosts you load from." });
            }
            const broad = values.filter((v) => /^(https?:\/\/)?\*\.[a-z0-9.-]+$/.test(v));
            if (broad.length) {
                issues.push({ severity: 'low', text: 'script-src uses wildcard hosts (' + broad.slice(0, 4).join(' ') + ').', action: 'List the exact host names instead of *.domain.' });
            }
            const bypass = values.filter((v) => BYPASS_HOSTS.includes(v.replace(/^https?:\/\//, '').replace(/\/.*$/, '')));
            if (bypass.length) {
                issues.push({ severity: 'medium', text: 'script-src allow-lists hosts known to serve code that bypasses CSP (' + bypass.slice(0, 4).join(' ') + ').', action: "Switch to a nonce or hash based policy with 'strict-dynamic' so the allow-list is no longer needed." });
            }
        }
        if ((hasNonce || hasHash) && !directives.has('base-uri')) {
            issues.push({ severity: 'medium', text: 'base-uri is missing. An injected <base> tag can redirect relative script URLs past a nonce policy.', action: "Add base-uri 'none' (or 'self')." });
        }
    }

    // script-src-attr governs inline event handlers such as onclick="...".
    const attr = effective(directives, 'script-src-attr');
    // A nonce or hash in the same list makes browsers ignore 'unsafe-inline'.
    const attrPinned = Boolean(attr) && lower(attr).some((v) => v.startsWith("'nonce-") || /^'sha(256|384|512)-/.test(v));
    if (attr && !attrPinned && lower(attr).includes("'unsafe-inline'") && !issues.some((i) => /'unsafe-inline', so an injected/.test(i.text))) {
        issues.push({ severity: 'medium', text: "Inline event handlers are allowed (script-src-attr 'unsafe-inline'), so injected markup like <img onerror=...> runs.", action: "Move inline handlers into addEventListener calls and remove 'unsafe-inline' from script-src-attr." });
    }

    const object = effective(directives, 'object-src');
    if (!object || !lower(object).includes("'none'")) {
        if (!(object && object.length === 0)) {
            issues.push({ severity: 'medium', text: "object-src is not 'none', so plugins and embeds can run script.", action: "Add object-src 'none'." });
        }
    }
    if (!directives.has('base-uri') && !issues.some((i) => i.text.startsWith('base-uri'))) {
        issues.push({ severity: 'low', text: 'base-uri is missing.', action: "Add base-uri 'none' (or 'self')." });
    }
    if (!directives.has('form-action')) {
        issues.push({ severity: 'low', text: 'form-action is missing, so injected forms can post anywhere.', action: "Add form-action 'self' (plus any payment or login hosts you post to)." });
    }
    if (!directives.has('frame-ancestors')) {
        issues.push({ severity: 'low', text: 'frame-ancestors is missing, so this policy does not control who can frame the site.', action: "Add frame-ancestors 'none' (or 'self')." });
    }
    const style = effective(directives, 'style-src');
    if (style && lower(style).includes("'unsafe-inline'")) {
        issues.push({ severity: 'low', text: "style-src allows 'unsafe-inline'. Injected CSS can hide content and leak attribute values.", action: "Move inline styles to stylesheets, or use nonces, and remove 'unsafe-inline' from style-src." });
    }
    if (!directives.has('report-to') && !directives.has('report-uri')) {
        issues.push({ severity: 'info', text: 'No report-to or report-uri, so you do not hear about violations.', action: 'Add a reporting endpoint to learn when the policy blocks something, including real attacks.' });
    }

    const scriptValues = script ? lower(script) : [];
    const strict = Boolean(script) && !issues.some((i) => i.severity === 'high' || i.severity === 'critical') &&
        (scriptValues.some((v) => v.startsWith("'nonce-") || /^'sha(256|384|512)-/.test(v)) || scriptValues.length === 0 || (scriptValues.length === 1 && (scriptValues[0] === "'none'" || scriptValues[0] === "'self'")));
    return {
        directives,
        issues,
        strict,
        trustedTypes: directives.has('require-trusted-types-for'),
        upgrades: directives.has('upgrade-insecure-requests'),
        frameAncestors: directives.get('frame-ancestors') || null
    };
}

// Each kind of weakness has a short id, so the same weakness can be recognised in two differently written policies.
const ISSUE_IDS = [
    [/^No script-src or default-src/, 'no-script-src'], [/'unsafe-inline', so an injected/, 'unsafe-inline'], [/'unsafe-eval'/, 'unsafe-eval'],
    [/scripts from anywhere/, 'wildcard'], [/wildcard hosts/, 'broad'], [/bypasses CSP/, 'bypass'], [/past a nonce policy/, 'base-uri-nonce'],
    [/^Inline event handlers/, 'attr-inline'], [/^object-src/, 'object-src'], [/^base-uri is missing\.$/, 'base-uri'], [/^form-action/, 'form-action'],
    [/^frame-ancestors/, 'frame-ancestors'], [/^style-src/, 'style-inline'], [/^No report-to/, 'no-report']
];
const SCRIPT_WEAKNESS = new Set(['unsafe-inline', 'unsafe-eval', 'wildcard', 'attr-inline']);
const idOf = (issue) => (ISSUE_IDS.find(([re]) => re.test(issue.text)) || [null, issue.text])[1];

/*
 * A response can carry several policies (several headers, or one header with
 * commas). The browser enforces all of them, so a weakness only counts when
 * every policy has it. A policy with no script rule at all allows everything.
 */
export function evaluateCsp(header) {
    // Bounded, so a page cannot stall the scan with an enormous policy (a <meta> policy has no size limit).
    const policies = String(header || '').slice(0, 30000).split(',').map((p) => p.trim()).filter(Boolean).slice(0, 12);
    if (policies.length <= 1) { return evaluateOne(policies[0] || ''); }
    const results = policies.map(evaluateOne);
    const ids = results.map((r) => new Set(r.issues.map(idOf)));
    const everyPolicyHas = (id) => ids.every((set) => set.has(id) || (SCRIPT_WEAKNESS.has(id) && set.has('no-script-src')));
    const shared = [];
    for (const r of results) {
        for (const issue of r.issues) {
            const id = idOf(issue);
            if (everyPolicyHas(id) && !shared.some((i) => idOf(i) === id)) { shared.push(issue); }
        }
    }
    // For framing, the strictest policy wins.
    const lists = results.map((r) => r.frameAncestors).filter(Boolean);
    const strictest = lists.find((l) => l.includes("'none'")) || lists.find((l) => !l.some((v) => v === '*' || v === 'https:' || v === 'http:')) || lists[0] || null;
    return {
        directives: results[0].directives,
        issues: shared,
        strict: results.some((r) => r.strict) && !shared.some((i) => i.severity === 'high' || i.severity === 'critical'),
        trustedTypes: results.some((r) => r.trustedTypes),
        upgrades: results.some((r) => r.upgrades),
        frameAncestors: strictest,
        policies: policies.length
    };
}
