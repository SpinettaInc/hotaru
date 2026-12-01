// The response headers and security.txt for a site that serves the scanner.
// Used by this repository's build and by the website repository's build, so the
// two cannot drift apart.

/*
 * The _headers file (the format Cloudflare and Netlify read).
 *   fonts  true when the site serves its own font files
 *   rules  extra path rules, placed before the scanner's own
 *   files  the scanner files this site serves
 */
export function headersFile({ fonts = false, rules = '', files = ['/hotaru.js', '/hotaru.min.js', '/hotaru.mjs'] } = {}) {
    // connect-src is open to https: because scanning means talking to whatever site is entered.
    // Trusted Types are required: the scanner never writes HTML from strings.
    const csp = ["default-src 'none'", "script-src 'self'", "style-src 'self'", "img-src 'self' data:", fonts ? "font-src 'self'" : '', "connect-src 'self' https:", "base-uri 'none'", "form-action 'none'", "frame-ancestors 'none'", "object-src 'none'", "require-trusted-types-for 'script'", "trusted-types 'none'"].filter(Boolean).join('; ');
    // The scanner is loaded by other sites (script tag, bookmarklet), so it is readable from anywhere.
    const open = '\n  Access-Control-Allow-Origin: *\n  Cross-Origin-Resource-Policy: cross-origin\n';
    return '/*\n' +
        '  Content-Security-Policy: ' + csp + '\n' +
        '  Strict-Transport-Security: max-age=31536000; includeSubDomains\n' +
        '  X-Content-Type-Options: nosniff\n' +
        '  X-Frame-Options: DENY\n' +
        '  Referrer-Policy: no-referrer\n' +
        '  Permissions-Policy: geolocation=(), camera=(), microphone=(), payment=(), usb=()\n' +
        '  Cross-Origin-Opener-Policy: same-origin\n' +
        rules +
        files.map((file) => file + open).join('');
}

/* Expires at the end of next year, so rebuilding on another day does not change the file. */
export function securityTxt() {
    return 'Contact: https://github.com/SpinettaInc/hotaru/security/advisories/new\nExpires: ' + (new Date().getUTCFullYear() + 1) + '-12-31T00:00:00Z\nPreferred-Languages: en, ja\n';
}
