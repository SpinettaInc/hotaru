# Changelog

## Unreleased

- Five more checks: trackers before consent, WordPress and Drupal specifics, domain registration (RDAP), service workers, BIMI and DANE.
- Exports: SARIF 2.1.0, CSV, and a fix prompt for AI assistants.
- Compare a report with an earlier JSON export.
- Share a report as a link that holds it after `#`.
- Print view, and Japanese labels in the interface.
- `scripts/ci-scan.mjs` and a GitHub Action to run scans in CI.
- Browser extension (Manifest V3) that opens the panel on any tab and sees HttpOnly cookie flags.
- PDF: Japanese, Greek and Russian text.
- Fixed: the extension read the normal profile's cookies in a private window, and left the cookie list where page scripts could find it. Secure and SameSite are now checked on HttpOnly cookies too.
- Fixed: the CI command passed when `--min-score` was not a number, and waited 30 seconds before exiting.
- Fixed: `xmlrpc.php` on real WordPress sites, consent state on OneTrust and CookieYes sites, a transfer lock claimed without evidence, CSP bypass hosts hidden by a second policy, the order of pre-release versions.
- Fixed: a share link could repeat one check to fake full coverage.
- Changed: SARIF rule names are identifiers. The README no longer suggests GitHub code scanning for it.

## 0.1.0

First version.

- Scan engine that runs in the browser: a queue with a concurrency limit, a time limit per check, progress events and cancellation.
- 43 checks in eight areas: HTTPS and certificates, security headers, scripts and supply chain, page content, exposed files, email authentication, DNS and runtime behaviour.
- Three profiles: quick, standard and deep (200-page crawl, up to 400 subdomains, 60-second runtime watch).
- Score out of 100 with a letter grade, caps for critical and high findings, and a coverage figure.
- PDF and JSON reports generated in the browser, with no library.
- Web app, on-page panel (bookmarklet, console, script tag) and a JavaScript API.
