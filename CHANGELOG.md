# Changelog

## 0.1.0

First version.

- Scan engine that runs in the browser: a queue with a concurrency limit, a time limit per check, progress events and cancellation.
- 43 checks in eight areas: HTTPS and certificates, security headers, scripts and supply chain, page content, exposed files, email authentication, DNS and runtime behaviour.
- Three profiles: quick, standard and deep (200-page crawl, up to 400 subdomains, 60-second runtime watch).
- Score out of 100 with a letter grade, caps for critical and high findings, and a coverage figure.
- PDF and JSON reports generated in the browser, with no library.
- Web app, on-page panel (bookmarklet, console, script tag) and a JavaScript API.
