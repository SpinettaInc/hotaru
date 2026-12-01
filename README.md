# Hotaru

![Hotaru logo: a firefly's light with two rings around it](src/web/logo.svg)

A website security scanner that runs in your browser. It scores a site, lists what to fix first with the steps to fix it, and builds a PDF report on your device. There is no scanning server: the app is static files, and every request comes from your browser.

Hotaru (蛍) is Japanese for firefly.

```html
<script src="hotaru.js"></script>
<script type="module">
const report = await Hotaru.scan({ profile: 'standard', authorized: true });
console.log(report.score.score, report.score.grade);   // 37 "F"
Hotaru.downloadPdf(report);                             // built in the browser
</script>
```

## Why the scan runs in the browser

A hosted scanner pays for every scan with its own CPU, bandwidth and IP reputation. Hotaru moves all of that to the person who wants the result. The server hands out one JavaScript file (about 285 KB, or 195 KB as `hotaru.min.js`) and takes no part in the scan, so a deep scan that crawls 200 pages for fifteen minutes costs the host nothing.

The price is the browser's same-origin policy. A page can read response headers, cookies and script sources only for its own site. Hotaru therefore has two views:

| View | How | What it can check |
|---|---|---|
| Outside | Type a domain into the web app | DNS, email authentication, certificate history, CORS, Mozilla Observatory grade. The grade is marked "partial". |
| Inside | Run Hotaru on the site itself | Everything: headers, CSP, scripts, cookies, storage, forms, exposed files, crawl, runtime watch |

Three ways to get the inside view, all offered on the app page:

1. **Bookmarklet.** Drag it to the bookmarks bar, open your site, click it. A panel slides in.
2. **Console.** Copy the scanner code from the app and paste it into DevTools. Works under any Content-Security-Policy.
3. **Script tag.** `<script src=".../hotaru.js" integrity="sha384-..." crossorigin="anonymous" data-hotaru="open"></script>` on a staging page. The hash changes with every release of the file at that address, so host your own copy if the tag stays in place.

## What it checks

48 checks in eight areas. Each returns a status, a severity, the evidence, and numbered actions.

| Area | Checks |
|---|---|
| HTTPS and certificates | HTTPS in use, HSTS, certificates in Certificate Transparency logs (expiry, issuers, host names) |
| Security headers | Content-Security-Policy evaluated rule by rule, clickjacking protection, nosniff, Referrer-Policy, Permissions-Policy, cross-origin isolation, CORS, consistency across crawled pages, Mozilla Observatory as a second opinion |
| Scripts and supply chain | Script inventory with SHA-256 hashes, known-bad and look-alike hosts, hostile code patterns, hosts that no longer resolve, vulnerable libraries (retire.js database), Subresource Integrity, DOM XSS and postMessage leads, changes since the last scan |
| Page content | Trackers that load before a consent choice. Session cookies readable by script, tokens in web storage, mixed content, insecure and cross-site forms, hidden third-party frames, inline script, interactive surface, the same across crawled pages |
| Exposed files | 39 well-known paths (`.git`, `.env`, dumps, backups, debug pages, logs), keys in page source, source maps, directory listing, version headers, security.txt, WordPress, Drupal and Shopify recognised, with WordPress and Drupal specifics (user listing, xmlrpc.php, changelog files) |
| Email | SPF (with recursive lookup count), DMARC, DKIM selectors, MTA-STS and TLS-RPT, BIMI and DANE |
| DNS | DNSSEC, CAA, name servers, dangling aliases across subdomains found in certificates, registration expiry and transfer lock (RDAP) |
| Runtime | A timed watch of the live page: hosts contacted after load, scripts and frames injected later, CSP violations, requests fired while someone types in a password or card field. Registered service workers |

### Scan profiles

| Profile | Adds | Typical time |
|---|---|---|
| `quick` | DNS, email, everything readable from the page | 10 seconds |
| `standard` | Certificate history, retire.js lookup, file probes, 20-page crawl | 1 to 3 minutes |
| `deep` | 200-page crawl, up to 400 subdomains, 60-second runtime watch | 15 minutes or more |

Long scans run as an async queue with a concurrency limit, a time limit per check, progress events and a stop button that keeps what was found so far.

## After the scan

The report view has these, all built in the browser:

| Button | What you get |
|---|---|
| Download PDF report | The report as a PDF. [Example](docs/example-report.pdf) |
| Copy fix prompt for an AI assistant | The top findings as a prompt for an assistant that has your code open. Evidence from the site is fenced and labelled as data |
| JSON, CSV, SARIF | The full report ([fields](docs/report-schema.md)), a spreadsheet of checks and scripts, and SARIF 2.1.0 for DefectDojo and similar dashboards |
| Print | The report alone, dark on white, every finding open. Use it for an accessible PDF or for text the built-in PDF cannot draw |
| Copy share link | The whole report packed into the part of a link after `#`, which browsers never send to a server. Up to about 24 KB, and evidence is trimmed to fit |
| Compare with an earlier report | Load a JSON export from before: score change, what was fixed, what is new, which scripts changed |

A report opened from a share link is rebuilt from the check list in the page and marked as such, because anyone can write a link.

## In CI

```sh
node scripts/ci-scan.mjs https://staging.example.com \
    --profile standard --authorized --min-score 70 --fail-on high \
    --json report.json --sarif report.sarif --pdf report.pdf
```

The command opens the address in headless Chrome, runs the scan inside the page and exits with 1 when the score or the findings are worse than you allow, or with 2 when the arguments are wrong or the scan could not run. `--csv` writes the spreadsheet export. The command loads `public/hotaru.js`, so run `npm run build` first if you changed anything under `src/`. It needs Node 22 and Chrome or Chromium; set `CHROME_BIN` if Chrome is not in a usual place. `--timeout` is the number of seconds to wait for the scan (900 by default); raise it for the deep profile.

As a GitHub Action (GitHub's own Ubuntu runners already have Chrome; on other runners install it first):

```yaml
- uses: SpinettaInc/hotaru@main    # pin a release tag or a commit once you rely on it
  with:
    url: https://staging.example.com
    authorized: 'true'
    fail-on: high
    # timeout: '1800'    # seconds, for profile: deep
- uses: actions/upload-artifact@v4
  if: always()
  with:
    name: hotaru-report
    path: hotaru-report/
```

The other inputs are `profile` (quick, standard or deep), `external` (`'true'` allows lookups at public services), `min-score` (fail below this score) and `output` (the folder the reports go to, `hotaru-report` unless you change it).

The folder holds `report.json`, `report.sarif`, `report.csv` and `report.pdf`. The SARIF file is for DefectDojo and similar dashboards. GitHub code scanning only accepts findings that point at files in the repository, and these point at a web address, so do not send it there.

Public-service lookups are off by default in CI, because runners share addresses and hit the rate limits.

Two things to know. The scan runs inside the page it is scanning, so a page that is already compromised can interfere with it: treat a CI pass as "nothing found", and keep server-side checks as well. And when the `CI` variable is set, Chrome starts without its sandbox, because most runners cannot provide one. Point the command at your own sites only.

## Browser extension

`extension/` is a Manifest V3 extension for Chrome and Edge. Load it with "Load unpacked" on `chrome://extensions`. A click on its button opens the Hotaru panel on the current tab. It works where a Content-Security-Policy blocks the bookmarklet, and it reads the flags of every cookie, including HttpOnly ones that page scripts cannot see. Nothing is granted at install time. The first click on a site makes the browser ask whether Hotaru may access that site, which reading cookie flags requires; if you say no, the scan runs without them. Cookie names and flags are passed to the scan, never values.

It has unit tests, but nobody has loaded it into a browser yet. [extension/README.md](extension/README.md) has the checklist to work through first.

## Score

Each counted check has a weight. A pass scores 1, a warning 0.5 and a failure 0, unless the check sets a partial score. An area score is the weighted average of its checks, and the overall score is the weighted average of the areas that were checked.

Two rules keep the number honest:

- One critical failure caps the score at 39 (grade F), one high failure at 69 (grade C). An exposed `.env` file cannot be averaged away by good DNS.
- Checks that did not run do not count for or against. The report shows coverage against the full check list, marks the grade "partial" below 50%, and shows how many checks were not run in each area.

Grades: A+ from 95, A from 85, B from 70, C from 55, D from 40, F below. The code is in `src/core/scoring.js`.

## What leaves the browser

- **To the Hotaru site:** nothing about your scan. The page only asks it for its own files, for example the scanner code when you press "Copy the scanner code".
- **To the scanned site:** GET requests for its pages, scripts, `sitemap.xml` and `security.txt`. From outside, the permission box adds one request that carries your cookies for that site, to test whether it lets other origins read logged-in responses. With `authorized: true` (the permission box) and Hotaru running on the site, also the fixed list of paths in `src/core/checks/exposure.js`, up to six of the site's own asset folders, its own source maps, and, when the page looks like WordPress or Drupal, a few of that system's well-known addresses (`/wp-json/wp/v2/users`, `/xmlrpc.php`, `/readme.html`, `/core/CHANGELOG.txt`, `/CHANGELOG.txt`, `/core/install.php`). The file paths are asked for three at a time with a pause between, the rest one at a time. The quick profile never probes. Responses are matched against a signature and discarded. Hotaru does not submit forms, log in, or send attack payloads, and the crawler sends no cookies unless you pass `crawlAsUser: true`, and skips links that look like they change state (logout, delete, add to cart).
- **To public services:** DNS questions to Cloudflare or Google over HTTPS. With lookups allowed, the domain name goes to Mozilla HTTP Observatory, Cert Spotter and RDAP (rdap.org and the domain's registry), and the retire.js list is downloaded from GitHub. Pass `external: false` to skip these.
- **About visitors:** nothing. Form values and cookie values are never read. Storage values are matched against token patterns in memory and only the key name and the kind of token are kept. The page address is reported without its query string. Keys found in source are masked in the report.

"Client-side scanning" also names proposals to scan people's private messages on their devices. Hotaru is unrelated: it examines a website's configuration and code.

## Limits

- Automated checks of configuration and of what a browser can see. No server-side testing, so no SQL injection, access control or business-logic findings.
- Script findings are pattern matches taken from published cases. They are leads for a person to read, and the report says which pattern fired.
- Malicious scripts are often gated by device, hour, referrer or cooldown, so one clean scan does not clear a site.
- The TLS configuration and other origins' headers are invisible to page script. So are HttpOnly cookies, unless you scan through the browser extension.
- "First-party" is decided with a short public-suffix heuristic, not the full list.
- The interface has Japanese labels (it follows the page's `lang`). Findings and fix steps are English only.
- Only scan sites you own or have permission to test.

## API

```js
const report = await Hotaru.scan({
    target: 'example.com',      // omit to scan the current page
    profile: 'standard',        // quick | standard | deep. quick never probes or asks public services, whatever the two flags below say
    authorized: false,          // true: you may test this site. Enables file probes (inside view) and the CORS test with cookies (outside view)
    external: true,             // false forbids third-party lookups
    signal: controller.signal,  // AbortSignal to stop
    onEvent: (e) => {},         // collect | start | check-start | check-progress | check-end | done
    only: ['email.spf'],        // run a subset by id
    limits: { maxPages: 50, monitorSeconds: 120 },
    crawlAsUser: false          // true crawls with your cookies. Leave off unless you know every link is safe to open
});

report.score        // { score, grade, partial, coverage, capped, counts, categories }
report.results      // [{ id, category, title, status, severity, summary, evidence, actions, refs, data }]
report.priorities   // ids of findings to fix, worst first

Hotaru.downloadPdf(report);
Hotaru.downloadJson(report);
Hotaru.buildPdf(report);        // Uint8Array
Hotaru.buildSarif(report);      // SARIF 2.1.0 object
Hotaru.buildCsv(report);        // text
Hotaru.buildPrompt(report);     // prompt for an AI assistant
Hotaru.compareReports(before, after);
await Hotaru.shareLink(report, 'https://your-host/');   // link with the report after #
await Hotaru.reportFromLink(location.hash);             // report or null
Hotaru.downloadCsv(report);
Hotaru.downloadSarif(report);
// Everything here runs in a browser. From Node or a terminal, use scripts/ci-scan.mjs, which drives Chrome.
// The four below exist on the browser bundle (hotaru.js, hotaru.mjs) only, not on the package entry point.
Hotaru.open();                  // the on-page panel
Hotaru.createScannerUi(element, { askTarget: true });   // the form, progress and report, in your page
Hotaru.renderReport(document, report);                  // the report view alone, returns an element
Hotaru.shareBase = 'https://your-host/';                // where share links from the panel open
```

A check is a plain object (`{ id, category, title, weight, needs, run }`), and `run(ctx)` returns a result built with the helpers in `src/core/result.js`. [CONTRIBUTING.md](CONTRIBUTING.md) walks through adding one.

## Development

Node 20 or later runs the unit tests. The browser check and the CI scan command need Node 22 and Chrome.

```sh
npm install
npm run build          # writes public/
npm test               # unit tests (node:test, jsdom)
npm run test:browser   # drives real Chrome: app under its CSP, panel on a weak fixture site, PDF
npm run lint
npm run serve          # http://localhost:4174
```

There are no runtime dependencies. The PDF writer (`src/core/report/pdf.js`) is about 300 lines and embeds no fonts. Latin text uses the fonts built into every PDF reader. Japanese, Greek and Cyrillic use a standard Japanese font that the reader supplies, so those need CJK fonts on the reading device. Preview has them, Chrome and Firefox use the system's, and Acrobat may ask for its Asian font pack. Half-width katakana is widened. Korean, Arabic, emoji and other scripts print as `?`.

`public/` is a small app page with the scanner, for anyone who wants to host their own copy. `public/_headers` sets a strict Content-Security-Policy for hosts that read that file (Cloudflare, Netlify). The product site at hotaru.spinetta.tech is a separate repository, [hotaru-website](https://github.com/SpinettaInc/hotaru-website), which copies the scanner from here.

```text
src/core/          engine, scoring, checks, PDF. No DOM, runs in Node for tests.
src/web/           page collector, runtime monitor, UI and its Japanese labels, on-page panel, web app
extension/         browser extension
scripts/           build, the browser check, the CI scan command and the Chrome driver they share (cdp.mjs)
docs/              the report fields, and an example report as PDF and JSON
action.yml         GitHub Action
test/              unit tests and a deliberately weak fixture site
```

## Sources and related work

- Cloudflare, [Client-side security finds 4 malicious campaigns](https://blog.cloudflare.com/client-side-security-finds-4-malicious-campaigns/): the script signals (click hijacking, off-screen affiliate frames, analytics removal, visitor gating) and the indicator domains.
- Olsson, Eriksson, Doupé and Sabelfeld, [SpiderSapien: Client-Centric Web Crawler and Security Scanner](https://arxiv.org/abs/2609.02532): the interactive-surface count uses its element detection (pointer cursor, tab stop, top element at its own position), and its account of scanners breaking their targets is why the crawler never follows state-changing links.
- c/side, [What is client-side security](https://cside.com/blog/what-is-client-side-security) and Report URI's client-side security features: script inventory, payload hashing, drift between scans, PCI DSS 6.4.3 and 11.6.1.
- Proton, [Why client-side scanning isn't the answer](https://proton.me/blog/why-client-side-scanning-isnt-the-answer): the other meaning of the term, and the reason Hotaru reads nothing about visitors.
- [Mozilla HTTP Observatory](https://developer.mozilla.org/en-US/observatory), [Google CSP Evaluator](https://csp-evaluator.withgoogle.com/) and [retire.js](https://retirejs.github.io/retire.js/): header scoring, CSP rules and the vulnerable-library database.

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
