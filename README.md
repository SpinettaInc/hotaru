# Hotaru

![Hotaru logo: a firefly's light with two rings around it](src/web/logo.svg)

A website security scanner that runs in the visitor's browser. It scores a site, lists what to fix first with step-by-step actions, and writes a PDF report. There is no scanning server: the web app is static files, and every request leaves from the browser of the person running the scan.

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

A hosted scanner pays for every scan with its own CPU, bandwidth and IP reputation. Hotaru moves all of that to the person who wants the result. The server hands out one JavaScript file (a little over 200 KB, or about 145 KB minified) and takes no part in the scan, so a deep scan that crawls 200 pages for fifteen minutes costs the host nothing.

The price is the browser's same-origin policy. A page can read response headers, cookies and script sources only for its own site. Hotaru therefore has two views:

| View | How | What it can check |
|---|---|---|
| Outside | Type a domain into the web app | DNS, email authentication, certificate history, CORS, Mozilla Observatory grade. The grade is marked "partial". |
| Inside | Run Hotaru on the site itself | Everything: headers, CSP, scripts, cookies, storage, forms, exposed files, crawl, runtime watch |

Three ways to get the inside view, all offered on the app page:

1. **Bookmarklet.** Drag it to the bookmarks bar, open your site, click it. A panel slides in.
2. **Console.** Copy the scanner code from the app and paste it into DevTools. Works under any Content-Security-Policy.
3. **Script tag.** `<script src=".../hotaru.js" integrity="sha384-..." crossorigin="anonymous" data-hotaru="open"></script>` on a staging page, or self-host the file.

## What it checks

48 checks in eight areas. Each returns a status, a severity, the evidence, and numbered actions.

| Area | Checks |
|---|---|
| HTTPS and certificates | HTTPS in use, HSTS, certificates in Certificate Transparency logs (expiry, issuers, host names) |
| Security headers | Content-Security-Policy evaluated rule by rule, clickjacking protection, nosniff, Referrer-Policy, Permissions-Policy, cross-origin isolation, CORS, consistency across crawled pages, Mozilla Observatory as a second opinion |
| Scripts and supply chain | Script inventory with SHA-256 hashes, known-bad and look-alike hosts, hostile code patterns, hosts that no longer resolve, vulnerable libraries (retire.js database), Subresource Integrity, DOM XSS and postMessage leads, changes since the last scan |
| Page content | Trackers that load before a consent choice. Session cookies readable by script, tokens in web storage, mixed content, insecure and cross-site forms, hidden third-party frames, inline script, interactive surface, the same across crawled pages |
| Exposed files | 39 well-known paths (`.git`, `.env`, dumps, backups, debug pages, logs), keys in page source, source maps, directory listing, version headers, security.txt, WordPress and Drupal specifics (user listing, xmlrpc.php, changelog files) |
| Email | SPF (with recursive lookup count), DMARC, DKIM selectors, MTA-STS and TLS-RPT, BIMI |
| DNS | DNSSEC, CAA, name servers, dangling aliases across subdomains found in certificates, registration expiry and transfer lock (RDAP), DANE |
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
| JSON, CSV, SARIF | The full report, a spreadsheet of checks and scripts, and SARIF 2.1.0 for GitHub code scanning or DefectDojo |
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

The command opens the address in headless Chrome, runs the scan inside the page and exits with 1 when the score or the findings are worse than you allow. As a GitHub Action:

```yaml
- uses: SpinettaInc/hotaru@main
  with:
    url: https://staging.example.com
    authorized: 'true'
    fail-on: high
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: hotaru-report/report.sarif
```

Public-service lookups are off by default in CI, because runners share addresses and hit the rate limits.

Two things to know. The scan runs inside the page it is scanning, so a page that is already compromised can interfere with it: treat a CI pass as "nothing found", and keep server-side checks as well. And when the `CI` variable is set, Chrome starts without its sandbox, because most runners cannot provide one. Point the command at your own sites only.

## Browser extension

`extension/` is a Manifest V3 extension for Chrome and Edge. Load it with "Load unpacked" on `chrome://extensions`. A click on its button opens the Hotaru panel on the current tab. It works where a Content-Security-Policy blocks the bookmarklet, and it reads the flags of every cookie, including HttpOnly ones that page scripts cannot see. It asks for the active tab only, and passes cookie names and flags to the scan, never values.

It has been syntax-checked and unit-tested, but not yet loaded into a browser by its author or submitted to a store.

## Score

Each counted check has a weight. A pass scores 1, a warning 0.5 and a failure 0, unless the check sets a partial score. An area score is the weighted average of its checks, and the overall score is the weighted average of the areas that were checked.

Two rules keep the number honest:

- One critical failure caps the score at 39 (grade F), one high failure at 69 (grade C). An exposed `.env` file cannot be averaged away by good DNS.
- Checks that did not run do not count for or against. The report shows coverage against the full check list, marks the grade "partial" below 50%, and shows how many checks were not run in each area.

Grades: A+ from 95, A from 85, B from 70, C from 55, D from 40, F below. The code is in `src/core/scoring.js`.

## What leaves the browser

- **To the Hotaru site:** nothing about your scan. The page only asks it for its own files, for example the scanner code when you press "Copy the scanner code".
- **To the scanned site:** GET requests for its pages, scripts, `sitemap.xml` and `security.txt`. From outside, the permission box adds one request that carries your cookies for that site, to test whether it lets other origins read logged-in responses. With `authorized: true` (the permission box) and Hotaru running on the site, also the fixed list of paths in `src/core/checks/exposure.js`, up to six of the site's own asset folders and its own source maps, three at a time with a pause between. The quick profile never probes. Responses are matched against a signature and discarded. Hotaru does not submit forms, log in, or send attack payloads, and the crawler sends no cookies unless you pass `crawlAsUser: true`, and skips links that look like they change state (logout, delete, add to cart).
- **To public services:** DNS questions to Cloudflare or Google over HTTPS. With lookups allowed, the domain name to Mozilla HTTP Observatory and Cert Spotter, and a download of the retire.js list from GitHub. Pass `external: false` to skip these.
- **About visitors:** nothing. Form values and cookie values are never read. Storage values are matched against token patterns in memory and only the key name and the kind of token are kept. The page address is reported without its query string. Keys found in source are masked in the report.

"Client-side scanning" also names proposals to scan people's private messages on their devices. Hotaru is unrelated: it examines a website's configuration and code.

## Limits

- Automated checks of configuration and of what a browser can see. No server-side testing, so no SQL injection, access control or business-logic findings.
- Script findings are pattern matches taken from published cases. They are leads for a person to read, and the report says which pattern fired.
- Malicious scripts are often gated by device, hour, referrer or cooldown, so one clean scan does not clear a site.
- HttpOnly cookies, the TLS configuration and other origins' headers are invisible to page script.
- "First-party" is decided with a short public-suffix heuristic, not the full list.
- The interface has Japanese labels (it follows the page's `lang`). Findings and fix steps are English only.
- Only scan sites you own or have permission to test.

## API

```js
const report = await Hotaru.scan({
    target: 'example.com',      // omit to scan the current page
    profile: 'standard',        // quick | standard | deep
    authorized: false,          // true enables file probes (inside view only)
    external: true,             // false forbids third-party lookups
    signal: controller.signal,  // AbortSignal to stop
    onEvent: (e) => {},         // collect | start | check-start | check-progress | check-end | done
    only: ['email.spf'],        // run a subset by id
    limits: { maxPages: 50, monitorSeconds: 120 }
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
Hotaru.open();                  // the on-page panel
```

A check is a plain object (`{ id, category, title, weight, needs, run }`) and `run(ctx)` returns a result built with the helpers in `src/core/result.js`. Add one to a file under `src/core/checks/` and it appears in the scan, the score and the report.

## Development

```sh
npm install
npm run build          # writes public/
npm test               # unit tests (node:test, jsdom)
npm run test:browser   # drives real Chrome: app under its CSP, panel on a weak fixture site, PDF
npm run lint
npm run serve          # http://localhost:4174
```

There are no runtime dependencies. The PDF writer (`src/core/report/pdf.js`) is about 300 lines and embeds no fonts. Latin text uses the fonts built into every PDF reader. Japanese, Greek and Cyrillic use a standard Japanese font that the reader supplies, so those need CJK fonts on the reading device. Preview has them, Chrome and Firefox use the system's, and Acrobat may ask for its Asian font pack. Half-width katakana is widened. Korean, Arabic, emoji and other scripts print as `?`.

`public/` is the deployable site. `public/_headers` sets a strict Content-Security-Policy for hosts that read that file (Cloudflare Pages, Netlify). Hotaru scans itself at 100.

```text
src/core/          engine, scoring, checks, PDF. No DOM, runs in Node for tests.
src/web/           page collector, runtime monitor, UI and its Japanese labels, on-page panel, web app
extension/         browser extension
scripts/           build, the browser check and the CI scan command
action.yml         GitHub Action
test/              unit tests and a deliberately weak fixture site
```

## Sources and related work

- Cloudflare, [Client-side security finds 4 malicious campaigns](https://blog.cloudflare.com/client-side-security-finds-4-malicious-campaigns/): the script signals (click hijacking, off-screen affiliate frames, analytics removal, visitor gating) and the indicator domains.
- Olsson, Eriksson, Doupé and Sabelfeld, [SpiderSapien: Client-Centric Web Crawler and Security Scanner](https://arxiv.org/abs/2609.02532): the interactive-surface count uses its element detection (pointer cursor, tab stop, top element at its own position), and its account of scanners breaking their targets is why the crawler never follows state-changing links.
- c/side, [What is client-side security](https://cside.com/blog/what-is-client-side-security) and Report URI's client-side security features: script inventory, payload hashing, drift between scans, PCI DSS 6.4.3 and 11.6.1.
- Proton, [Why client-side scanning isn't the answer](https://proton.me/blog/why-client-side-scanning-isnt-the-answer): the other meaning of the term, and the reason Hotaru reads nothing about visitors.
- [Mozilla HTTP Observatory](https://developer.mozilla.org/en-US/observatory), [Google CSP Evaluator](https://csp-evaluator.withgoogle.com/) and [retire.js](https://retirejs.github.io/retire.js/): header scoring, CSP rules and the vulnerable-library database.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
