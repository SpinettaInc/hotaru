# Contributing

## Set up

You need Node 20 or later for the unit tests, and Node 22 plus Chrome or Chromium for the browser check and the CI scan command (they use Node's built-in WebSocket).

```sh
npm install
npm run check          # lint and unit tests
npm run test:browser   # drives Chrome against the app and a weak test site
```

Run the browser check before you open a pull request that touches `src/web/`, a check that reads the page, or the PDF.

## Two repositories

This repository is the scanner: the engine, the checks, the PDF, the interface and a small app page in `public/` that anyone can self-host.

[hotaru-website](https://github.com/SpinettaInc/hotaru-website) is the product site at hotaru.spinetta.tech. It copies `public/hotaru.js`, `public/hotaru.min.js`, the stylesheet and `docs/example-report.json` from here. After a change here, run `npm run build` in this repository and then `npm run build` in the website repository.

## Add a check

A check is one object in a file under `src/core/checks/`:

```js
{
    id: 'headers.example',        // area.name, unique
    category: 'headers',          // one of the ids in src/core/scoring.js
    title: 'Example header',
    weight: 2,                    // 0 for checks that only inform
    needs: ['page'],              // dns | page | active | external | crawl | runtime
    timeout: 30000,               // optional, milliseconds
    run: async (ctx) => pass('The header is set.')
}
```

1. Write `run(ctx)` and return a result built with `pass`, `warn`, `fail`, `info` or `fromIssues` from `src/core/result.js`. A warning or failure needs a severity, a one-sentence summary, the evidence, and a list of plain steps to fix it. The interface and the exports number the steps.
2. Read the page through `ctx.page` (the snapshot from `src/web/collect.js`) and the network through `ctx.net`. Do not touch `document` or `fetch` directly: the checks also run in Node for the tests.
3. Add the object to the list its file exports. `src/core/scan.js` picks it up from there.
4. Add a test in `test/` with `fakeFetch` and `basePage` from `test/helpers.mjs`. Cover the failing case and the passing case.
5. Update the check count in the README, and in `public/index.html` and `scripts/ja.mjs` of the website repository.

Rules every check follows:

- Never record a form value, a cookie value or a secret. Report the name and the kind, and mask anything else with `maskSecret`.
- Anything that requests a path the page did not link to needs `active` in `needs`, so it only runs after the person scanning says they may test the site.
- Text taken from the scanned site is untrusted. Put it in `evidence`, where the interface and the exports treat it as data.

## Style

ESLint enforces the formatting. Comments say why, and use plain words. User-facing text is short, states facts, and tells the reader what to do.

## Release a version

1. Set the version in `src/core/util.js` (`VERSION`), `package.json` and `extension/manifest.json`.
2. In `CHANGELOG.md`, move the items under "Unreleased" to a heading with the version and the date.
3. Run `npm run check` and `npm run test:browser`. Copy the new `report.pdf` and `report.json` from the browser check's output folder to `docs/example-report.pdf` and `docs/example-report.json`.
4. Commit, tag `vX.Y.Z` and publish a GitHub release, so the Action can be pinned to that tag.
5. In the website repository, run `npm run build` and `npm run check`, then deploy.
