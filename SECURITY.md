# Security

## Report a vulnerability

Use [GitHub's private advisory form](https://github.com/SpinettaInc/hotaru/security/advisories/new). Please do not open a public issue for a security problem.

We aim to answer within five working days.

## In scope

- Script injection or content spoofing in the Hotaru interface, a share link, the PDF or any export.
- A way for a scanned page to make Hotaru leak data, or to pass instructions into the AI fix prompt.
- The browser extension reading or exposing more than its README says.
- The CI command or the GitHub Action running something other than the scan.

## Out of scope

- Vulnerabilities in websites that someone scanned with Hotaru. Report those to the site's owner.
- A scanned page interfering with its own scan. The scanner runs inside the page, so this is expected; see "Limits" in the README.

## Use

Scan only sites you own or have permission to test.
