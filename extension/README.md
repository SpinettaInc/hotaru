# Hotaru browser extension

A Manifest V3 extension for Chrome and Edge. A click on its toolbar button opens the Hotaru panel on the current tab.

It does two things the bookmarklet cannot:

- It works on pages whose Content-Security-Policy blocks outside scripts, because the browser injects the scanner.
- It reads the flags of every cookie, including HttpOnly ones that page scripts cannot see. It passes cookie names and flags to the scan, never values.

## Try it

1. Run `npm run build` in the repository root. This copies the scanner to `extension/hotaru.js`.
2. Open `chrome://extensions`, turn on Developer mode, choose "Load unpacked" and select this folder.
3. Open a site you own and click the Hotaru button.

## Permissions

| Permission | Why |
|---|---|
| `activeTab` | Access to the one tab you click the button on, until you leave it |
| `scripting` | To put the scanner into that tab |
| `cookies` | To read the names and flags of that site's cookies |
| Site access, asked for one site at a time | The browser's cookies API needs it. The first time you click the button on a site, the browser asks whether Hotaru may access that site |

Nothing is granted at install time, so the extension cannot touch a site you have not clicked it on. If you answer no to the question, the scan still runs and lists only the cookies that page scripts can see. You can take a site back out under the extension's "Site access" settings.

## Limits

The scanner runs in the page's own JavaScript world, because it has to see what the page's scripts see. A page that expects Hotaru can watch for it and read the cookie names and flags it is given.

## Before publishing

This extension has unit tests for its manifest and for the cookie check, but nobody has yet loaded it into a browser and worked through this list:

- [ ] A page with a strict CSP: the panel opens.
- [ ] The first click on a site: the browser asks for access to that site, and only that site.
- [ ] A site with an HttpOnly cookie that lacks Secure: after you allow access, the cookie check reports it.
- [ ] The same site with access refused: the scan runs and says HttpOnly cookies are not listed.
- [ ] A private window (with the extension allowed there): the cookies listed are the private window's.
- [ ] A second click on the button: one panel, not two.
- [ ] A `chrome://` page and the extension store: nothing happens and nothing breaks.
- [ ] Edge, as well as Chrome.

For the store listing, keep `version` in `manifest.json` equal to the version in `package.json`, zip this folder, and use the table above for the permission justifications.
