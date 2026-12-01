// Hotaru browser extension. A click on the toolbar button opens the Hotaru
// panel on the current tab.
//
// Compared with the bookmarklet it does two things more:
//   - it works on pages whose Content-Security-Policy blocks outside scripts,
//     because the browser injects the scanner itself;
//   - it reads the flags of every cookie, including HttpOnly ones a page
//     script cannot see. Only names and flags are passed on, never values.
//
// Permissions: activeTab gives access to the one tab you click the button on,
// and only until you leave it. Reading cookie flags needs more than that: the
// browser asks you, once for each site, whether Hotaru may access it. If you
// say no, the scan still runs and lists only the cookies page scripts can see.
//
// Limit: the scanner runs in the page's own JavaScript world, because it has to
// see what the page's scripts see. A page that expects Hotaru can therefore
// watch for it and read the cookie names and flags it is handed.

/* Names and flags of the cookies the tab's own cookie store holds for its address. */
async function cookieFlags(tab) {
    try {
        // A private window has its own cookie store. Without this, its tabs would be given the normal profile's cookies.
        const stores = await chrome.cookies.getAllCookieStores();
        const store = stores.find((s) => s.tabIds.includes(tab.id));
        if (!store) { return null; }
        const all = await chrome.cookies.getAll({ url: tab.url, storeId: store.id });
        return all.map((c) => ({ name: c.name, httpOnly: c.httpOnly, secure: c.secure, sameSite: c.sameSite }));
    } catch (e) {
        return null;
    }
}

/* Asks for access to this one site, which the cookies API requires. Must be the first thing the click does. */
async function siteAccess(tab) {
    try {
        // Scheme and host only: a match pattern with a port in it is refused.
        const url = new URL(tab.url);
        return await chrome.permissions.request({ origins: [url.protocol + '//' + url.hostname + '/*'] });
    } catch (e) {
        return false;
    }
}

chrome.action.onClicked.addListener(async (tab) => {
    if (!tab.id || !/^https?:/.test(tab.url || '')) { return; }
    const target = { tabId: tab.id };
    // Before anything else is awaited: the browser only shows the question while the click is fresh.
    const allowed = await siteAccess(tab);
    try {
        // A second click on the same page reuses the scanner that is already there.
        const [{ result: present }] = await chrome.scripting.executeScript({ target, world: 'MAIN', func: () => Boolean(window.Hotaru && window.Hotaru.open) });
        if (!present) { await chrome.scripting.executeScript({ target, world: 'MAIN', files: ['hotaru.js'] }); }
        // The cookie list goes straight into the scanner as an argument. It is never left on a global for the page to find.
        await chrome.scripting.executeScript({
            target, world: 'MAIN', args: [allowed ? await cookieFlags(tab) : null],
            func: (cookies) => { window.Hotaru.open(window, { cookies }); }
        });
    } catch (e) {
        // Browser pages and the extension store refuse injection. Nothing to do there.
        console.warn('Hotaru could not open on this page:', e && e.message);
    }
});
