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
// and only until you leave it. There is no access to other tabs or sites.

chrome.action.onClicked.addListener(async (tab) => {
    if (!tab.id || !/^https?:/.test(tab.url || '')) { return; }
    let cookies;
    try {
        const all = await chrome.cookies.getAll({ url: tab.url });
        cookies = all.map((c) => ({ name: c.name, httpOnly: c.httpOnly, secure: c.secure, sameSite: c.sameSite }));
    } catch (e) {
        cookies = null;
    }
    const target = { tabId: tab.id };
    try {
        await chrome.scripting.executeScript({
            target, world: 'MAIN', args: [cookies],
            func: (list) => { if (list) { window.__hotaruExtension = { cookies: list }; } }
        });
        await chrome.scripting.executeScript({ target, world: 'MAIN', files: ['hotaru.js'] });
        await chrome.scripting.executeScript({ target, world: 'MAIN', func: () => { window.Hotaru.open(); } });
    } catch (e) {
        // Browser pages and the extension store refuse injection. Nothing to do there.
        console.warn('Hotaru could not open on this page:', e && e.message);
    }
});
