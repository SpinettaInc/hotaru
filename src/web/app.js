// The Hotaru web app page: mounts the scanner and wires up the three ways to
// run it on another site. hotaru.js is loaded before this file.

const Hotaru = window.Hotaru;
const base = new URL('.', window.location.href).href;
const scriptUrl = base + 'hotaru.js';
const $ = (id) => document.getElementById(id);

// A report can arrive in the page address (#r=...), made with "Copy share link".
Hotaru.createScannerUi($('scanner'), { askTarget: true, fromLink: true });

// 1. Bookmarklet. It loads this site's hotaru.js into the page being viewed.
const bookmarklet = 'javascript:' + encodeURIComponent("(function(){if(window.Hotaru){window.Hotaru.open();return}var s=document.createElement('script');s.src=" + JSON.stringify(scriptUrl) + ";s.setAttribute('data-hotaru','open');s.onerror=function(){alert('Hotaru could not load on this page. Its Content-Security-Policy blocks outside scripts, which is good. Use the console method instead.')};document.documentElement.appendChild(s)})()");
const link = $('bookmarklet');
link.setAttribute('href', bookmarklet);
link.addEventListener('click', (event) => {
    event.preventDefault();
    $('bookmarklet-hint').textContent = 'Drag the button to your bookmarks bar instead of clicking it here. Then open your site and click the bookmark.';
});

async function copy(text, hint, done) {
    try {
        await navigator.clipboard.writeText(text);
        hint.textContent = done;
    } catch (e) {
        hint.textContent = 'Your browser blocked the clipboard. Open ' + scriptUrl + ' and copy it by hand.';
    }
}

// 2. Console. Copies the whole scanner so the target site's CSP has nothing to block.
$('copy-console').addEventListener('click', async () => {
    const hint = $('copy-console-hint');
    hint.textContent = 'Preparing';
    try {
        const res = await fetch(scriptUrl);
        if (!res.ok) { throw new Error('HTTP ' + res.status); }
        const code = await res.text();
        await copy(code + '\n;Hotaru.open();', hint, 'Copied. Paste it into the console of the site you want to scan.');
    } catch (e) {
        hint.textContent = 'Could not read the scanner file: ' + e.message;
    }
});

// 3. Script tag, pinned to this build with Subresource Integrity.
const integrity = document.documentElement.getAttribute('data-sri') || '';
const tag = '<script src="' + scriptUrl + '"' + (integrity ? ' integrity="' + integrity + '" crossorigin="anonymous"' : '') + ' data-hotaru="open"></script>';
$('tag-code').textContent = tag;
$('copy-tag').addEventListener('click', async (event) => {
    const button = event.target;
    try {
        await navigator.clipboard.writeText(tag);
        button.textContent = 'Copied';
    } catch (e) {
        // No clipboard on plain http, or the browser refused: select the tag so Ctrl+C works.
        const range = document.createRange();
        range.selectNodeContents($('tag-code'));
        const selection = window.getSelection();
        selection.removeAllRanges();
        selection.addRange(range);
        button.textContent = 'Selected. Press Ctrl+C';
    }
    setTimeout(() => { button.textContent = 'Copy'; }, 2400);
});
