/*! Hotaru security scanner. GPL-3.0-or-later. https://github.com/SpinettaInc/hotaru */
(() => {
  // src/web/app.js
  var Hotaru = window.Hotaru;
  var base = new URL(".", window.location.href).href;
  var scriptUrl = base + "hotaru.js";
  var $ = (id) => document.getElementById(id);
  Hotaru.createScannerUi($("scanner"), { askTarget: true, fromLink: true });
  var bookmarklet = "javascript:" + encodeURIComponent("(function(){if(window.Hotaru){window.Hotaru.open();return}var s=document.createElement('script');s.src=" + JSON.stringify(scriptUrl) + ";s.setAttribute('data-hotaru','open');s.onerror=function(){alert('Hotaru could not load on this page. Its Content-Security-Policy blocks outside scripts, which is good. Use the console method instead.')};document.documentElement.appendChild(s)})()");
  var link = $("bookmarklet");
  link.setAttribute("href", bookmarklet);
  link.addEventListener("click", (event) => {
    event.preventDefault();
    $("bookmarklet-hint").textContent = "Drag the button to your bookmarks bar instead of clicking it here. Then open your site and click the bookmark.";
  });
  async function copy(text, hint, done) {
    try {
      await navigator.clipboard.writeText(text);
      hint.textContent = done;
    } catch (e) {
      hint.textContent = "Your browser blocked the clipboard. Open " + scriptUrl + " and copy it by hand.";
    }
  }
  $("copy-console").addEventListener("click", async () => {
    const hint = $("copy-console-hint");
    hint.textContent = "Preparing";
    try {
      const res = await fetch(scriptUrl);
      if (!res.ok) {
        throw new Error("HTTP " + res.status);
      }
      const code = await res.text();
      await copy(code + "\n;Hotaru.open();", hint, "Copied. Paste it into the console of the site you want to scan.");
    } catch (e) {
      hint.textContent = "Could not read the scanner file: " + e.message;
    }
  });
  var integrity = document.documentElement.getAttribute("data-sri") || "";
  var tag = '<script src="' + scriptUrl + '"' + (integrity ? ' integrity="' + integrity + '" crossorigin="anonymous"' : "") + ' data-hotaru="open"><\/script>';
  $("tag-code").textContent = tag;
  $("copy-tag").addEventListener("click", async (event) => {
    const button = event.target;
    try {
      await navigator.clipboard.writeText(tag);
      button.textContent = "Copied";
    } catch (e) {
      const range = document.createRange();
      range.selectNodeContents($("tag-code"));
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      button.textContent = "Selected. Press Ctrl+C";
    }
    setTimeout(() => {
      button.textContent = "Copy";
    }, 2400);
  });
})();
