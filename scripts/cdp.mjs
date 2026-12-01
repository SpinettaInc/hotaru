// Starts Chrome and drives it over the DevTools protocol. Shared by the browser
// check and the CI scan, so both get the same start-up, deadlines and clean-up.
// Needs Node 22 or later (global WebSocket) and Google Chrome or Chromium.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';

export function findChrome() {
    if (process.env.CHROME_BIN) { return process.env.CHROME_BIN; }
    const dirs = (process.env.PATH || '').split(path.delimiter);
    return ['google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser'].find((bin) => dirs.some((dir) => fs.existsSync(path.join(dir, bin)))) || null;
}

/*
 * Launches headless Chrome with a throw-away profile.
 *   flags  extra command-line flags
 * Returns { openTab, close, problems }. problems collects script errors and console errors from every tab.
 */
export async function launchChrome({ flags = [] } = {}) {
    const bin = findChrome();
    if (!bin) { throw new Error('Chrome or Chromium was not found. Set CHROME_BIN.'); }
    const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'hotaru-chrome-'));
    // Most CI runners cannot provide Chrome's sandbox.
    const sandbox = process.env.CI ? ['--no-sandbox'] : [];
    // No extensions: one installed by a company policy would otherwise inject scripts into the scanned page.
    const chrome = spawn(bin, ['--headless=new', '--remote-debugging-port=0', '--user-data-dir=' + profile, '--no-first-run', '--disable-extensions', '--window-size=1280,1600', ...sandbox, ...flags, 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });

    const waiting = new Map();
    const loadListeners = new Map();
    const problems = [];
    let seq = 0;
    let closed = false;
    const failAll = (reason) => {
        for (const entry of waiting.values()) { clearTimeout(entry.timer); entry.reject(new Error(reason)); }
        waiting.clear();
    };

    let ws;
    try {
        const wsUrl = await new Promise((resolve, reject) => {
            let err = '';
            const timer = setTimeout(() => reject(new Error('Chrome did not start: ' + err.slice(0, 300))), 30000);
            chrome.stderr.on('data', (d) => {
                err += d;
                const m = err.match(/DevTools listening on (ws:\/\/\S+)/);
                if (m) { clearTimeout(timer); resolve(m[1]); }
            });
            chrome.once('exit', () => { clearTimeout(timer); reject(new Error('Chrome exited before it was ready: ' + err.slice(0, 300))); });
            // For example a CHROME_BIN that does not exist.
            chrome.once('error', (e) => { clearTimeout(timer); reject(new Error('Chrome could not be started: ' + e.message)); });
        });
        chrome.once('exit', () => { if (!closed) { failAll('Chrome exited unexpectedly'); } });

        ws = new WebSocket(wsUrl);
        await new Promise((resolve, reject) => { ws.addEventListener('open', resolve, { once: true }); ws.addEventListener('error', () => reject(new Error('Could not connect to Chrome')), { once: true }); });
    } catch (e) {
        // Nothing was handed back to the caller, so Chrome and its profile are cleaned up here.
        closed = true;
        chrome.kill();
        // A failed clean-up must not hide the reason Chrome could not start.
        try { fs.rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 }); } catch (ignored) { /* left for the system to clear */ }
        throw e;
    }
    ws.addEventListener('close', () => { if (!closed) { failAll('The connection to Chrome closed'); } });
    ws.addEventListener('message', (m) => {
        const msg = JSON.parse(m.data);
        if (msg.id && waiting.has(msg.id)) {
            const entry = waiting.get(msg.id);
            waiting.delete(msg.id);
            clearTimeout(entry.timer);
            if (msg.error) { entry.reject(new Error(entry.method + ': ' + msg.error.message)); } else { entry.resolve(msg.result); }
        }
        if (msg.method === 'Runtime.exceptionThrown') { problems.push('exception: ' + (msg.params.exceptionDetails.exception?.description || msg.params.exceptionDetails.text)); }
        if (msg.method === 'Log.entryAdded' && msg.params.entry.level === 'error') { problems.push('console: ' + msg.params.entry.text + ' ' + (msg.params.entry.url || '')); }
        if (msg.method === 'Page.loadEventFired' && loadListeners.has(msg.sessionId)) { loadListeners.get(msg.sessionId)(); }
    });

    /* One protocol command. Rejects after `seconds`, so a command that never answers cannot hang the run. */
    const send = (method, params = {}, sessionId, seconds = 60) => new Promise((resolve, reject) => {
        const id = ++seq;
        const timer = setTimeout(() => { waiting.delete(id); reject(new Error(method + ' timed out after ' + seconds + ' s')); }, seconds * 1000);
        waiting.set(id, { resolve, reject, timer, method });
        ws.send(JSON.stringify({ id, method, params, sessionId }));
    });

    /* Opens a tab on `url` and waits for its load event (at most `loadSeconds`). */
    async function openTab(url, { loadSeconds = 30, viewport = null } = {}) {
        const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
        const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
        const call = (method, params, seconds) => send(method, params, sessionId, seconds);
        await call('Page.enable');
        await call('Runtime.enable');
        await call('Log.enable');
        if (viewport) { await call('Emulation.setDeviceMetricsOverride', { width: viewport.width, height: viewport.height || 1400, deviceScaleFactor: 1, mobile: viewport.width < 600 }); }
        const loaded = new Promise((resolve) => loadListeners.set(sessionId, resolve));
        const nav = await call('Page.navigate', { url });
        if (nav.errorText) { throw new Error('Could not open ' + url + ': ' + nav.errorText); }
        let timer;
        await Promise.race([loaded, new Promise((resolve) => { timer = setTimeout(resolve, loadSeconds * 1000); })]);
        clearTimeout(timer);
        loadListeners.delete(sessionId);
        return {
            /* Evaluates an expression in the page and returns its value. Promises are awaited. */
            async evaluate(expression, seconds = 240) {
                const r = await call('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }, seconds);
                if (r.exceptionDetails) { throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text); }
                return r.result.value;
            },
            async screenshot(file, { full = true } = {}) {
                const r = await call('Page.captureScreenshot', { format: 'png', captureBeyondViewport: full });
                fs.writeFileSync(file, Buffer.from(r.data, 'base64'));
            },
            call
        };
    }

    async function close() {
        if (closed) { return; }
        closed = true;
        failAll('Chrome was closed');
        // Ask Chrome to close, so its helper processes stop writing to the profile, then make sure it is gone.
        await send('Browser.close', {}, undefined, 2).catch(() => {});
        try { ws.close(); } catch (e) { /* already closed */ }
        await new Promise((resolve) => { if (chrome.exitCode !== null) { resolve(); return; } chrome.once('exit', resolve); chrome.kill(); setTimeout(resolve, 3000).unref(); });
        // Chrome may still be writing as it exits, so a failed clean-up is not an error.
        try { fs.rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 }); } catch (e) { /* left for the system to clear */ }
    }

    return { openTab, close, problems };
}
