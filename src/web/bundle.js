/*! Hotaru security scanner. GPL-3.0-or-later. https://spinetta.tech */
// Entry point of public/hotaru.js, the single file loaded by a script tag,
// the bookmarklet or the console snippet. Exposes window.Hotaru.

import * as api from '../index.js';
import { open } from './overlay.js';
import { createScannerUi, renderReport } from './ui.js';
import { SELF_ATTRIBUTE } from './collect.js';

import { translator } from './i18n.js';

const Hotaru = { ...api, open, createScannerUi, renderReport, translator };

if (typeof window !== 'undefined') {
    window.Hotaru = Hotaru;
    // <script src="hotaru.js" data-hotaru="open"> opens the panel as soon as the page is ready.
    const tag = document.currentScript;
    if (tag && tag.getAttribute(SELF_ATTRIBUTE) === 'open') {
        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', () => open());
        } else {
            open();
        }
    }
}

export default Hotaru;
