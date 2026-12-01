// Builds the deployable static site into ./public. Dev-time only: the output is
// plain files that any static host can serve.

import { build } from 'esbuild';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const src = (...p) => path.join(root, 'src', ...p);
const out = (...p) => path.join(root, 'public', ...p);
const write = (file, content) => { fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, content); };
const banner = { js: '/*! Hotaru security scanner. GPL-3.0-or-later. https://github.com/SpinettaInc/hotaru */' };
const common = { bundle: true, platform: 'browser', target: 'es2020', loader: { '.css': 'text' }, legalComments: 'none', banner };

fs.rmSync(out(), { recursive: true, force: true });

// 1. The scanner as one file: readable, minified, and as an ES module.
await build({ ...common, entryPoints: [src('web', 'bundle.js')], outfile: out('hotaru.js'), format: 'iife' });
await build({ ...common, entryPoints: [src('web', 'bundle.js')], outfile: out('hotaru.min.js'), format: 'iife', minify: true });
await build({ ...common, entryPoints: [src('web', 'bundle.js')], outfile: out('hotaru.mjs'), format: 'esm' });

// 2. The web app page.
await build({ ...common, entryPoints: [src('web', 'app.js')], outfile: out('assets', 'app.js'), format: 'iife' });
write(out('assets', 'ui.css'), fs.readFileSync(src('web', 'ui.css')));
write(out('assets', 'app.css'), fs.readFileSync(src('web', 'app.css')));
fs.copyFileSync(src('web', 'logo.svg'), out('logo.svg'));

const { VERSION } = await import(src('core', 'util.js'));
const { ALL_CHECKS } = await import(src('core', 'scan.js'));
const bundle = fs.readFileSync(out('hotaru.js'));
const sri = 'sha384-' + crypto.createHash('sha384').update(bundle).digest('base64');
const html = fs.readFileSync(src('web', 'index.html'), 'utf8')
    .replaceAll('__VERSION__', VERSION)
    .replaceAll('__CHECKS__', String(ALL_CHECKS.length))
    .replaceAll('__SIZE__', String(Math.round(bundle.length / 1024)))
    .replace('<html lang="en">', '<html lang="en" data-sri="' + sri + '">');
write(out('index.html'), html);

// 3. Response headers for static hosts that read a _headers file (Cloudflare Pages, Netlify).
// connect-src is open to https: because scanning means talking to whatever site is entered.
write(out('_headers'), `/*
  Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self' https:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'; require-trusted-types-for 'script'; trusted-types 'none'
  Strict-Transport-Security: max-age=31536000; includeSubDomains
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  Referrer-Policy: no-referrer
  Permissions-Policy: geolocation=(), camera=(), microphone=(), payment=(), usb=()
  Cross-Origin-Opener-Policy: same-origin
/hotaru.js
  Access-Control-Allow-Origin: *
  Cross-Origin-Resource-Policy: cross-origin
/hotaru.min.js
  Access-Control-Allow-Origin: *
  Cross-Origin-Resource-Policy: cross-origin
/hotaru.mjs
  Access-Control-Allow-Origin: *
  Cross-Origin-Resource-Policy: cross-origin
`);
write(out('.well-known', 'security.txt'), 'Contact: https://github.com/SpinettaInc/hotaru/security/advisories/new\nExpires: ' + new Date(Date.now() + 300 * 86400000).toISOString().slice(0, 10) + 'T00:00:00Z\nPreferred-Languages: en, ja\n');

// The browser extension carries its own copy of the scanner.
fs.copyFileSync(out('hotaru.js'), path.join(root, 'extension', 'hotaru.js'));

// 4. Checksums, so a self-hosted copy can be verified.
const sums = ['hotaru.js', 'hotaru.min.js', 'hotaru.mjs'].map((f) => crypto.createHash('sha256').update(fs.readFileSync(out(f))).digest('hex') + '  ' + f).join('\n') + '\n';
write(out('SHA256SUMS'), sums);

console.log('Built public/ (' + ALL_CHECKS.length + ' checks, hotaru.js ' + Math.round(bundle.length / 1024) + ' KB, min ' + Math.round(fs.statSync(out('hotaru.min.js')).size / 1024) + ' KB)');
console.log('SRI ' + sri);
