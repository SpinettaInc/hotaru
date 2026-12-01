// Builds the deployable static site into ./public. Dev-time only: the output is
// plain files that any static host can serve.

import { build } from 'esbuild';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { headersFile, securityTxt } from './headers.mjs';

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

// 3. Response headers and security.txt, from the module the website repository also uses.
write(out('_headers'), headersFile());
write(out('.well-known', 'security.txt'), securityTxt());

// The browser extension carries its own copy of the scanner.
fs.copyFileSync(out('hotaru.js'), path.join(root, 'extension', 'hotaru.js'));

// 4. Checksums, so a self-hosted copy can be verified.
const sums = ['hotaru.js', 'hotaru.min.js', 'hotaru.mjs'].map((f) => crypto.createHash('sha256').update(fs.readFileSync(out(f))).digest('hex') + '  ' + f).join('\n') + '\n';
write(out('SHA256SUMS'), sums);

console.log('Built public/ (' + ALL_CHECKS.length + ' checks, hotaru.js ' + Math.round(bundle.length / 1024) + ' KB, min ' + Math.round(fs.statSync(out('hotaru.min.js')).size / 1024) + ' KB)');
console.log('SRI ' + sri);
