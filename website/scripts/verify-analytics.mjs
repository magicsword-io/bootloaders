import assert from 'node:assert/strict';
import { readFile, readdir } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runInNewContext } from 'node:vm';

const dist = resolve(dirname(fileURLToPath(import.meta.url)), '../dist');
const origin = 'https://www.bootloaders.io';
const id = 'G-9F510YT8DQ';
const scriptPattern = /<script\b[^>]*\bdata-bootloaders-analytics(?:=""|(?=[\s>]))[^>]*>([\s\S]*?)<\/script>/g;
const routes = ['index.html', 'search/index.html', 'bootloaders/index.html',
  'api/index.html', 'revocations/index.html', 'detections/index.html', 'about/index.html'];
for (const item of await readdir(join(dist, 'bootloaders'), { withFileTypes: true })) {
  if (item.isDirectory()) routes.push('bootloaders/' + item.name + '/index.html');
}
let source;
for (const route of routes) {
  const html = await readFile(join(dist, route), 'utf8');
  const scripts = [...html.matchAll(scriptPattern)];
  assert.equal(scripts.length, 1, route + ': one shared analytics initializer');
  assert.equal(html.split(id).length - 1, 1, route + ': one existing measurement ID');
  source ??= scripts[0][1];
  assert.equal(scripts[0][1], source, route + ': identical initializer');
}

function initialize(url, { navigator = {}, referrer = '', doNotTrack } = {}) {
  const tags = [];
  const window = { doNotTrack };
  const document = {
    referrer,
    querySelector: () => tags[0],
    createElement: () => ({ setAttribute() {} }),
    head: { appendChild(tag) { tags.push(tag); } }
  };
  const context = { window, document, location: new URL(url), navigator, URL };
  runInNewContext(source, context);
  runInNewContext(source, context); // duplicate initialization must not duplicate the tag
  return { tags, commands: JSON.parse(JSON.stringify(window.dataLayer ?? [])).map(x => Array.from({ length: Object.keys(x).length }, (_, i) => x[i])) };
}

for (const path of ['/', '/search/', '/bootloaders/fixture/']) {
  const { tags, commands } = initialize(origin + path, { referrer: 'https://example.org/article' });
  assert.equal(tags.length, 1);
  assert.equal(tags[0].src, 'https://www.googletagmanager.com/gtag/js?id=' + id);
  assert.equal(tags[0].async, true);
  assert.equal(tags[0].referrerPolicy, 'origin');
  assert.equal(commands.length, 2);
  assert.equal(commands[0][0], 'js');
  assert.deepEqual(commands[1], ['config', id, {
    page_location: origin + path, page_referrer: 'https://example.org',
    allow_google_signals: false, allow_ad_personalization_signals: false
  }]);
}
for (const [url, options] of [
  ['http://localhost:4321/', {}],
  ['https://preview.example.org/', {}],
  [origin + '/search/?q=synthetic-test-hash', {}],
  [origin + '/#private-fragment', {}],
  [origin + '/', { referrer: origin + '/search/?q=synthetic-test-hash' }],
  [origin + '/', { navigator: { doNotTrack: '1' } }],
  [origin + '/', { doNotTrack: '1' }],
  [origin + '/', { navigator: { globalPrivacyControl: true } }],
]) {
  assert.deepEqual(initialize(url, options), { tags: [], commands: [] });
}
console.log('Verified existing analytics initializer on ' + routes.length + ' HTML routes; production-only, opt-out, query/referrer and duplicate guards passed.');
