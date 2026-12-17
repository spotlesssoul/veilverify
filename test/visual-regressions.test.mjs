// Visual re-audit 2458d15 regressions (static guards; geometry itself is
// proven by scripts/visual-regression.mjs in headless Chromium):
//  - sidebar Protected card clipped at 1910x877 with no scroll: flex column
//    children shrank below content instead of the sidebar scrolling
//  - empty amber verdict bars after Clear session, persisting on reload:
//    clear emptied innerHTML but left inline display:block on .atkout
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const site = readFileSync(new URL('../site/index.html', import.meta.url), 'utf8');
const local = readFileSync(new URL('../public/index.html', import.meta.url), 'utf8');

for (const [name, html] of [['site', site], ['local console', local]]) {
  test(`${name}: sidebar children never flex-shrink (sidebar scrolls instead)`, () => {
    assert.match(html, /\.side>\*\{flex:0 0 auto\}/);
    assert.match(html, /\.side\{[^}]*overflow-y:auto/);
  });

  test(`${name}: compact sidebar spacing at short viewports`, () => {
    assert.match(html, /@media\(max-height:920px\) and \(min-width:761px\)/);
  });

  test(`${name}: empty verdict bars never render`, () => {
    assert.match(html, /\.atkout:empty\{display:none!important\}/);
    assert.match(html, /pre:empty\{display:none!important\}/);
  });

  test(`${name}: clear session removes inline display from verdict bars`, () => {
    const clear = html.slice(html.indexOf("$('#gmClear').onclick"));
    assert.match(clear.slice(0, 900), /style\.display='none'/);
  });
}
