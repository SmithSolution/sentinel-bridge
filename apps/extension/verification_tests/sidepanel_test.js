import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');

test('panel.html contains required UI controls, tabs, and modal without unsafe inline code', () => {
  const htmlPath = path.join(rootDir, 'src', 'panel', 'panel.html');
  const html = fs.readFileSync(htmlPath, 'utf8');

  const requiredIds = [
    'status-pill',
    'btn-kill',
    'modal-confirm',
    'panel-command',
    'panel-scan',
    'panel-perms',
    'panel-audit',
    'panel-settings',
    'audit-tbody',
    'btn-toggle-arm',
    'command-select',
    'btn-execute'
  ];

  for (const id of requiredIds) {
    assert.ok(html.includes(`id="${id}"`), `panel.html missing required element #${id}`);
  }

  assert.ok(!html.includes('innerHTML'), 'panel.html must not reference innerHTML');
  assert.ok(!/\beval\s*\(/.test(html), 'panel.html must not contain eval(');
});

test('panel.css defines design tokens, light theme, and armed status pill styles', () => {
  const cssPath = path.join(rootDir, 'src', 'panel', 'panel.css');
  const css = fs.readFileSync(cssPath, 'utf8');

  assert.ok(css.includes(':root'), 'panel.css must define :root CSS variables');
  assert.ok(css.includes('.light-theme'), 'panel.css must define .light-theme');
  assert.ok(css.includes('.status-pill.armed'), 'panel.css must define .status-pill.armed');
});

test('panel.js imports vendored DOMPurify and sanitizeText', () => {
  const jsPath = path.join(rootDir, 'src', 'panel', 'panel.js');
  const js = fs.readFileSync(jsPath, 'utf8');

  assert.ok(js.includes("from '../lib/dompurify.js'"), 'panel.js must import vendored dompurify.js');
  assert.ok(js.includes("from '../lib/sanitize_content.js'"), 'panel.js must import sanitize_content.js');
});
