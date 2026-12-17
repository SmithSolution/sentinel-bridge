import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');

test('manifest.json is valid MV3 with least-privilege permissions and strict CSP', () => {
  const manifestPath = path.join(rootDir, 'manifest.json');
  assert.ok(fs.existsSync(manifestPath), 'manifest.json must exist');

  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  assert.equal(manifest.manifest_version, 3);
  assert.equal(manifest.version, '1.2.0');

  assert.ok(Array.isArray(manifest.permissions), 'permissions must be an array');
  assert.ok(manifest.permissions.includes('storage'), 'permissions must include storage');
  assert.ok(manifest.permissions.includes('sidePanel'), 'permissions must include sidePanel');
  assert.ok(manifest.permissions.includes('activeTab'), 'permissions must include activeTab');
  assert.ok(manifest.permissions.includes('scripting'), 'permissions must include scripting');
  assert.ok(!manifest.permissions.includes('declarativeNetRequest'), 'declarativeNetRequest must not be present');

  assert.deepEqual(manifest.host_permissions, [], 'host_permissions must be empty');
  assert.equal(manifest.content_scripts, undefined, 'static content_scripts must be removed');
  assert.equal(manifest.side_panel?.default_path, 'src/panel/panel.html');

  const csp = manifest.content_security_policy?.extension_pages || '';
  assert.ok(csp.includes("script-src 'self'"), 'CSP must restrict script-src to self');
  assert.ok(csp.includes("object-src 'none'"), 'CSP must set object-src none');
  assert.ok(csp.includes("connect-src 'self' http://localhost:11434"), 'CSP must restrict connect-src');
});

test('all referenced icons and entry points exist on disk', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(rootDir, 'manifest.json'), 'utf8'));

  const iconPaths = new Set([
    ...Object.values(manifest.icons || {}),
    ...Object.values(manifest.action?.default_icon || {})
  ]);

  for (const relPath of iconPaths) {
    const fullPath = path.join(rootDir, relPath);
    assert.ok(fs.existsSync(fullPath), `Missing icon file: ${relPath}`);
  }

  const entryPoints = [
    manifest.background?.service_worker,
    manifest.side_panel?.default_path,
    'src/panel/panel.js',
    'src/panel/panel.css',
    'src/content/content_script.js',
    'src/lib/dompurify.js'
  ];

  for (const relPath of entryPoints) {
    assert.ok(relPath, 'Entry point path must be defined');
    const fullPath = path.join(rootDir, relPath);
    assert.ok(fs.existsSync(fullPath), `Missing entry point: ${relPath}`);
  }
});
