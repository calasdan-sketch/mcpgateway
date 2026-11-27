/** The published tarball must contain every file the CLI reads at runtime. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');

test('package.json "files" ships the example config that `init` reads', () => {
  const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
  assert.ok(pkg.files.includes('mcpgateway.example.yaml'), '"files" must include mcpgateway.example.yaml');
});
