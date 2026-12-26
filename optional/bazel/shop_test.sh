#!/usr/bin/env bash
set -euo pipefail
cp -RL pricing shop "$TEST_TMPDIR"
cd "$TEST_TMPDIR"
mkdir -p node_modules/@demo
ln -s ../../pricing node_modules/@demo/pricing
"$NODE" --input-type=module <<'JS'
import assert from 'node:assert/strict'
import { total } from './shop/checkout.ts'
import { preview } from './shop/preview.ts'
assert.equal(total(100), 450)
assert.equal(preview, 100)
JS
