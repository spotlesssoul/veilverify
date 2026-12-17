// Regression: legacy anchor-state entries predate the anchorer field;
// validState required it, so the real recorded anchors (7/15/34) loaded
// as corrupt and anchoring was blocked. Found in local console E2E.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { anchorState } from '../src/anchor.mjs';

test('recorded anchor state loads, not corrupt, anchors preserved', () => {
  const st = anchorState();
  assert.notEqual(st.corrupt, true);
  assert.ok(Array.isArray(st.anchors) && st.anchors.length >= 3);
  assert.equal(st.deployed.address, '0xd38eed8dc13ef330405cc69b676ba86f535aebcd');
});
