/** Mesh checks for the browser and exported model, run with npm test. */
import assert from 'node:assert/strict';
import test from 'node:test';
import { Box3, Vector3 } from 'three';
import { buildRoll, dimensions, radiusAt } from './model.mjs';

test('paper volume tracks length and leaves the core', () => {
  assert.equal(radiusAt(1), 48);
  assert.equal(radiusAt(0), 16);
  assert.ok(Math.abs(radiusAt(.5) ** 2 - 1280) < 1e-9);
  assert.equal((dimensions.outer - dimensions.core) / dimensions.gauge, 160);
});

test('cylinders and web have the study dimensions in mm', () => {
  const model = buildRoll({});
  const body = model.getObjectByName('Wound paper');
  const size = new Box3().setFromObject(body).getSize(new Vector3());
  assert.equal(size.x, 100);
  assert.ok(Math.abs(size.y - 96) < .01 && Math.abs(size.z - 96) < .01);
  const sheet = model.getObjectByName('Perforated leader').geometry.attributes;
  assert.ok(Math.abs(sheet.uv.getY(0) * 80 - 104) < .001);
  assert.equal(sheet.uv.getY(sheet.uv.count - 1), 0);
  for (const coordinate of [0, 1, 2]) {
    assert.equal(sheet.position.array[coordinate], body.geometry.attributes.position.array[coordinate]);
  }
});

test('both section faces point into the open quadrant', () => {
  const model = buildRoll({}, .4, true);
  assert.equal(model.getObjectByName('Perforated leader'), undefined);
  const top = model.getObjectByName('Upper section').geometry.attributes;
  const bottom = model.getObjectByName('Lower section').geometry.attributes;
  assert.ok(top.normal.getZ(0) > .9);
  assert.ok(bottom.normal.getY(0) > .9);
});
