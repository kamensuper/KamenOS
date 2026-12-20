/** Browser regression for make check. Exercise export recovery in the offline
 * viewer and inspect the geometry, units and materials delivered by Save GLB. */
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import validator from 'gltf-validator';
import { chromium } from 'playwright';

async function failNextExport(page) {
  await page.evaluate(() => {
    const createURL = URL.createObjectURL;
    URL.createObjectURL = blob => {
      if (blob.type !== 'model/gltf-binary') return createURL(blob);
      URL.createObjectURL = createURL;
      throw new Error('Simulated GLB download failure');
    };
  });
  await page.getByRole('button', {name: 'Save GLB'}).click();
  const message = page.locator('#message');
  await message.waitFor({state: 'visible'});
  assert.match(await message.textContent(), /Export failed/);
}

async function checkExport(page, cut, radius) {
  const [download] = await Promise.all([
    page.waitForEvent('download'),
    page.getByRole('button', {name: 'Save GLB'}).click()
  ]);
  assert.equal(download.suggestedFilename(), 'tissue-roll.glb');
  const bytes = await readFile(await download.path());
  const {issues} = await validator.validateBytes(bytes, {format: 'glb'});
  assert.deepEqual(issues.messages.filter(issue => issue.severity < 2), []);

  const jsonLength = bytes.readUInt32LE(12);
  const model = JSON.parse(bytes.toString('utf8', 20, 20 + jsonLength));
  const root = model.nodes[model.scenes[model.scene].nodes[0]];
  assert.deepEqual([root.matrix[0], root.matrix[5], root.matrix[10]], [.001, .001, .001]);
  const parts = new Map(root.children.map(index => {
    const node = model.nodes[index];
    return [node.name, model.meshes[node.mesh].primitives[0]];
  }));
  assert.equal(parts.has('Perforated leader'), !cut);
  assert.equal(parts.has('Upper section'), cut);
  assert.equal(parts.has('Lower section'), cut);
  const body = parts.get('Wound paper');
  const bounds = model.accessors[body.attributes.POSITION];
  assert.equal(bounds.max[0] - bounds.min[0], 100);
  assert.ok(Math.abs(bounds.min[1] + radius) < .01, 'exported winding radius in mm');
  const textures = new Set();
  for (const name of ['Wound paper', 'Left paper edge', 'Cardboard bore', 'Cardboard tube']) {
    const material = model.materials[parts.get(name).material];
    const texture = model.textures[material.pbrMetallicRoughness.baseColorTexture.index];
    const image = model.images[texture.source];
    assert.equal(image.mimeType, 'image/png');
    assert.ok(model.bufferViews[image.bufferView].byteLength > 0);
    textures.add(texture.source);
  }
  assert.equal(textures.size, 4);
}

test('offline bundle renders, orbits and exports the selected winding', async context => {
  const browser = await chromium.launch({args: ['--enable-unsafe-swiftshader']});
  context.after(() => browser.close());
  const page = await browser.newPage({offline: true, viewport: {width: 860, height: 740}});
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  page.on('console', message => {
    if (message.type() === 'error') errors.push(message.text());
  });
  await page.goto(new URL('./out/public/model.html', import.meta.url).href);
  assert.deepEqual(errors, []);
  assert.ok(await page.locator('#message').isHidden());
  assert.equal(await page.locator('#diameter').textContent(), 'Ø 96.0 mm');
  const canvas = page.locator('#model');
  await canvas.focus();
  const initial = await canvas.screenshot();
  await canvas.press('ArrowRight');
  assert.ok(!initial.equals(await canvas.screenshot()), 'orbit must change the rendered pixels');
  await failNextExport(page);
  await checkExport(page, false, 48);
  assert.ok(await page.locator('#message').isHidden(), 'retry must clear the export error');

  await page.getByRole('slider').fill('50');
  const section = page.getByRole('button', {name: 'Cutaway'});
  await section.click();
  assert.equal(await section.getAttribute('aria-pressed'), 'true');
  assert.equal(await page.locator('#diameter').textContent(), 'Ø 71.6 mm');
  await checkExport(page, true, Math.sqrt(1280));
  await failNextExport(page);
  await page.getByRole('button', {name: 'Reset'}).click();
  assert.ok(await page.locator('#message').isHidden(), 'reset must clear the export error');
  assert.equal(await section.getAttribute('aria-pressed'), 'false');
  assert.equal(await page.locator('#remaining').textContent(), '100%');
  assert.deepEqual(errors, []);
});
