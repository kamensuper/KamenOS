/** Offline lab regression for make check: verify the catalogue, slider units
 * and status announcements while changing the geometry and release speed. */
import assert from 'node:assert/strict';
import test from 'node:test';
import { chromium } from 'playwright';

test('lab updates metrics continuously but announces only feasibility changes', async context => {
  const browser = await chromium.launch();
  context.after(() => browser.close());
  const page = await browser.newPage({offline: true});
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  await page.goto(new URL('./lab.html', import.meta.url).href);
  const status = page.getByRole('status');
  assert.equal(await status.count(), 1);
  assert.equal(await status.textContent(), 'Within limits');
  assert.equal(await page.locator('.metrics').getAttribute('aria-live'), null);
  assert.match(await page.locator('#count').textContent(), /^293 of 2,835 pass/);
  assert.equal(await page.locator('#score').textContent(), '1.0408 g');
  await status.evaluate(element => {
    window.announcements = [];
    const observer = new MutationObserver(() => window.announcements.push(element.textContent));
    observer.observe(element, {childList: true, characterData: true, subtree: true});
  });

  const radius = page.getByRole('slider', {name: 'Full radius', exact: true});
  await radius.press('ArrowLeft');
  assert.equal(await radius.getAttribute('aria-valuetext'), '44 mm');
  assert.equal(await page.locator('#coast').textContent(), '54.4 mm');
  await radius.press('ArrowRight');
  const fill = page.getByRole('slider', {name: 'Paper remaining', exact: true});
  await fill.fill('25');
  await fill.fill('50');
  assert.equal(await fill.getAttribute('aria-valuetext'), '50% · 35.8 mm radius');
  assert.deepEqual(await page.evaluate(() => window.announcements), []);

  await page.getByRole('button', {name: 'Fast pull'}).click();
  const speed = page.getByRole('slider', {name: 'Release speed', exact: true});
  assert.equal(await speed.getAttribute('aria-valuetext'), '0.80 m/s');
  assert.match(await page.locator('#reason').textContent(), /more than one sheet of coast/);
  assert.match(await page.locator('#count').textContent(), /^78 of 2,835 pass/);
  await page.getByRole('button', {name: 'Use best design'}).click();
  assert.equal(await page.locator('#score').textContent(), '1.1209 g');
  assert.equal(await radius.getAttribute('aria-valuetext'), '44 mm');
  await page.getByRole('button', {name: 'Baseline'}).click();
  assert.equal(await radius.getAttribute('aria-valuetext'), '48 mm');
  assert.deepEqual(await page.evaluate(() => window.announcements), ['Outside limits', 'Within limits']);
  assert.deepEqual(errors, []);
});
