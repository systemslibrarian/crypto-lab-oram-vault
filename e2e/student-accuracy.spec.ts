import { expect, test, type Page } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

const READY = { timeout: 20_000 };

async function initializeTree(page: Page): Promise<void> {
  await page.locator('#tab1').click();
  await page.locator('#initBtn').click();
  await expect(page.locator('#treeStatus')).toContainText('Initialized:', READY);
}

test.beforeEach(async ({ page }) => {
  await page.goto('.');
});

test('a fresh leaf draw may repeat the previous path without identifying a record', async ({ page }) => {
  await initializeTree(page);
  await page.locator('#blockIdInput').fill('5');
  const row = page.getByRole('row', { name: /^B5 leaf \d+$/ });
  const leaf = Number((await row.innerText()).match(/leaf (\d+)/)?.[1]);
  expect(leaf).toBeGreaterThanOrEqual(0);
  expect(leaf).toBeLessThan(16);
  await page.evaluate((previousLeaf) => {
    const original = Crypto.prototype.getRandomValues;
    Crypto.prototype.getRandomValues = function <T extends ArrayBufferView | null>(values: T): T {
      if (values instanceof Uint32Array && values.length === 1) {
        Crypto.prototype.getRandomValues = original;
        values[0] = previousLeaf;
        return values;
      }
      return original.call(this, values) as T;
    };
  }, leaf);

  await page.locator('#readBlockBtn').click();
  await expect(page.locator('#treeStatus')).toContainText('READ(block 5) = "block-5"', READY);
  const caption = page.locator('#positionMap .pm-caption');
  await expect(caption).toContainText(`leaf ${leaf} → leaf ${leaf}`);
  await expect(caption).toContainText('The draw can repeat a leaf');
  await expect(caption).toContainText('timing and access counts remain visible');
  const scan = await new AxeBuilder({ page }).include('#positionMap')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('tree traffic totals count buckets and include the setup passes', async ({ page }) => {
  await initializeTree(page);
  const stats = page.locator('#treeStats .stat');
  const reads = stats.filter({ hasText: 'Buckets read' }).locator('.stat-value');
  const writes = stats.filter({ hasText: 'Buckets written' }).locator('.stat-value');
  const setupBuckets = (16 + 16) * 5;
  await expect(page.locator('#treeTrafficScope')).toContainText('including setup');
  await expect(reads).toHaveText(String(setupBuckets));
  await expect(writes).toHaveText(String(setupBuckets));

  await page.locator('#blockIdInput').fill('0');
  await page.locator('#readBlockBtn').press('Enter');
  await expect(page.locator('#treeStatus')).toContainText('READ(block 0) = "block-0"', READY);
  await expect(reads).toHaveText(String(setupBuckets + 5));
  await expect(writes).toHaveText(String(setupBuckets + 5));

  const scan = await new AxeBuilder({ page }).include('#treeTrafficScope').include('#treeStats')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('tree controls refuse block IDs that would round to another value', async ({ page }) => {
  await initializeTree(page);
  const id = page.getByRole('spinbutton', { name: 'Block ID (0 to 15)' });
  const status = page.locator('#treeStatus');
  const serverReads = page.locator('#treeStats .stat').filter({ hasText: 'Buckets read' }).locator('.stat-value');
  const before = await serverReads.innerText();

  for (const [value, button] of [['1e-999', '#readBlockBtn'], ['1.00000000000000001', '#writeBlockBtn']] as const) {
    await id.fill(value);
    await expect(id).toHaveValue(value);
    await page.locator(button).press('Enter');
    await expect(status).toContainText('Invalid block ID', READY);
    await expect(id).toBeFocused();
    await expect(id).toHaveAttribute('aria-invalid', 'true');
    await expect(id).toHaveAccessibleDescription(/Invalid block ID — enter an integer in \[0, 15\]/);
    await expect(serverReads).toHaveText(before);
  }

  await id.fill('16');
  await expect(id).toHaveAttribute('aria-invalid', 'true');
  await expect(id).toHaveAccessibleDescription(/Invalid block ID — enter an integer in \[0, 15\]/);
  await expect(status).toContainText('Invalid block ID');
  await expect(serverReads).toHaveText(before);

  const scan = await new AxeBuilder({ page }).include('.input-row').include('#treeStatus')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await page.locator('#stepBtn').press('Enter');
  await expect(status).toContainText('server read+wrote path', READY);
  await expect(id).toHaveAccessibleDescription(/Invalid block ID — enter an integer in \[0, 15\]/);

  const afterStep = Number(await serverReads.innerText());
  await id.fill('15');
  await expect(id).not.toHaveAttribute('aria-invalid', 'true');
  await expect(id).toHaveAccessibleDescription('Enter the block ID using digits 0–9.');
  await page.locator('#readBlockBtn').press('Enter');
  await expect(status).toContainText('READ(block 15) = "block-15"', READY);
  await expect(serverReads).toHaveText(String(afterStep + 5));
});

test('fixed-size text blocks preserve a leading BOM and refuse ambiguous trailing NUL', async ({ page }) => {
  await initializeTree(page);
  await page.locator('#blockIdInput').fill('0');

  await page.locator('#blockValueInput').fill('\uFEFFA');
  await page.locator('#writeBlockBtn').click();
  await expect(page.locator('#treeStatus')).toContainText('WRITE(block 0', READY);
  await page.locator('#readBlockBtn').click();
  await expect(page.locator('#treeStatus')).toContainText('READ(block 0) = "\uFEFFA"', READY);

  const serverReads = page
    .locator('#treeStats .stat')
    .filter({ hasText: 'Buckets read' })
    .locator('.stat-value');
  const readsBefore = await serverReads.innerText();
  await page.locator('#blockValueInput').evaluate((input) => {
    (input as HTMLInputElement).value = 'A\0';
  });
  await page.locator('#writeBlockBtn').click();
  await expect(page.locator('#treeStatus')).toContainText('may not end with U+0000');
  await expect(serverReads).toHaveText(readsBefore);
});

test('blank text and the literal empty label have distinct write and read results', async ({ page }) => {
  await initializeTree(page);
  const valueField = page.getByRole('textbox', { name: 'Value to write (up to 32 UTF-8 bytes)' });
  const status = page.locator('#treeStatus');
  for (const [value, quoted] of [['', '""'], ['(empty)', '"(empty)"']] as const) {
    await valueField.fill(value);
    await page.locator('#writeBlockBtn').click();
    await expect(status).toContainText(`WRITE(block 5 = ${quoted})`, READY);
    await page.locator('#readBlockBtn').click();
    await expect(status).toContainText(`READ(block 5) = ${quoted}:`, READY);
  }
  await expect(valueField).toHaveAccessibleDescription(/Blank text is valid/);
  const scan = await new AxeBuilder({ page }).include('#blockValueHelp').include('#treeStatus')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('overlong text is refused without truncating the entry or accessing the vault', async ({ page }) => {
  await initializeTree(page);
  const field = page.getByRole('textbox', { name: 'Value to write (up to 32 UTF-8 bytes)' });
  const status = page.locator('#treeStatus');
  const serverReads = page.locator('#treeStats .stat').filter({ hasText: 'Buckets read' }).locator('.stat-value');
  await expect(field).toHaveAccessibleDescription(/Longer values are refused before any block access/);
  await page.locator('#readBlockBtn').click();
  await expect(status).toContainText('READ(block 5) = "block-5"', READY);

  for (const overlong of ['A'.repeat(32) + 'B', '📚'.repeat(9)]) {
    const countBefore = await serverReads.innerText();
    await field.fill('');
    await page.keyboard.insertText(overlong);
    await expect(field).toHaveValue(overlong);
    await page.locator('#writeBlockBtn').press('Enter');
    await expect(status).toContainText('Block text must be at most 32 UTF-8 bytes.');
    await expect(field).toBeFocused();
    await expect(field).toHaveAttribute('aria-invalid', 'true');
    await expect(field).toHaveAccessibleDescription(/Block text must be at most 32 UTF-8 bytes/);
    await expect(serverReads).toHaveText(countBefore);
    await expect(field).toHaveValue(overlong);
  }

  const beforeEdit = await serverReads.innerText();
  await field.fill('📚'.repeat(8) + 'A');
  await expect(field).toHaveAttribute('aria-invalid', 'true');
  await expect(field).toHaveAccessibleDescription(/Block text must be at most 32 UTF-8 bytes/);
  await expect(status).toContainText('Block text must be at most 32 UTF-8 bytes.');
  await expect(serverReads).toHaveText(beforeEdit);

  await page.locator('#readBlockBtn').click();
  await expect(status).toContainText('READ(block 5) = "block-5"', READY);
  for (const exact of ['A'.repeat(32), '📚'.repeat(8)]) {
    await field.fill(exact);
    await expect(field).not.toHaveAttribute('aria-invalid', 'true');
    await expect(field).not.toHaveAccessibleDescription(/Block text must be at most 32 UTF-8 bytes/);
    await page.locator('#writeBlockBtn').click();
    await expect(status).toContainText(`WRITE(block 5 = "${exact}")`, READY);
    await page.locator('#readBlockBtn').click();
    await expect(status).toContainText(`READ(block 5) = "${exact}"`, READY);
  }
  const scan = await new AxeBuilder({ page }).include('#ex1 .input-row')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('multiline entry is refused without silently changing the draft or stored value', async ({ page }) => {
  await initializeTree(page);
  const field = page.locator('#blockValueInput');
  const status = page.locator('#treeStatus');
  const counts = page.locator('#treeStats');
  const before = await counts.innerText();

  await field.fill('');
  await page.keyboard.insertText('Line one\nLine two');
  await expect(field).toHaveValue('Line one\nLine two');
  await page.locator('#writeBlockBtn').press('Enter');
  await expect(field).toHaveValue('Line one\nLine two');
  await expect(field).toBeFocused();
  await expect(field).toHaveAttribute('aria-invalid', 'true');
  await expect(field).toHaveAccessibleDescription(/Remove the line break before writing/);
  await expect(counts).toHaveText(before, { useInnerText: true });

  await page.locator('#readBlockBtn').click();
  await expect(status).toContainText('READ(block 5) = "block-5"', READY);
  await field.fill('Library café 📚');
  await expect(field).not.toHaveAttribute('aria-invalid', 'true');
  await page.locator('#writeBlockBtn').click();
  await expect(status).toContainText('WRITE(block 5 = "Library café 📚")', READY);
  await page.locator('#readBlockBtn').click();
  await expect(status).toContainText('READ(block 5) = "Library café 📚"', READY);

  const scan = await new AxeBuilder({ page }).include('#ex1 .input-row').include('#treeStatus')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('tree reinitialization withdraws old results and disables access until setup succeeds', async ({ page }) => {
  await initializeTree(page);
  const status = page.locator('#treeStatus');
  const init = page.locator('#initBtn');
  const access = page.locator('#stepBtn, #autoBtn, #serverViewBtn, #readBlockBtn, #writeBlockBtn');
  const evidence = page.locator('#serverTree, #clientTree, #treeStats, #stashDisplay');
  await page.locator('#readBlockBtn').click();
  await expect(status).toContainText('READ(block 5) = "block-5"', READY);
  await expect(page.locator('.pm-row')).toHaveCount(16);

  await page.evaluate(() => {
    const generateKey = crypto.subtle.generateKey;
    crypto.subtle.generateKey = async () => {
      crypto.subtle.generateKey = generateKey;
      await new Promise<void>(resolve => window.addEventListener('fail-tree-setup', () => resolve(), { once: true }));
      throw new Error('Classroom setup failed');
    };
  });
  await init.press('Enter');
  await expect(status).toContainText('Initializing ORAM');
  await expect(init).toBeFocused();
  await expect(init).toHaveAttribute('aria-disabled', 'true');
  await page.keyboard.press('Enter');
  await expect(status).toContainText('Initializing ORAM');
  await expect(page.locator('#readBlockBtn')).toBeDisabled({ timeout: 2000 });
  for (const control of await access.all()) await expect(control).toBeDisabled();
  for (const panel of await evidence.all()) await expect(panel).toBeEmpty();
  await expect(page.locator('.pm-row')).toHaveCount(0);
  await expect(page.locator('.ei-row')).toHaveCount(0);

  await page.evaluate(() => window.dispatchEvent(new Event('fail-tree-setup')));
  await expect(status).toContainText('Classroom setup failed');
  for (const control of await access.all()) await expect(control).toBeDisabled();
  await expect(init).toBeEnabled();
  await expect(init).toBeFocused();

  await init.press('Enter');
  await expect(status).toContainText('Initialized:', READY);
  await expect(init).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(page.locator('#stepBtn')).toBeFocused();
  for (const control of await access.all()) await expect(control).toBeEnabled();
  await page.locator('#readBlockBtn').press('Enter');
  await expect(status).toContainText('READ(block 5) = "block-5"', READY);
  await expect(page.locator('.pm-new')).toHaveCSS('opacity', '1', { timeout: 300 });
  const scan = await new AxeBuilder({ page }).include('#initBtn').include('#treeStatus').include('#positionMap')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('successful adversary reinitialization retires the prior sample and verdict', async ({ page }) => {
  await page.locator('#tab3').click();
  await page.locator('#advInitBtn').click();
  await expect(page.locator('#advStatus')).toContainText('Initialized.');
  await page.locator('#advRunBtn').click();
  await expect(page.locator('#advAnalysis')).toContainText('goodness-of-fit', READY);
  await expect(page.locator('#advAnalysis')).toContainText('scaled to the busiest leaf');
  await expect(page.locator('#advAnalysis')).toContainText('need ≥5 expected/leaf');

  await page.evaluate(() => {
    const original = crypto.subtle.decrypt;
    crypto.subtle.decrypt = async function (...args) {
      crypto.subtle.decrypt = original;
      document.documentElement.dataset.classroomReadPaused = 'yes';
      await new Promise<void>((resolve) => {
        window.addEventListener('resume-classroom-read', () => resolve(), { once: true });
      });
      return original.apply(this, args);
    };
  });
  await page.locator('#advRunBtn').click();
  await expect(page.locator('#advInitBtn')).toBeDisabled();
  await expect(page.locator('#advClearBtn')).toBeDisabled();
  await expect(page.locator('#advAnalysis')).toHaveText('Collecting a sample; no current histogram or verdict.');
  await expect(page.locator('html')).toHaveAttribute('data-classroom-read-paused', 'yes');
  await page.evaluate(() => window.dispatchEvent(new Event('resume-classroom-read')));
  await expect(page.locator('#advStatus')).toContainText('40 total accesses', READY);
  await expect(page.locator('#advClearBtn')).toBeEnabled();

  await page.evaluate(() => {
    const original = crypto.subtle.decrypt;
    crypto.subtle.decrypt = async () => {
      crypto.subtle.decrypt = original;
      throw new Error('Classroom read did not complete');
    };
  });
  await page.locator('#advRunBtn').click();
  await expect(page.locator('#advAnalysis')).toHaveText('Batch incomplete; sample discarded, with no histogram or verdict.');
  await expect(page.locator('#advServerLog .access-row')).toHaveCount(0);
  await expect(page.locator('#advClientLog .access-row')).toHaveCount(0);



  await page.locator('#advInitBtn').click();
  await expect(page.locator('#advStatus')).toContainText('Initialized.');
  await expect(page.locator('#advServerLog .access-row')).toHaveCount(0);
  await expect(page.locator('#advClientLog .access-row')).toHaveCount(0);
  await expect(page.locator('#advAnalysis')).toHaveText(
    'New sample initialized; no histogram or verdict yet.',
  );
});

test('post-access narration reports the actual bucket or the valid stash outcome', async ({ page }) => {
  await initializeTree(page);
  await page.locator('#blockIdInput').fill('5');
  await page.locator('#blockValueInput').fill('location witness');
  await page.locator('#writeBlockBtn').click();
  await expect(page.locator('#treeStatus')).toContainText('WRITE(block 5', READY);

  const caption = await page.locator('#positionMap .pm-caption').innerText();
  const inStash = await page
    .locator('#stashDisplay .stash-block')
    .filter({ hasText: /^B5:/ })
    .count();
  if (inStash > 0) {
    expect(caption).toContain('remains in the client stash after write-back');
  } else {
    const focused = page.locator('#evictionInvariant .ei-row.ei-focus');
    await expect(focused).toHaveCount(1);
    const bucket = /→ B(\d+)/.exec(await focused.innerText())?.[1];
    expect(bucket).toBeTruthy();
    expect(caption).toContain(`was written to bucket B${bucket} on that old path`);
  }
});

test('the stash statistic names its transient phase and lack of a capacity threshold', async ({ page }) => {
  await initializeTree(page);
  await expect(page.locator('#treeStats')).toContainText('Transient Pre-eviction Peak');
  await expect(page.locator('#stashPeakScope')).toContainText('after a path is loaded and before write-back');
  await expect(page.locator('#stashPeakScope')).toContainText('enforces no finite stash capacity');
  await expect(page.locator('#stashPeakScope')).toContainText('persistent post-write-back stash');
});

test('eviction explains a legal placement above a full deepest bucket', async ({ page }) => {
  await page.evaluate(() => {
    const randomValues = crypto.getRandomValues.bind(crypto);
    crypto.getRandomValues = (array) => {
      if (array instanceof Uint32Array && array.length === 1) {
        array[0] = 0; // All fixture blocks share leaf 0. Keep encryption randomness intact.
        return array;
      }
      return randomValues(array);
    };
  });
  await initializeTree(page);
  await page.locator('#blockIdInput').fill('5');
  await page.locator('#readBlockBtn').click();
  await expect(page.locator('#treeStatus')).toContainText('READ(block 5', READY);

  const rows = page.locator('#evictionInvariant .ei-row');
  await expect(rows).toHaveCount(16);
  const leafRows = rows.filter({ has: page.locator('.ei-bucket').filter({ hasText: /^B15$/ }) });
  await expect(leafRows).toHaveCount(4);
  const parentRows = rows.filter({ has: page.locator('.ei-bucket').filter({ hasText: /^B7$/ }) });
  await expect(parentRows).toHaveCount(4);
  await expect(parentRows.first()).toContainText('leaf 0 and write-back leaf 0 share buckets through B15');
  await expect(parentRows.first()).toContainText('because the deeper eligible slots were filled');
  await expect(page.locator('#serverTree').getByRole('img')).toHaveAccessibleName(/equal-size encrypted blobs/);

  const audit = await new AxeBuilder({ page }).include('#evictionRule').include('#evictionInvariant').include('#serverTree')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(audit.violations).toEqual([]);
});

test('the ordinary comparison describes the demo stash and measures both routes', async ({ page }) => {
  await page.locator('#tab5').click();
  await expect(page.locator('#ex5 .panel-client').first()).toContainText('client stash with no enforced capacity');
  await expect(page.locator('#hierStatus')).toHaveText('Not yet run.');
  await page.getByRole('button', { name: 'Run same workload through both' }).click();

  const summary = page.locator('#hierSummary');
  await expect(summary).toContainText('16/16 blocks', READY);
  await expect(summary).toContainText('124 server slots, 40 slots transferred per access');
  await expect(summary).toContainText('client stash with no enforced capacity');
  await expect(summary).toContainText('341 server slots');
  await expect(page.locator('#hierComparisonBody tr')).toHaveCount(8);
  await expect(page.locator('#hierTrafficScope')).toBeVisible();
  await expect(page.locator('#hierComparisonTable')).toHaveAccessibleDescription(
    /excludes vault initialization and the final check that rereads all 16 blocks in each vault/,
  );

  const { violations } = await new AxeBuilder({ page })
    .include('#hierSummary')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze();
  expect(violations).toEqual([]);
});


test('a replay retires the previous log while pending or after failure', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  const replay = page.locator('#replayBtn');
  const status = page.locator('#replayStatus');
  const server = page.locator('#replayServerLog');
  const client = page.locator('#replayClientLog');

  await replay.click();
  await expect(status).toContainText('Done.', READY);
  await expect(client).toContainText('block 10 read three times');
  const accessibility = await new AxeBuilder({ page })
    .include('#replayBtn').include('#replayStatus')
    .include('#replayServerLog').include('#replayClientLog')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(accessibility.violations).toEqual([]);

  await page.evaluate(() => {
    const generateKey = crypto.subtle.generateKey;
    crypto.subtle.generateKey = async () => {
      crypto.subtle.generateKey = generateKey;
      await new Promise<void>((resolve) => {
        window.addEventListener('finish-replay-initialization', () => resolve(), { once: true });
      });
      throw new Error('Classroom initialization stopped');
    };
  });
  await replay.click();
  await expect(replay).toBeDisabled();
  await expect(server).toHaveText('Waiting for this replay to complete.');
  await expect(client).toHaveText('Waiting for this replay to complete.');
  await page.evaluate(() => window.dispatchEvent(new Event('finish-replay-initialization')));
  await expect(status).toContainText('Replay failed: Error: Classroom initialization stopped');
  await expect(server).toHaveText('Replay incomplete. No current results.');
  await expect(client).toHaveText('Replay incomplete. No current results.');
  await expect(replay).toBeEnabled();
  await replay.click();
  await expect(status).toContainText('Done.', READY);
  await expect(server).toContainText('20 blobs read + 20 written');
});

test('walkthrough publishes a server trace only after an access completes', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.locator('#tab2').click();
  await page.locator('#walkInitBtn').click();
  await expect(page.locator('#walkStatus')).toContainText('Ready.', READY);
  const read = page.locator('#walkReadBtn');
  const next = page.locator('#walkNextBtn');
  const log = page.locator('#walkServerLogLines');
  const status = page.locator('#walkStatus');

  async function preview(): Promise<void> {
    await read.click();
    const steps = page.locator('#walkSteps li');
    await expect(steps.nth(0)).toHaveAttribute('aria-current', 'step');
    for (let i = 0; i < 5; i++) await next.click();
    await expect(status).toContainText('Step 6/7 preview');
    await expect(steps.nth(5)).toHaveAttribute('aria-current', 'step');
    await expect(page.locator('#walkSteps [aria-current="step"]')).toHaveCount(1);
    await expect(log).toHaveText('(no current access yet)');
  }

  await preview();
  await next.press('Enter');
  await expect(status).toContainText('Complete!', READY);
  await expect(read).toBeFocused();
  await expect(page.locator('#walkSteps li').nth(6)).toHaveAttribute('aria-current', 'step');
  await expect(log).toContainText('WRITE: buckets');
  await expect(page.locator('#stepDetail6')).toContainText('Returned:');

  await page.evaluate(() => {
    const generateKey = crypto.subtle.generateKey;
    crypto.subtle.generateKey = async () => {
      crypto.subtle.generateKey = generateKey;
      await new Promise<void>(resolve => {
        window.addEventListener('fail-walk-setup', () => resolve(), { once: true });
      });
      throw new Error('Classroom walkthrough setup failed');
    };
  });
  const init = page.locator('#walkInitBtn');
  await init.press('Enter');
  await expect(status).toHaveText('Initializing…');
  await expect(init).toBeFocused();
  await expect(init).toHaveAttribute('aria-disabled', 'true');
  await page.keyboard.press('Enter');
  await expect(status).toHaveText('Initializing…');
  await expect(log).toHaveText('(no accesses yet)');
  await expect(page.locator('#stepDetail1')).not.toContainText('actual new mapping');
  await expect(page.locator('#stepDetail6')).toHaveText('No access completed yet.');
  await page.evaluate(() => window.dispatchEvent(new Event('fail-walk-setup')));
  await expect(status).toContainText('Classroom walkthrough setup failed');
  await expect(read).toBeDisabled();
  await expect(page.locator('#stepDetail6')).toHaveText('No access completed yet.');
  await expect(init).toBeFocused();
  await expect(init).toBeEnabled();
  await init.press('Enter');
  await expect(status).toContainText('Ready.', READY);
  await expect(page.locator('#stepDetail6')).toHaveText('No access completed yet.');

  await preview();
  await page.evaluate(() => {
    const decrypt = crypto.subtle.decrypt;
    crypto.subtle.decrypt = async () => {
      crypto.subtle.decrypt = decrypt;
      await new Promise<void>(resolve => window.addEventListener('fail-walk-read', () => resolve(), { once: true }));
      throw new Error('Classroom access did not complete');
    };
  });
  await next.press('Enter');
  await expect(status).toHaveText('Step 7/7: running the access.');
  await expect(log).toHaveText('(no current access yet)');
  await expect(read).toBeDisabled();
  await expect(next).toBeDisabled();
  await expect(next).toBeFocused();
  await expect(page.locator('#walkSteps li').nth(6)).toHaveAttribute('aria-current', 'step');
  await page.keyboard.press('Enter');
  await page.evaluate(() => window.dispatchEvent(new Event('fail-walk-read')));
  await expect(status).toContainText('Encrypted block failed AES-GCM authentication');
  await expect(log).toHaveText('Access incomplete. No completed trace is shown.');
  await expect(page.locator('#stepDetail6')).toHaveText('No result returned.');
  await expect(next).toBeDisabled();
  await expect(read).toBeEnabled();
  await expect(read).toBeFocused();
  const scan = await new AxeBuilder({ page }).include('#walkStatus').include('#walkServerLog')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('a replacement vault withdraws the previous tree result before any further access', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await initializeTree(page);
  await page.locator('#blockIdInput').fill('5');
  await page.locator('#blockValueInput').fill('CLASSROOM');
  await page.locator('#writeBlockBtn').click();
  await expect(page.locator('#treeStatus')).toContainText('WRITE(block 5 = "CLASSROOM")', READY);
  await expect(page.locator('#treeStats .stat')).toHaveCount(6);

  await page.locator('#tab2').click();
  await page.evaluate(() => {
    const generateKey = crypto.subtle.generateKey;
    crypto.subtle.generateKey = async () => {
      crypto.subtle.generateKey = generateKey;
      throw new Error('Classroom setup stopped before replacement');
    };
  });
  await page.locator('#walkInitBtn').click();
  await expect(page.locator('#walkStatus')).toContainText('Classroom setup stopped');
  await page.locator('#tab1').click();
  await expect(page.locator('#treeStatus')).toContainText('WRITE(block 5 = "CLASSROOM")');
  await expect(page.locator('#readBlockBtn')).toBeEnabled();

  await page.locator('#tab2').click();
  await page.locator('#walkInitBtn').click();
  await expect(page.locator('#walkStatus')).toContainText('Ready.', READY);
  await page.locator('#walkReadBtn').click();
  for (let step = 0; step < 6; step++) await page.locator('#walkNextBtn').click();
  await expect(page.locator('#walkStatus')).toContainText('Complete!', READY);
  await expect(page.locator('#walkServerLogLines')).toContainText('20 encrypted blobs');
  await page.locator('#tab1').click();
  await expect(page.locator('#treeStatus')).toContainText('Vault replaced');
  await expect(page.locator('#treeStatus')).not.toContainText('CLASSROOM');
  await expect(page.locator('#treeStats .stat')).toHaveCount(0);
  await expect(page.locator('#clientTree svg')).toHaveCount(0);
  await expect(page.locator('#serverTree svg')).toHaveCount(0);
  await expect(page.locator('#positionMap')).toContainText('Initialize ORAM');
  await expect(page.locator('#serverViewBtn')).toBeDisabled();
  await expect(page.locator('#readBlockBtn')).toBeDisabled();

  await page.locator('#initBtn').click();
  await expect(page.locator('#treeStatus')).toContainText('Initialized:', READY);
  await page.locator('#readBlockBtn').click();
  await expect(page.locator('#treeStatus')).toContainText('READ(block 5) = "block-5"', READY);
  await page.locator('#tab2').click();
  await expect(page.locator('#walkStatus')).toContainText('Vault replaced');
  await expect(page.locator('#walkReadBtn')).toBeDisabled();
  await expect(page.locator('#stepDetail6')).toHaveText('No access completed yet.');
  await expect(page.locator('#walkServerLogLines')).toHaveText('(no accesses yet)');
  const accessibility = await new AxeBuilder({ page }).include('#ex2')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(accessibility.violations).toEqual([]);
});

test('the hierarchy link opens the comparison and warns before replacing the shared vault', async ({ page }) => {
  await page.goto('./#ex5');
  await expect(page.locator('#tab5')).toHaveAttribute('aria-selected', 'true');
  const run = page.getByRole('button', { name: 'Run same workload through both' });
  await expect(run).toHaveAccessibleDescription(/replaces any shared vault from the other exhibits/);
  await expect(page.locator('#hierStatus')).toHaveText('Not yet run.');

  await initializeTree(page);
  await page.locator('#blockIdInput').fill('5');
  await page.locator('#blockValueInput').fill('CLASSROOM');
  await page.locator('#writeBlockBtn').click();
  await expect(page.locator('#treeStatus')).toContainText('WRITE(block 5 = "CLASSROOM")', READY);

  await page.locator('#tab5').click();
  await page.evaluate(() => {
    const generateKey = crypto.subtle.generateKey;
    crypto.subtle.generateKey = async () => {
      crypto.subtle.generateKey = generateKey;
      await new Promise<void>(resolve => window.addEventListener('start-comparison', () => resolve(), { once: true }));
      return generateKey.call(crypto.subtle, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    };
  });
  await run.press('Enter');
  await expect(page.locator('#hierStatus')).toContainText('Running both real constructions');
  await expect(run).toBeFocused();
  await expect(run).toHaveAttribute('aria-disabled', 'true');
  await run.press('Enter');
  await expect(page.locator('#hierComparisonBody')).toContainText('Current run in progress.');
  await page.evaluate(() => window.dispatchEvent(new Event('start-comparison')));
  await expect(page.locator('#hierStatus')).toContainText('8 workload operations measured and 16/16 blocks', READY);
  await expect(run).toBeFocused();
  await expect(run).toBeEnabled();
  await expect(page.locator('#hierComparisonBody tr')).toHaveCount(8);
  await expect(page.locator('#hierComparisonBody tr').first()).toContainText('20 read + 20 write = 40');
  await expect(page.locator('#hierComparisonBody tr').first().locator('td').nth(5)).toHaveText('62');
  await page.locator('#tab1').click();
  await expect(page.locator('#treeStatus')).toContainText('Vault replaced');
  await expect(page.locator('#treeStatus')).not.toContainText('CLASSROOM');
  await expect(page.locator('#readBlockBtn')).toBeDisabled();

  await page.locator('#tab5').click();
  const scan = await new AxeBuilder({ page }).include('#ex5')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('a pending ordinary tree access replaces the previous result and locks the action controls', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await initializeTree(page);
  const id = page.locator('#blockIdInput');
  const status = page.locator('#treeStatus');
  const read = page.locator('#readBlockBtn');
  const write = page.locator('#writeBlockBtn');
  const init = page.locator('#initBtn');
  await id.fill('2');
  await read.press('Enter');
  await expect(status).toContainText('READ(block 2) = "block-2"');
  await id.fill('5');

  const pausePath = () => page.evaluate(() => {
    const decrypt = crypto.subtle.decrypt.bind(crypto.subtle);
    crypto.subtle.decrypt = async (algorithm, key, data) => {
      crypto.subtle.decrypt = decrypt;
      await new Promise<void>(resolve => {
        document.addEventListener('complete-classroom-path', () => resolve(), { once: true });
        document.documentElement.dataset.classroomPathPending = 'true';
      });
      delete document.documentElement.dataset.classroomPathPending;
      return decrypt(algorithm, key, data);
    };
  });
  const letPathFinish = () => page.evaluate(() => document.dispatchEvent(new Event('complete-classroom-path')));
  await pausePath();
  await read.press('Enter');
  await expect(page.locator('html')).toHaveAttribute('data-classroom-path-pending', 'true');
  await expect(status).toHaveText('Reading block 5…');
  await expect(read).toBeFocused();
  await expect(write).toHaveAttribute('aria-disabled', 'true');
  await expect(init).toHaveAttribute('aria-disabled', 'true');
  await letPathFinish();
  await expect(status).toContainText('READ(block 5) = "block-5"');
  await expect(read).toBeEnabled();
  await expect(read).toBeFocused();

  await page.locator('#blockValueInput').fill('Library café');
  await pausePath();
  await write.press('Enter');
  await expect(page.locator('html')).toHaveAttribute('data-classroom-path-pending', 'true');
  await expect(status).toHaveText('Writing block 5…');
  await expect(write).toBeFocused();
  await letPathFinish();
  await expect(status).toContainText('WRITE(block 5 = "Library café")');
  await read.press('Enter');
  await expect(status).toContainText('READ(block 5) = "Library café"');
  const scan = await new AxeBuilder({ page }).include('#treeStatus').include('#blockIdInput').include('#blockValueInput')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
