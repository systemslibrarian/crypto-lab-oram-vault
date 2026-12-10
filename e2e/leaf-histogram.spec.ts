import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

test('the path histogram explains what can be inferred from visit counts', async ({ page }) => {
  await page.goto('.');
  await page.locator('#tab3').click();
  await page.locator('#advInitBtn').click();
  await page.locator('#advRunBtn').click();
  await expect(page.locator('#advStatus')).toContainText('20 total accesses');
  await expect(page.getByText('The histogram drops the order of the visits.', { exact: false })).toBeVisible();
  await expect(page.locator('#advAnalysis')).toContainText('The chi-square threshold assumes independent visits');
  await expect(page.locator('#advAnalysis')).toContainText('cannot check that assumption');
  await expect(page.locator('#advAnalysis')).toContainText('Choose the total number of visits before collecting them');
  await expect(page.locator('#advAnalysis')).toContainText('stopping at the first rejection can raise the overall false-alarm rate');
  const scan = await new AxeBuilder({ page }).include('#advAnalysis')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
