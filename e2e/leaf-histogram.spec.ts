import { expect, test } from '@playwright/test';

test('the path histogram explains what can be inferred from visit counts', async ({ page }) => {
  await page.goto('.');
  await page.locator('#tab3').click();
  await page.locator('#advInitBtn').click();
  await page.locator('#advRunBtn').click();
  await expect(page.locator('#advStatus')).toContainText('20 total accesses');
  await expect(page.getByText('The histogram drops the order of the visits.', { exact: false })).toBeVisible();
});
