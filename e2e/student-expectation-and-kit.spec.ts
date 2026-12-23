import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('explains sample variation and local permissions in the idle Challenge', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('./#challenge');
  await page.locator('#student-exercise').selectOption('path');
  await page.locator('#student-worked summary').press('Enter');
  await expect(page.locator('#student-reference-values')).toBeVisible();
  await expect(page.locator('#student-reference-values')).toContainText('Expected success rate 50%');
  await expect(page.locator('#student-reference-values')).toContainText('A finite batch can finish above or below 50%');

  const notice = page.locator('#student-native-kit-notice');
  const download = page.getByRole('link', { name: 'Download the Python kit' });
  await expect(notice).toBeVisible();
  await expect(notice).toContainText('Run only your own or trusted Python files');
  await expect(download).toHaveAttribute('href', 'oram-vault-python-kit.zip');
  await expect(download).toHaveAccessibleDescription(/local account’s permissions/);
  await expect(page.locator('#student-python-fallback a')).toHaveAttribute('aria-describedby', /student-native-kit-notice/);
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'ready');

  const result = await new AxeBuilder({ page }).include('#student-native-kit-notice').include('#student-python-kit')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(result.violations).toEqual([]);
});
