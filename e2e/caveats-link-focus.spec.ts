import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('the introduction link focuses the security caveats in the cost exhibit', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('./');
  const link = page.getByRole('link', { name: /See the full security caveats/ });
  const heading = page.getByRole('heading', { name: 'Security Caveats' });
  await link.focus();
  await page.keyboard.press('Enter');
  await expect(page.locator('#tab4')).toHaveAttribute('aria-selected', 'true');
  await expect(heading).toBeInViewport();
  await expect(heading).toBeFocused();
  await expect(page).toHaveURL(/#caveats$/);

  await page.keyboard.press('Tab');
  const notes = page.getByRole('group', { name: 'Security caveats and limitations' });
  await expect(notes).toBeFocused();
  await expect(notes).toContainText('Timing and termination remain visible.');
  const scan = await new AxeBuilder({ page }).include('#ex4')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('a direct caveats link opens the associated cost exhibit', async ({ page }) => {
  await page.goto('./#caveats');
  await expect(page.locator('#tab4')).toHaveAttribute('aria-selected', 'true');
  await expect(page.getByRole('heading', { name: 'Security Caveats' })).toBeInViewport();
});
