import AxeBuilder from '@axe-core/playwright'
import { expect, test } from '@playwright/test'

for (const width of [390, 1280]) {
  test(`skip to content focuses the ORAM Vault lesson at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 })
    await page.goto('./')
    const lesson = page.locator('#main-content')
    const skip = page.getByRole('link', { name: /^Skip to (main )?content$/i })
    await expect(lesson.getByRole('heading', { name: 'ORAM Vault', exact: true })).toBeVisible()
    await expect(skip).toHaveCount(1)
    await page.keyboard.press('Tab')
    await expect(skip).toBeFocused()
    await expect(skip).toBeInViewport()
    await page.keyboard.press('Enter')
    await expect(lesson).toBeFocused()
    await page.keyboard.press('Tab')
    await expect(lesson.locator(':focus')).toHaveCount(1)

    if (width === 390) {
      const scan = await new AxeBuilder({ page }).include('.exhibit-strip')
        .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze()
      expect(scan.violations).toEqual([])
    }
  })
}
