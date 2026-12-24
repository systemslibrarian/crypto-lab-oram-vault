import { expect, test } from '@playwright/test';
import { assertThisLab } from './identity';

const expected = [
  ['doi:10.1145/3177872', 'https://doi.org/10.1145/3177872'],
  ['doi:10.1145/233551.233553', 'https://doi.org/10.1145/233551.233553'],
  ['doi:10.1007/978-3-319-96881-0_18', 'https://doi.org/10.1007/978-3-319-96881-0_18'],
  ['doi:10.1007/978-3-319-61204-1_32', 'https://doi.org/10.1007/978-3-319-61204-1_32'],
  ['doi:10.3233/jcs-171030', 'https://doi.org/10.3233/jcs-171030'],
  ['doi:10.1007/978-3-030-77883-5_12', 'https://doi.org/10.1007/978-3-030-77883-5_12'],
  ['doi:10.1007/978-3-319-45744-4_17', 'https://doi.org/10.1007/978-3-319-45744-4_17'],
  ['doi:10.1109/tifs.2022.3155274', 'https://doi.org/10.1109/tifs.2022.3155274'],
] as const;

test('Further reading is visible on initial load outside main in pinned order', async ({ page }) => {
  await assertThisLab(page, '.');
  const section = page.locator('#further-reading');
  await expect(section).toBeVisible();
  await expect(section.getByRole('heading', { name: 'Further reading' })).toBeVisible();
  await expect(page.locator('main #further-reading')).toHaveCount(0);
  const links = section.locator('a');
  await expect(links).toHaveCount(expected.length);
  for (let index = 0; index < expected.length; index += 1) {
    await expect(links.nth(index)).toHaveText(expected[index]![0]);
    await expect(links.nth(index)).toHaveAttribute('href', expected[index]![1]);
  }
  await page.getByRole('tab', { name: 'Challenge', exact: true }).click();
  await expect(section).toBeVisible();
});
