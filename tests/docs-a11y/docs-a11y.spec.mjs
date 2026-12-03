import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const docsPath = path.resolve(import.meta.dirname, '../../docs/index.html');
const docsUrl = pathToFileURL(docsPath).href;

test.describe('Drover Docs Accessibility & Responsive Conformance', () => {
  for (const mode of ['light', 'dark']) {
    test(`passes axe-core WCAG 2.1 AA checks in ${mode} mode`, async ({ page }) => {
      await page.emulateMedia({ colorScheme: mode });
      await page.setViewportSize({ width: 1280, height: 900 });
      await page.goto(docsUrl, { waitUntil: 'domcontentloaded' });

      const results = await new AxeBuilder({ page })
        .withTags(['wcag2a', 'wcag2aa'])
        .analyze();

      const violations = results.violations.map(
        (v) => `${v.id} (${v.impact}): ${v.help} [${v.nodes.length} node(s)]`
      );
      expect(violations, `Axe violations in ${mode} mode:\n${violations.join('\n')}`).toEqual([]);
    });
  }

  for (const width of [320, 390, 768]) {
    test(`zero horizontal overflow at mobile/tablet viewport ${width}px`, async ({ page }) => {
      await page.setViewportSize({ width, height: 844 });
      await page.goto(docsUrl, { waitUntil: 'domcontentloaded' });

      const overflow = await page.evaluate(() => {
        return document.documentElement.scrollWidth - document.documentElement.clientWidth;
      });
      expect(overflow, `Detected ${overflow}px horizontal overflow at width=${width}`).toBeLessThanOrEqual(1);
    });
  }

  test('supports roving tablist arrow navigation and mobile dialog.showModal() Escape handling', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 900 });
    await page.goto(docsUrl, { waitUntil: 'domcontentloaded' });

    const tabs = page.locator('[role="tab"]');
    const tabCount = await tabs.count();
    if (tabCount >= 2) {
      await tabs.first().focus();
      await page.keyboard.press('ArrowRight');
      const secondSelected = await tabs.nth(1).getAttribute('aria-selected');
      expect(secondSelected).toBe('true');

      await page.keyboard.press('ArrowLeft');
      const firstSelected = await tabs.first().getAttribute('aria-selected');
      expect(firstSelected).toBe('true');
    }

    // Mobile drawer dialog test
    await page.setViewportSize({ width: 390, height: 844 });
    const menuBtn = page.locator('button[aria-controls], button.nav-toggle, button[aria-label*="Menu" i]').first();
    if (await menuBtn.isVisible()) {
      await menuBtn.click();
      const dialog = page.locator('dialog[open]');
      await expect(dialog).toBeVisible();
      await page.keyboard.press('Escape');
      await expect(dialog).toBeHidden();
    }
  });
});
