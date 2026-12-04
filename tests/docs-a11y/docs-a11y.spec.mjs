import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import path from 'node:path';
import fs from 'node:fs';
import { pathToFileURL } from 'node:url';

const docsDir = path.resolve(import.meta.dirname, '../../docs');
const pages = [
  'index.html',
  'getting-started.html',
  'powershell.html',
  'analytic-rules.html',
  'agents.html',
  'operations.html',
  'azure-devops.html',
  'reference.html'
];

const pageUrl = (file) => pathToFileURL(path.join(docsDir, file)).href;

test.describe('Drover Docs Multi-Page Accessibility & Responsive Conformance', () => {
  for (const file of pages) {
    for (const mode of ['light', 'dark']) {
      test(`${file} passes axe-core WCAG 2.1 AA checks in ${mode} mode`, async ({ page }) => {
        await page.emulateMedia({ colorScheme: mode });
        await page.setViewportSize({ width: 1280, height: 900 });
        await page.goto(pageUrl(file), { waitUntil: 'domcontentloaded' });

        const results = await new AxeBuilder({ page })
          .withTags(['wcag2a', 'wcag2aa'])
          .analyze();

        const violations = results.violations.map(
          (v) => `${v.id} (${v.impact}): ${v.help} [${v.nodes.length} node(s)]`
        );
        expect(violations, `Axe violations on ${file} in ${mode} mode:\n${violations.join('\n')}`).toEqual([]);
      });
    }

    for (const width of [320, 390, 768]) {
      test(`${file} has zero horizontal overflow at ${width}px`, async ({ page }) => {
        await page.setViewportSize({ width, height: 844 });
        await page.goto(pageUrl(file), { waitUntil: 'domcontentloaded' });

        const overflow = await page.evaluate(() => {
          return document.documentElement.scrollWidth - document.documentElement.clientWidth;
        });
        expect(overflow, `Detected ${overflow}px horizontal overflow on ${file} at width=${width}`).toBeLessThanOrEqual(1);
      });
    }
  }

  test('supports roving tablist arrow navigation and mobile dialog.showModal() Escape handling', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 900 });
    await page.goto(pageUrl('powershell.html'), { waitUntil: 'domcontentloaded' });

    const tabs = page.locator('[role="tab"]');
    expect(await tabs.count()).toBeGreaterThanOrEqual(2);
    await tabs.first().focus();
    await page.keyboard.press('ArrowRight');
    expect(await tabs.nth(1).getAttribute('aria-selected')).toBe('true');

    await page.keyboard.press('ArrowLeft');
    expect(await tabs.first().getAttribute('aria-selected')).toBe('true');

    // Mobile drawer dialog test
    await page.setViewportSize({ width: 390, height: 844 });
    const menuBtn = page.locator('button[aria-controls="mobile-nav"]');
    await expect(menuBtn).toBeVisible();
    await menuBtn.click();
    const dialog = page.locator('dialog[open]');
    await expect(dialog).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(dialog).toBeHidden();
  });

  test('reference page supports query-string filtering and all internal doc links resolve', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 900 });
    await page.goto(`${pageUrl('reference.html')}?q=import-droveranalyticrule`, { waitUntil: 'domcontentloaded' });

    const visibleRows = page.locator('#ref-table tbody tr:not(.is-hidden)');
    await expect(visibleRows).toHaveCount(1);
    await expect(visibleRows.first()).toContainText('Import-DroverAnalyticRule');

    // Verify all local relative links across all docs pages point to existing files
    for (const file of pages) {
      await page.goto(pageUrl(file), { waitUntil: 'domcontentloaded' });
      const hrefs = await page.evaluate(() =>
        Array.from(document.querySelectorAll('a[href]'))
          .map((a) => a.getAttribute('href'))
          .filter((h) => h && h.startsWith('./'))
      );
      for (const href of hrefs) {
        const clean = href.split('#')[0].split('?')[0];
        const target = path.resolve(docsDir, clean);
        expect(fs.existsSync(target), `Broken link ${href} in ${file} -> ${target}`).toBe(true);
      }
    }
  });
});
