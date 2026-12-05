import { test, expect } from '@playwright/test';

async function ready(page) {
  await page.goto('./');
  await expect(page.locator('body')).toHaveAttribute('data-ready', 'true');
}

test('verifies the default example and steps through the walk', async ({ page }) => {
  await ready(page);
  await expect(page.getByRole('status')).toContainText('Accepted');
  await expect(page.getByRole('list', { name: 'Instructions' }).getByRole('listitem').first()).toHaveText('r6 = r1');
  await page.getByRole('button', { name: 'Next', exact: true }).click();
  await page.getByRole('button', { name: 'Next', exact: true }).click();
  await expect(page.locator('#stepinfo')).toContainText('Step 3 of');
  await expect(page.locator('#stepinfo')).toContainText('after insn 2');
  await expect(page.locator('#regs')).toContainText('pkt_end()');
});

test('shows pruning points and the cost without pruning', async ({ page }) => {
  await ready(page);
  await page.getByRole('combobox', { name: 'Example' }).selectOption({ label: 'prune heavy' });
  await expect(page.getByRole('status')).toContainText('24 pruned');
  await expect(page.getByRole('status')).toContainText('Without pruning: BPF program is too large');
  await page.getByRole('button', { name: 'Next prune' }).click();
  await expect(page.locator('#stepinfo')).toContainText('pruned at insn');
  await expect(page.locator('li.pruned').first()).toBeVisible();
});

test('runs the parser on the sample packet', async ({ page }) => {
  await ready(page);
  await page.getByRole('button', { name: 'Run on the packet' }).click();
  await expect(page.getByLabel('Run result')).toContainText('r0 = 1 (0x1)');
});

test('rejects an unsafe program with the kernel-style message and register state', async ({ page }) => {
  await ready(page);
  await page.getByRole('textbox', { name: 'eBPF assembly' }).fill('r2 = *(u64 *)(r1 + 0)\nr0 = *(u8 *)(r2 + 0)\nexit');
  await page.getByRole('button', { name: 'Verify' }).click();
  await expect(page.getByRole('status')).toContainText('Rejected at insn 1: invalid access to packet, off=0 size=1');
  await expect(page.locator('li.err')).toHaveText('r0 = *(u8 *)(r2 + 0)');
});

test('fits 375 px with Verdana and no sideways overflow', async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 800 });
  await ready(page);
  await page.addStyleTag({ content: '*{font-family: Verdana !important}' });
  await page.getByRole('combobox', { name: 'Example' }).selectOption({ label: 'loop sum' });
  await page.getByRole('slider', { name: 'Step' }).fill('40');
  const over = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(over).toBeLessThanOrEqual(0);
  const wide = await page.evaluate(() =>
    [...document.querySelectorAll('select, textarea, input, button, canvas, .reg')].filter((e) => e.getBoundingClientRect().right > 375.5).length,
  );
  expect(wide).toBe(0);
  await page.screenshot({ path: 'test-results/mobile.png', fullPage: true });
});
