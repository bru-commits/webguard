// End-to-end test: loads the unpacked extension into a real Chromium and exercises
// navigation blocking, warnings, "proceed anyway", allowlisting and feed-refresh failure handling.
//
// Run with a display (on Linux without one, wrap in xvfb-run):
//   PLAYWRIGHT_MODULE=/path/to/node_modules/playwright/index.mjs \
//   CHROME_PATH=/usr/bin/google-chrome \
//   xvfb-run -a node tests/e2e/webguard.e2e.mjs
//
// Feed hosts can be seeded for the test (the real storage path is used; only the download is skipped).
// Network access to threat feeds is NOT required: a refresh failure is itself one of the checks.
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const extensionPath = resolve(here, '../..');
const chromePath = process.env.CHROME_PATH || '/usr/bin/google-chrome';

const playwrightEntry = process.env.PLAYWRIGHT_MODULE
  ? pathToFileURL(process.env.PLAYWRIGHT_MODULE).href
  : 'playwright';
const { chromium } = await import(playwrightEntry);

const results = [];
function check(name, ok, detail = '') {
  results.push({ name, ok, detail });
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? '  (' + detail + ')' : ''}`);
}

const userDataDir = mkdtempSync(join(process.env.TMPDIR || tmpdir(), 'webguard-e2e-'));
const context = await chromium.launchPersistentContext(userDataDir, {
  executablePath: chromePath,
  headless: false,
  args: [
    `--disable-extensions-except=${extensionPath}`,
    `--load-extension=${extensionPath}`,
    '--no-sandbox',
    '--disable-gpu'
  ]
});

const consoleErrors = [];
context.on('weberror', e => consoleErrors.push(String(e.error?.() ?? e)));

let sw = context.serviceWorkers()[0];
if (!sw) sw = await context.waitForEvent('serviceworker', { timeout: 20000 });
const extId = new URL(sw.url()).host;
const extPage = path => `chrome-extension://${extId}/${path}`;

// Seed a confirmed-feed entry through the real storage path (download step is skipped).
async function seedFeed(hosts) {
  await sw.evaluate(async h => {
    const { feedMeta = {} } = await chrome.storage.local.get('feedMeta');
    await chrome.storage.local.set({
      feeds: { openphish: { hosts: h, updatedAt: Date.now() } },
      feedMeta: { ...feedMeta, openphish: { status: 'ok', at: Date.now(), count: h.length } }
    });
  }, hosts);
  await sw.evaluate(() => new Promise(r => setTimeout(r, 300)));
}

async function waitForUrl(page, pred, timeout = 8000) {
  const start = Date.now();
  while (Date.now() - start < timeout) {
    if (pred(page.url())) return true;
    await page.waitForTimeout(150);
  }
  return false;
}

async function navigate(url) {
  const page = await context.newPage();
  // Navigation to unresolvable hosts errors out; the extension acts before that.
  await page.goto(url, { waitUntil: 'commit', timeout: 15000 }).catch(() => {});
  return page;
}

try {
  // ---- 0. Defaults and graceful feed failure ---------------------------------------
  // Defaults are written from onInstalled, which completes shortly after the worker starts.
  let settings;
  for (let i = 0; i < 30 && !settings; i++) {
    settings = await sw.evaluate(() => chrome.storage.local.get('settings').then(d => d.settings));
    if (!settings) await new Promise(r => setTimeout(r, 200));
  }
  check('default settings: protection on and confirmed threats blocked', settings?.protectionEnabled === true && settings?.blockConfirmed === true, JSON.stringify(settings ?? null).slice(0, 160));

  // ---- 1. Typosquat / credential wording on an unknown domain -> warning page -------
  const warnPage = await navigate('http://paypai-login.xyz/signin');
  const warned = await waitForUrl(warnPage, u => u.startsWith(extPage('src/interstitial/interstitial.html')));
  check('suspicious site is redirected to the warning page', warned, warnPage.url().slice(0, 90));
  if (warned) {
    const params = new URL(warnPage.url()).searchParams;
    check('warning page keeps original URL and uses warn mode', params.get('mode') === 'warn' && params.get('u') === 'http://paypai-login.xyz/signin');
    await warnPage.waitForFunction(() => document.getElementById('title')?.textContent?.length > 5 && !document.getElementById('title').textContent.includes('checking'), null, { timeout: 8000 }).catch(() => {});
    const title = await warnPage.locator('#title').textContent();
    const badge = await warnPage.locator('#badge').textContent();
    check('warning page says "suspicious", not "confirmed"', /^suspicious/i.test(badge.trim()) && !/^confirmed/i.test(badge.trim()), `${badge} | ${title}`);
    const reasons = await warnPage.locator('#reasons li').allTextContents();
    check('warning page explains the heuristic reasons', reasons.length >= 2, reasons.join(' | ').slice(0, 160));
    await warnPage.close();
  }

  // ---- 2. Low-risk unknown site is NOT shown as safe and not blocked -----------------
  const lowPage = await navigate('http://quiet-garden-notes.example/');
  await lowPage.waitForTimeout(1500);
  check('unknown low-risk site is not redirected', !lowPage.url().startsWith('chrome-extension://'), lowPage.url().slice(0, 80));
  await lowPage.close();

  // ---- 3. Confirmed feed match -> automatic block --------------------------------------
  await seedFeed(['bad-login.example.net', 'drop-site.example.org']);
  const blockPage = await navigate('https://bad-login.example.net/verify');
  const blocked = await waitForUrl(blockPage, u => u.startsWith(extPage('src/interstitial/interstitial.html')));
  check('confirmed feed match is automatically blocked', blocked, blockPage.url().slice(0, 90));
  if (blocked) {
    await blockPage.waitForFunction(() => !document.getElementById('title').textContent.includes('checked'), null, { timeout: 8000 }).catch(() => {});
    const badge = await blockPage.locator('#badge').textContent();
    const title = await blockPage.locator('#title').textContent();
    check('block page labels the result as a confirmed threat', /confirmed/i.test(badge) && /blocked/i.test(title), `${badge} | ${title}`);
    const summary = await blockPage.locator('#summary').textContent();
    check('block page names the feed that listed the domain', /OpenPhish/.test(summary), summary.slice(0, 120));

    // ---- 4. "Proceed anyway" grants a 30-minute session allowance -------------------
    await blockPage.locator('#proceed').click();
    await blockPage.waitForTimeout(2500);
    // The host does not resolve in the test environment, so Chrome shows its own error page.
    // What matters is that the navigation left the warning page and targeted the original URL.
    const afterProceed = blockPage.url();
    const leftWarning = !afterProceed.startsWith(extPage('src/interstitial/interstitial.html'));
    check('"Proceed anyway" navigates away from the block page', leftWarning, afterProceed.slice(0, 80));
    await blockPage.waitForTimeout(1500);
    check('after proceeding, the site is not redirected again', !blockPage.url().startsWith('chrome-extension://'), blockPage.url().slice(0, 80));
  }

  // ---- 5. Allowlist bypasses warnings -----------------------------------------------------
  const opts = await context.newPage();
  await opts.goto(extPage('src/options/options.html'));
  await opts.waitForLoadState('domcontentloaded');
  await opts.locator('form[data-list="allow"] input[name="host"]').fill('paypai-login.xyz');
  await opts.locator('form[data-list="allow"] button[type="submit"]').click();
  await opts.waitForTimeout(800);
  const allowItems = await opts.locator('#allowList li .host').allTextContents();
  check('options page adds a domain to the allowlist', allowItems.includes('paypai-login.xyz'), allowItems.join(','));

  const allowedPage = await navigate('http://paypai-login.xyz/signin');
  await allowedPage.waitForTimeout(1500);
  check('allowlisted domain is not redirected to the warning page', !allowedPage.url().startsWith('chrome-extension://'), allowedPage.url().slice(0, 80));
  await allowedPage.close();

  // Invalid entries are rejected in the UI.
  await opts.locator('form[data-list="block"] input[name="host"]').fill('not a domain');
  await opts.locator('form[data-list="block"] button[type="submit"]').click();
  await opts.waitForTimeout(500);
  const blockErr = await opts.locator('[data-error="block"]').textContent();
  check('invalid domain is rejected in the blocklist form', blockErr.length > 0, blockErr);

  // Toggling protection off stops checks.
  await opts.locator('label.setting', { hasText: 'Protection enabled' }).click();
  await opts.waitForTimeout(500);
  const protectionOff = await sw.evaluate(() => chrome.storage.local.get('settings').then(d => d.settings.protectionEnabled));
  check('options switch turns protection off in storage', protectionOff === false);
  const offPage = await navigate('http://paypai.com/login');
  await offPage.waitForTimeout(1200);
  check('protection off: suspicious site is not redirected', !offPage.url().startsWith('chrome-extension://'));
  await offPage.close();
  await opts.locator('label.setting', { hasText: 'Protection enabled' }).click();
  await opts.waitForTimeout(500);

  // ---- 6. Feed refresh failure degrades gracefully ----------------------------------------
  const refresh = await opts.evaluate(() => chrome.runtime.sendMessage({ type: 'refreshFeeds' }));
  const openphish = refresh.data.find(f => f.id === 'openphish');
  check('feed refresh failure is reported, not thrown', refresh.ok === true && openphish?.status === 'error', openphish?.error || JSON.stringify(refresh).slice(0, 120));
  check('last-known feed data is kept after a failed refresh', openphish?.loaded >= 1, `loaded=${openphish?.loaded}`);
  // A host not yet proceeded through, so this exercises the feed data directly.
  const stillBlocks = await navigate('https://drop-site.example.org/');
  const stillBlocked = await waitForUrl(stillBlocks, u => u.startsWith(extPage('src/interstitial/interstitial.html')));
  check('confirmed threats still block using last-known data', stillBlocked);
  await stillBlocks.close();

  // ---- 7. Popup renders without errors -----------------------------------------------------
  const popup = await context.newPage();
  const popupErrors = [];
  popup.on('pageerror', e => popupErrors.push(e.message));
  await popup.goto(extPage('src/popup/popup.html'));
  await popup.waitForTimeout(1200);
  const feedRows = await popup.locator('#feeds li').count();
  check('popup renders the feed list', feedRows >= 3, `${feedRows} rows`);
  check('popup has no script errors', popupErrors.length === 0, popupErrors.join(' | '));
  await popup.close();

  // ---- 8. Threat log records flagged hostnames only -----------------------------------------
  const threats = await sw.evaluate(() => chrome.storage.local.get('threats').then(d => d.threats || []));
  const hostsLogged = threats.map(t => t.host);
  check('threat log contains flagged hostnames (warned and blocked)', hostsLogged.includes('bad-login.example.net') && hostsLogged.includes('paypai-login.xyz'), hostsLogged.join(', '));
  const protectionBack = await sw.evaluate(() => chrome.storage.local.get('settings').then(d => d.settings.protectionEnabled));
  check('protection is switched back on after the toggle test', protectionBack === true);
  check('threat log stores no full URLs or paths', threats.every(t => !('url' in t) && !/\//.test(t.host)));
} catch (err) {
  check('test run completed without exception', false, err.stack || String(err));
} finally {
  await context.close();
}

const failed = results.filter(r => !r.ok);
console.log(`\n${results.length - failed.length}/${results.length} checks passed`);
if (consoleErrors.length) console.log('Console errors observed:\n  ' + consoleErrors.join('\n  '));
process.exit(failed.length ? 1 : 0);
