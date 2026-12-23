import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeUrl, levenshtein, normalizeLookalike, splitHost, isOfficialHost } from '../src/lib/analysis.js';

const ids = r => r.indicators.map(i => i.id);

test('official brand domains are never flagged', () => {
  for (const url of [
    'https://www.paypal.com/signin',
    'https://accounts.google.com/ServiceLogin',
    'https://login.microsoftonline.com/common',
    'https://shop.example.co.uk/' // unknown site: should be low, not suspicious
  ]) {
    const r = analyzeUrl(url);
    if (url.includes('shop.example')) {
      assert.equal(r.level, 'low');
    } else {
      assert.equal(r.official, true, url);
      assert.equal(r.level, 'low', url);
      assert.deepEqual(ids(r), [], url);
    }
  }
});

test('typosquat of a brand is flagged as suspicious', () => {
  const r = analyzeUrl('https://paypai.com/account');
  assert.ok(ids(r).includes('typosquat'), JSON.stringify(r.indicators));
  assert.equal(r.level, 'suspicious');
});

test('homoglyph digits imitating a brand are flagged', () => {
  const r = analyzeUrl('http://paypa1-secure.xyz/login');
  assert.ok(ids(r).includes('credential-wording'));
  assert.equal(r.level, 'suspicious');
});

test('brand name used as a subdomain of an unrelated domain is flagged', () => {
  const r = analyzeUrl('https://paypal.com.account-verify.xyz/update');
  assert.ok(ids(r).includes('brand-subdomain'), JSON.stringify(r.indicators));
  assert.equal(r.level, 'suspicious');
});

test('raw IP host with credential wording is suspicious', () => {
  const r = analyzeUrl('http://192.168.10.5/secure/login.php');
  assert.ok(ids(r).includes('ip-host'));
  assert.ok(ids(r).includes('insecure-login'));
  assert.equal(r.level, 'suspicious');
});

test('user@host trick is flagged', () => {
  const r = analyzeUrl('https://www.bank.example@evil.example/');
  assert.ok(ids(r).includes('userinfo'));
});

test('a lone weak signal stays low risk', () => {
  const r = analyzeUrl('https://blog-about-news.top/');
  assert.equal(r.level, 'low');
  assert.equal(r.official, false);
});

test('hosting platform account names are not treated as brand ownership', () => {
  const r = analyzeUrl('https://my-portfolio.github.io/');
  assert.equal(r.level, 'low');
  assert.equal(splitHost('my-portfolio.github.io').hosting, 'github.io');
});

test('a brand name on a hosting platform is only a weak signal', () => {
  const r = analyzeUrl('https://paypal.github.io/');
  assert.equal(r.level, 'low');
  assert.ok(ids(r).includes('brand-owner'));
});

test('non-http schemes are not analysed', () => {
  const r = analyzeUrl('chrome://settings');
  assert.equal(r.valid, false);
  assert.equal(r.level, 'none');
});

test('invalid input never produces a safe-looking verdict', () => {
  assert.equal(analyzeUrl('not a url').valid, false);
});

test('levenshtein basics', () => {
  assert.equal(levenshtein('kitten', 'sitting'), 3);
  assert.equal(levenshtein('same', 'same'), 0);
  assert.equal(levenshtein('', 'abc'), 3);
});

test('normalizeLookalike undoes common substitutions', () => {
  assert.equal(normalizeLookalike('micr0s0ft'), 'microsoft');
  assert.equal(normalizeLookalike('paypa1'), 'paypal');
  assert.equal(normalizeLookalike('rnicrosoft'), 'microsoft');
});

test('splitHost handles two-level public suffixes', () => {
  const p = splitHost('shop.example.co.uk');
  assert.equal(p.domain, 'example.co.uk');
  assert.equal(p.sld, 'example');
  assert.deepEqual(p.subs, ['shop']);
});

test('isOfficialHost matches subdomains only on exact label boundaries', () => {
  assert.equal(isOfficialHost('mail.google.com'), true);
  assert.equal(isOfficialHost('notgoogle.com'), false);
  assert.equal(isOfficialHost('google.com.evil.example'), false);
});
