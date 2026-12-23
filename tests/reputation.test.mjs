import { test } from 'node:test';
import assert from 'node:assert/strict';
import { evaluateUrl, buildFeedIndex, listHas, LEVEL } from '../src/lib/reputation.js';
import { parseFeedText, parsePhishTankJson, hostFromEntry, FEEDS } from '../src/lib/feeds.js';

const feeds = {
  openphish: { hosts: ['bad-login.example.net'] },
  urlhaus: { hosts: ['malware-drop.example.org', '203.0.113.9'] },
  phishtank: { hosts: ['phish.example.io'] }
};

test('feed match is High Risk and labelled as confirmed', () => {
  const index = buildFeedIndex(feeds, ['openphish', 'urlhaus']);
  const v = evaluateUrl('https://bad-login.example.net/verify', { feedIndex: index, userBlocklist: new Set(), allowlist: new Set() });
  assert.equal(v.level, LEVEL.HIGH);
  assert.deepEqual(v.confirmedBy, ['openphish']);
});

test('disabled feeds are ignored', () => {
  const index = buildFeedIndex(feeds, ['openphish']);
  const v = evaluateUrl('https://phish.example.io/', { feedIndex: index, userBlocklist: new Set(), allowlist: new Set() });
  assert.equal(v.level, LEVEL.LOW);
});

test('feed matching is exact-host, not parent-domain', () => {
  const index = buildFeedIndex(feeds, ['openphish']);
  const v = evaluateUrl('https://sub.bad-login.example.net/', { feedIndex: index, userBlocklist: new Set(), allowlist: new Set() });
  assert.equal(v.level, LEVEL.LOW);
});

test('suspicious heuristics map to Suspicious, never High Risk', () => {
  const v = evaluateUrl('http://paypa1-secure.xyz/login', { feedIndex: new Map(), userBlocklist: new Set(), allowlist: new Set() });
  assert.equal(v.level, LEVEL.SUSPICIOUS);
  assert.deepEqual(v.confirmedBy, []);
});

test('no feeds loaded never yields a safe verdict for an unknown site', () => {
  const v = evaluateUrl('https://unknown-site.example/', { feedIndex: new Map(), userBlocklist: new Set(), allowlist: new Set() });
  assert.equal(v.level, LEVEL.LOW);
  assert.equal(v.confirmedBy.length, 0);
});

test('allowlist and blocklist cover subdomains through parent domains', () => {
  const v = evaluateUrl('https://shop.example.com/', {
    feedIndex: new Map(), userBlocklist: new Set(), allowlist: new Set(['example.com'])
  });
  assert.equal(v.allowlisted, true);
  const b = evaluateUrl('https://a.b.example.com/', {
    feedIndex: new Map(), userBlocklist: new Set(['b.example.com']), allowlist: new Set()
  });
  assert.equal(b.userBlocked, true);
});

test('listHas does not match unrelated suffixes', () => {
  assert.equal(listHas(new Set(['example.com']), 'notexample.com'), false);
});

test('feed text parser skips comments and reads bare hosts and URLs', () => {
  const text = '# comment\nhttp://Evil.Example.com/path?x=1\n\nbare.example.org\nhxxp://broken\n';
  const hosts = parseFeedText(text).sort();
  assert.deepEqual(hosts, ['bare.example.org', 'evil.example.com']);
});

test('URLhaus is optional, disabled by default, and requires a key', () => {
  assert.equal(FEEDS.urlhaus.defaultEnabled, false);
  assert.equal(FEEDS.urlhaus.requiresKey, true);
  assert.equal(FEEDS.urlhaus.url, undefined);
  assert.match(FEEDS.urlhaus.description, /Auth-Key/);
});

test('URLhaus URL uses the authenticated export endpoint and encodes the key', () => {
  assert.equal(
    FEEDS.urlhaus.urlFor('abc123'),
    'https://urlhaus-api.abuse.ch/v2/files/exports/abc123/urls_recent.txt'
  );
  assert.equal(
    FEEDS.urlhaus.urlFor('a/b c'),
    'https://urlhaus-api.abuse.ch/v2/files/exports/a%2Fb%20c/urls_recent.txt'
  );
});

test('OpenPhish stays enabled by default', () => {
  assert.equal(FEEDS.openphish.defaultEnabled, true);
});

test('URLhaus URL-list export parses like other text feeds', () => {
  const body = '# URLhaus export\nhttp://bad.example.net/x\nhttps://drop.example.org/y\n';
  assert.deepEqual(parseFeedText(body).sort(), ['bad.example.net', 'drop.example.org']);
});

test('PhishTank JSON parser reads url fields', () => {
  const body = JSON.stringify([{ url: 'https://phish.example.io/x' }, { url: 'http://other.example/' }]);
  assert.deepEqual(parsePhishTankJson(body).sort(), ['other.example', 'phish.example.io']);
});

test('PhishTank parser rejects unexpected JSON shapes', () => {
  assert.throws(() => parsePhishTankJson('{"error":"bad key"}'), /Unexpected/);
});

test('hostFromEntry rejects empty and comment lines', () => {
  assert.equal(hostFromEntry('# hi'), null);
  assert.equal(hostFromEntry(''), null);
  assert.equal(hostFromEntry('example.com/path'), 'example.com');
});

test('feed definitions are complete', () => {
  for (const f of Object.values(FEEDS)) {
    assert.ok(f.name);
    assert.ok(f.url || f.urlFor);
  }
});
