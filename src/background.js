// CyberByte WebGuard service worker.
// Event-driven: navigation checks, a 6-hour feed refresh alarm, and message handling.
// No polling loops. No browsing history is stored.
import { FEEDS, parseFeedText, parsePhishTankJson, hostFromEntry } from './lib/feeds.js';
import { evaluateUrl, buildFeedIndex, LEVEL } from './lib/reputation.js';

export const DEFAULT_SETTINGS = {
  protectionEnabled: true,
  notifications: true,
  blockConfirmed: true,     // auto-block confirmed feed matches
  warnSuspicious: true,     // show a warning page for suspicious heuristics
  blockSuspicious: false,   // optionally block suspicious heuristics too
  feeds: Object.fromEntries(Object.entries(FEEDS).map(([id, f]) => [id, f.defaultEnabled])),
  urlhausKey: '',
  phishtankKey: ''
};

const FEED_ALARM = 'webguard-feed-refresh';
const FEED_INTERVAL_MIN = 360;          // 6 hours
const FEED_FETCH_TIMEOUT_MS = 30000;
const SESSION_ALLOW_MS = 30 * 60 * 1000; // "Proceed anyway" lasts 30 minutes
const VERDICT_CACHE_TTL_MS = 6 * 60 * 60 * 1000;
const VERDICT_CACHE_MAX = 500;
const THREAT_LOG_MAX = 50;
const THREAT_DEDUPE_MS = 10 * 60 * 1000;
const NOTIFY_COOLDOWN_MS = 60 * 60 * 1000;

// In-memory snapshot of settings, lists and feeds. Dropped whenever those keys change.
let snapshot = null;
const verdictCache = new Map();

async function loadSnapshot() {
  if (snapshot) return snapshot;
  const d = await chrome.storage.local.get(['settings', 'allowlist', 'userBlocklist', 'feeds']);
  const stored = d.settings || {};
  const settings = {
    ...DEFAULT_SETTINGS,
    ...stored,
    feeds: { ...DEFAULT_SETTINGS.feeds, ...(stored.feeds || {}) }
  };
  const feeds = d.feeds || {};
  const enabled = Object.keys(FEEDS).filter(id => settings.feeds[id]);
  snapshot = {
    settings,
    allowlist: new Set(d.allowlist || []),
    userBlocklist: new Set(d.userBlocklist || []),
    feeds,
    feedIndex: buildFeedIndex(feeds, enabled)
  };
  return snapshot;
}

chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== 'local') return;
  if (['settings', 'allowlist', 'userBlocklist', 'feeds'].some(k => k in changes)) {
    snapshot = null;
    verdictCache.clear();
  }
});

function verdictFor(url, s) {
  const now = Date.now();
  const hit = verdictCache.get(url);
  if (hit && now - hit.at < VERDICT_CACHE_TTL_MS) return hit.value;
  const value = evaluateUrl(url, s);
  verdictCache.set(url, { at: now, value });
  if (verdictCache.size > VERDICT_CACHE_MAX) {
    verdictCache.delete(verdictCache.keys().next().value);
  }
  return value;
}

// ---- Session-scoped "proceed anyway" grants -------------------------------

async function isSessionAllowed(host) {
  const { sessionAllow = {} } = await chrome.storage.session.get('sessionAllow');
  return typeof sessionAllow[host] === 'number' && sessionAllow[host] > Date.now();
}

async function grantSessionAllow(host) {
  const { sessionAllow = {} } = await chrome.storage.session.get('sessionAllow');
  const now = Date.now();
  for (const k of Object.keys(sessionAllow)) {
    if (sessionAllow[k] <= now) delete sessionAllow[k];
  }
  sessionAllow[host] = now + SESSION_ALLOW_MS;
  await chrome.storage.session.set({ sessionAllow });
}

// ---- Threat log (flagged hostnames only, never full browsing history) -----

async function recordThreat(verdict, kind, action) {
  const { threats = [] } = await chrome.storage.local.get('threats');
  const now = Date.now();
  if (threats.some(t => t.host === verdict.host && t.action === action && now - t.at < THREAT_DEDUPE_MS)) {
    return;
  }
  threats.unshift({
    host: verdict.host,
    level: verdict.level,
    kind,
    action,
    sources: verdict.confirmedBy.map(id => FEEDS[id]?.name || id),
    indicators: verdict.indicators.slice(0, 3).map(i => i.label),
    at: now
  });
  await chrome.storage.local.set({ threats: threats.slice(0, THREAT_LOG_MAX) });
}

async function notify(verdict, mode) {
  const s = await loadSnapshot();
  if (!s.settings.notifications) return;
  const { notified = {} } = await chrome.storage.session.get('notified');
  const now = Date.now();
  if (notified[verdict.host] && now - notified[verdict.host] < NOTIFY_COOLDOWN_MS) return;
  notified[verdict.host] = now;
  await chrome.storage.session.set({ notified });

  let title;
  let message;
  if (verdict.level === LEVEL.HIGH) {
    title = 'Confirmed threat detected';
    message = `${verdict.host} is listed by ${verdict.confirmedBy.map(id => FEEDS[id]?.name || id).join(', ')}. ` +
      (mode === 'block' ? 'Access was blocked.' : 'Review before continuing.');
  } else {
    title = 'Suspicious website';
    message = `${verdict.host}: ${verdict.indicators.slice(0, 2).map(i => i.label).join('; ')}. Not confirmed as malicious.`;
  }
  chrome.notifications.create(`webguard-${now}`, {
    type: 'basic',
    iconUrl: chrome.runtime.getURL('icons/icon128.png'),
    title,
    message: message.slice(0, 240)
  });
}

// ---- Navigation checks -----------------------------------------------------

function interstitialUrl(mode, url, host) {
  const params = new URLSearchParams({ mode, u: url, h: host });
  return chrome.runtime.getURL(`src/interstitial/interstitial.html?${params}`);
}

async function checkNavigation(details) {
  if (details.frameId !== 0) return;
  try {
    const s = await loadSnapshot();
    if (!s.settings.protectionEnabled) return;
    const verdict = verdictFor(details.url, s);
    if (verdict.level === LEVEL.INVALID) return;

    let mode = null;
    let kind = null;
    if (verdict.userBlocked) {
      mode = 'block';
      kind = 'user';
    } else if (verdict.allowlisted) {
      return; // the user explicitly trusts this domain
    } else if (await isSessionAllowed(verdict.host)) {
      return; // the user chose "Proceed anyway" recently
    } else if (verdict.level === LEVEL.HIGH) {
      mode = s.settings.blockConfirmed ? 'block' : 'warn';
      kind = 'feed';
    } else if (verdict.level === LEVEL.SUSPICIOUS) {
      mode = s.settings.blockSuspicious ? 'block' : (s.settings.warnSuspicious ? 'warn' : null);
      kind = 'heuristic';
    }
    if (!mode) return;

    await recordThreat(verdict, kind, mode === 'block' ? 'blocked' : 'warned');
    if (kind !== 'user') await notify(verdict, mode);
    await chrome.tabs.update(details.tabId, { url: interstitialUrl(mode, details.url, verdict.host) });
  } catch (err) {
    console.warn('WebGuard: navigation check failed', err);
  }
}

// onBeforeNavigate catches typed or clicked URLs; onCommitted catches server-side redirects.
chrome.webNavigation.onBeforeNavigate.addListener(checkNavigation, { url: [{ schemes: ['http', 'https'] }] });
chrome.webNavigation.onCommitted.addListener(checkNavigation, { url: [{ schemes: ['http', 'https'] }] });

// ---- Threat-intelligence refresh ------------------------------------------

function fetchWithTimeout(url) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FEED_FETCH_TIMEOUT_MS);
  return fetch(url, { signal: controller.signal, cache: 'no-store', credentials: 'omit' })
    .finally(() => clearTimeout(timer));
}

function describeError(err) {
  if (err?.name === 'AbortError') return 'Timed out';
  if (err instanceof TypeError) return 'Network request failed or was blocked';
  return String(err?.message || err);
}

let refreshInFlight = null;

// Downloads every enabled feed. A failed feed keeps its last good data and records the error.
export function refreshFeeds() {
  if (!refreshInFlight) {
    refreshInFlight = doRefreshFeeds().finally(() => { refreshInFlight = null; });
  }
  return refreshInFlight;
}

async function doRefreshFeeds() {
  const s = await loadSnapshot();
  const { feeds: storedFeeds = {}, feedMeta: storedMeta = {} } = await chrome.storage.local.get(['feeds', 'feedMeta']);
  const feeds = { ...storedFeeds };
  const meta = { ...storedMeta };

  for (const [id, def] of Object.entries(FEEDS)) {
    if (!s.settings.feeds[id]) continue;
    // Feeds that need an API key store it under settings["<feedId>Key"], e.g. urlhausKey, phishtankKey.
    const apiKey = def.requiresKey ? (s.settings[`${id}Key`] || '') : '';
    if (def.requiresKey && !apiKey) {
      meta[id] = { status: 'error', at: Date.now(), error: 'No API key set', count: feeds[id]?.hosts?.length || 0 };
      continue;
    }
    try {
      const url = def.urlFor ? def.urlFor(apiKey) : def.url;
      const res = await fetchWithTimeout(url);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const body = await res.text();
      const hosts = def.format === 'json' ? parsePhishTankJson(body) : parseFeedText(body);
      if (hosts.length === 0) throw new Error('Feed contained no readable entries');
      feeds[id] = { hosts, updatedAt: Date.now() };
      meta[id] = { status: 'ok', at: Date.now(), count: hosts.length, error: '' };
    } catch (err) {
      meta[id] = {
        status: 'error',
        at: Date.now(),
        error: describeError(err),
        count: feeds[id]?.hosts?.length || 0
      };
    }
  }
  await chrome.storage.local.set({ feeds, feedMeta: meta });
  snapshot = null;
  verdictCache.clear();
}

async function feedSummary() {
  const s = await loadSnapshot();
  const { feedMeta = {} } = await chrome.storage.local.get('feedMeta');
  return Object.entries(FEEDS).map(([id, def]) => {
    const enabled = !!s.settings.feeds[id];
    const meta = feedMeta[id] || {};
    return {
      id,
      name: def.name,
      description: def.description,
      enabled,
      loaded: s.feeds[id]?.hosts?.length || 0,
      status: enabled ? (meta.status || 'pending') : 'disabled',
      error: meta.error || '',
      at: meta.at || 0
    };
  });
}

async function refreshIfStale() {
  const s = await loadSnapshot();
  const { feedMeta = {} } = await chrome.storage.local.get('feedMeta');
  const newest = Math.max(0, ...Object.entries(feedMeta)
    .filter(([id, m]) => s.settings.feeds[id] && m.status === 'ok')
    .map(([, m]) => m.at || 0));
  if (Date.now() - newest > FEED_INTERVAL_MIN * 60 * 1000) {
    await refreshFeeds();
  }
}

// ---- Lifecycle -------------------------------------------------------------

chrome.runtime.onInstalled.addListener(async () => {
  const { settings } = await chrome.storage.local.get('settings');
  if (!settings) {
    await chrome.storage.local.set({ settings: DEFAULT_SETTINGS, allowlist: [], userBlocklist: [], threats: [] });
  }
  await ensureFeedAlarm();
  refreshIfStale().catch(err => console.warn('WebGuard: feed refresh failed', err));
});

chrome.runtime.onStartup.addListener(() => {
  ensureFeedAlarm();
  refreshIfStale().catch(err => console.warn('WebGuard: feed refresh failed', err));
});

async function ensureFeedAlarm() {
  const existing = await chrome.alarms.get(FEED_ALARM);
  if (!existing) chrome.alarms.create(FEED_ALARM, { periodInMinutes: FEED_INTERVAL_MIN });
}

chrome.alarms.onAlarm.addListener(alarm => {
  if (alarm.name === FEED_ALARM) refreshFeeds().catch(err => console.warn('WebGuard: feed refresh failed', err));
});

// ---- Messages from popup, options and warning pages ------------------------

function cleanHostInput(input) {
  const host = hostFromEntry(input);
  if (!host || !host.includes('.') || !/^[a-z0-9.-]+$/.test(host)) return null;
  return host;
}

function httpUrlOrNull(input) {
  try {
    const u = new URL(String(input));
    return u.protocol === 'http:' || u.protocol === 'https:' ? u.href : null;
  } catch {
    return null;
  }
}

async function updateList(key, host, add) {
  const { [key]: list = [] } = await chrome.storage.local.get(key);
  const next = new Set(list);
  if (add) next.add(host); else next.delete(host);
  await chrome.storage.local.set({ [key]: [...next].sort() });
}

async function handleMessage(msg, sender) {
  switch (msg?.type) {
    case 'status': {
      const s = await loadSnapshot();
      const url = httpUrlOrNull(msg.url);
      const verdict = url ? verdictFor(url, s) : null;
      return {
        protectionEnabled: s.settings.protectionEnabled,
        verdict,
        sessionAllowed: verdict ? await isSessionAllowed(verdict.host) : false,
        feeds: await feedSummary()
      };
    }
    case 'getSettings':
      return (await loadSnapshot()).settings;

    case 'setSettings': {
      const s = await loadSnapshot();
      const patch = msg.patch || {};
      const merged = {
        ...s.settings,
        ...patch,
        feeds: { ...s.settings.feeds, ...(patch.feeds || {}) }
      };
      await chrome.storage.local.set({ settings: merged });
      return merged;
    }
    case 'getLists': {
      const s = await loadSnapshot();
      return { allowlist: [...s.allowlist].sort(), userBlocklist: [...s.userBlocklist].sort() };
    }
    case 'listUpdate': {
      const host = cleanHostInput(msg.host);
      if (!host) throw new Error('Enter a valid domain such as example.com');
      const key = msg.list === 'block' ? 'userBlocklist' : 'allowlist';
      await updateList(key, host, !!msg.add);
      return { host, list: msg.list, added: !!msg.add };
    }
    case 'blockFromPopup': {
      // Used by the popup's "Block this site": add to the blocklist and move the tab to the block page.
      const host = cleanHostInput(msg.host);
      if (!host) throw new Error('Could not read this site');
      await updateList('userBlocklist', host, true);
      const url = httpUrlOrNull(msg.url);
      if (url && Number.isInteger(msg.tabId)) {
        await chrome.tabs.update(msg.tabId, { url: interstitialUrl('block', url, host) });
      }
      return { host };
    }
    case 'proceed': {
      // "Proceed anyway": grant a 30-minute session allowance, then load the original page.
      const url = httpUrlOrNull(msg.url);
      if (!url) throw new Error('Invalid URL');
      const host = hostFromEntry(url);
      await grantSessionAllow(host);
      const tabId = Number.isInteger(msg.tabId) ? msg.tabId : sender?.tab?.id;
      if (tabId !== undefined) await chrome.tabs.update(tabId, { url });
      return { host };
    }
    case 'refreshFeeds':
      await refreshFeeds();
      return feedSummary();

    case 'getThreats':
      return (await chrome.storage.local.get('threats')).threats || [];

    case 'clearThreats':
      await chrome.storage.local.set({ threats: [] });
      return [];

    default:
      throw new Error(`Unknown request: ${msg?.type}`);
  }
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  handleMessage(msg, sender).then(
    data => sendResponse({ ok: true, data }),
    err => sendResponse({ ok: false, error: err?.message || String(err) })
  );
  return true; // keep the channel open for the async response
});
