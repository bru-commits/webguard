// Threat-intelligence feed definitions and parsers. Pure functions, no network.

export const MAX_HOSTS_PER_FEED = 100000;

export const FEEDS = {
  urlhaus: {
    name: 'URLhaus',
    description: 'Malware distribution URLs (abuse.ch). Requires a free abuse.ch Auth-Key.',
    urlFor: key => `https://urlhaus-api.abuse.ch/v2/files/exports/${encodeURIComponent(key)}/urls_recent.txt`,
    format: 'text',
    defaultEnabled: false,
    requiresKey: true
  },
  openphish: {
    name: 'OpenPhish',
    description: 'Phishing URLs',
    url: 'https://openphish.com/feed.txt',
    format: 'text',
    defaultEnabled: true
  },
  phishtank: {
    name: 'PhishTank',
    description: 'Verified phishing URLs (needs a free PhishTank API key)',
    urlFor: key => `https://data.phishtank.com/data/${encodeURIComponent(key)}/online-valid.json`,
    format: 'json',
    defaultEnabled: false,
    requiresKey: true
  }
};

// Extracts a lowercase hostname from a URL, bare host, or "host/path" string.
export function hostFromEntry(raw) {
  let s = String(raw ?? '').trim();
  if (!s || s.startsWith('#')) return null;
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = 'http://' + s;
  try {
    const host = new URL(s).hostname.toLowerCase().replace(/\.$/, '');
    // Single-label hosts (e.g. from malformed lines) are not real registrable names.
    return host.includes('.') ? host : null;
  } catch {
    return null;
  }
}

// Plain-text feeds: one URL per line, '#' lines are comments.
export function parseFeedText(text) {
  const hosts = new Set();
  for (const line of String(text).split(/\r?\n/)) {
    if (hosts.size >= MAX_HOSTS_PER_FEED) break;
    const host = hostFromEntry(line);
    if (host) hosts.add(host);
  }
  return [...hosts];
}

// PhishTank online-valid.json: an array of objects with a "url" field.
export function parsePhishTankJson(text) {
  const data = JSON.parse(text);
  if (!Array.isArray(data)) throw new Error('Unexpected PhishTank response format');
  const hosts = new Set();
  for (const item of data) {
    if (hosts.size >= MAX_HOSTS_PER_FEED) break;
    const host = hostFromEntry(item && item.url);
    if (host) hosts.add(host);
  }
  return [...hosts];
}
