// Combines feed matches, user lists and heuristic analysis into one verdict.
// Pure functions: state is passed in, nothing is stored here.
import { analyzeUrl } from './analysis.js';

export const LEVEL = {
  HIGH: 'high',              // Confirmed threat: listed in at least one threat-intelligence feed
  SUSPICIOUS: 'suspicious',  // Heuristic indicators only. Not confirmed as malicious.
  LOW: 'low',                // No feed match and no indicators. NOT a guarantee the site is safe.
  INVALID: 'invalid'         // Not an http(s) page; not checked
};

// Builds host -> [sourceId, ...] from the enabled feeds only.
export function buildFeedIndex(feeds, enabledIds) {
  const index = new Map();
  for (const id of enabledIds) {
    const hosts = feeds?.[id]?.hosts;
    if (!Array.isArray(hosts)) continue;
    for (const host of hosts) {
      const sources = index.get(host);
      if (sources) sources.push(id);
      else index.set(host, [id]);
    }
  }
  return index;
}

// True when `host` or one of its parent domains is in `set`.
// Example: allowlisting "example.com" also covers "shop.example.com".
export function listHas(set, host) {
  if (!set || set.size === 0) return false;
  let h = host;
  for (;;) {
    if (set.has(h)) return true;
    const dot = h.indexOf('.');
    if (dot < 0) return false;
    h = h.slice(dot + 1);
  }
}

export function evaluateUrl(input, ctx) {
  const analysis = analyzeUrl(input);
  if (!analysis.valid) {
    return {
      level: LEVEL.INVALID, host: '', domain: '', official: false,
      confirmedBy: [], indicators: [], score: 0, userBlocked: false, allowlisted: false
    };
  }
  const confirmedBy = ctx.feedIndex?.get(analysis.host) ?? [];
  const level = confirmedBy.length > 0
    ? LEVEL.HIGH
    : analysis.level === 'suspicious' ? LEVEL.SUSPICIOUS : LEVEL.LOW;

  return {
    level,
    host: analysis.host,
    domain: analysis.domain,
    official: analysis.official,
    confirmedBy: [...confirmedBy],
    indicators: analysis.indicators,
    score: analysis.score,
    userBlocked: listHas(ctx.userBlocklist, analysis.host),
    allowlisted: listHas(ctx.allowlist, analysis.host)
  };
}
