// Local URL analysis: pure functions, no network, no storage.
// Produces *heuristic indicators*. These are never treated as confirmed threats.
import { BRANDS, HOSTING_PLATFORMS, TWO_LEVEL_SUFFIXES, SUSPICIOUS_TLDS } from './brands.js';

export const SUSPICIOUS_THRESHOLD = 3;

const CREDENTIAL_WORDS = /(log-?in|sign-?in|verif|secur|account|wallet|password|banking|suspend|unlock|confirm-?identity|update-?info)/i;
const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;

const OFFICIAL_DOMAINS = new Set(BRANDS.flatMap(b => b.domains));

export function isOfficialHost(host) {
  for (const d of OFFICIAL_DOMAINS) {
    if (host === d || host.endsWith('.' + d)) return true;
  }
  return false;
}

export function parseUrl(input) {
  let u;
  try {
    u = new URL(String(input));
  } catch {
    return null;
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
  return u;
}

// Splits a hostname into registrable domain, second-level label and subdomain labels.
export function splitHost(hostname) {
  const host = hostname.toLowerCase().replace(/\.$/, '');
  if (IPV4.test(host) || host.startsWith('[')) {
    return { host, ip: true, domain: host, sld: '', subs: [], hosting: null };
  }
  for (const platform of HOSTING_PLATFORMS) {
    if (host === platform) {
      return { host, ip: false, domain: platform, sld: '', subs: [], hosting: platform };
    }
    if (host.endsWith('.' + platform)) {
      const rest = host.slice(0, -(platform.length + 1)).split('.');
      return { host, ip: false, domain: platform, sld: rest[rest.length - 1], subs: rest.slice(0, -1), hosting: platform };
    }
  }
  const labels = host.split('.');
  const keep = labels.length >= 3 && TWO_LEVEL_SUFFIXES.has(labels.slice(-2).join('.')) ? 3 : 2;
  if (labels.length < keep) {
    return { host, ip: false, domain: host, sld: labels[0], subs: [], hosting: null };
  }
  const domainLabels = labels.slice(-keep);
  return {
    host,
    ip: false,
    domain: domainLabels.join('.'),
    sld: domainLabels[0],
    subs: labels.slice(0, -keep),
    hosting: null
  };
}

export function levenshtein(a, b) {
  if (a === b) return 0;
  if (!a.length) return b.length;
  if (!b.length) return a.length;
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      cur[j] = Math.min(cur[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost);
    }
    prev = cur;
  }
  return prev[b.length];
}

// Undoes the most common character substitutions used in lookalike domains.
export function normalizeLookalike(s) {
  return s
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w')
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/5/g, 's');
}

function ind(id, weight, label) {
  return { id, weight, label };
}

// Brand impersonation checks. Only run for hosts that are not an official brand domain.
// Returns the strongest single hit when one exists, otherwise any weak hits.
export function checkBrands(parts) {
  if (!parts.sld) return [];
  const weak = [];
  for (const b of BRANDS) {
    const L = b.label;
    if (L.length >= 4 && parts.subs.includes(L)) {
      return [ind('brand-subdomain', 4, `"${b.name}" appears in the subdomain of unrelated domain ${parts.domain}`)];
    }
    if (parts.sld === L) {
      if (L.length < 4) continue;
      if (parts.hosting) {
        weak.push(ind('brand-owner', 2, `"${b.name}" used as an account name on hosting platform ${parts.hosting}`));
        continue;
      }
      return [ind('brand-exact', 4, `Uses the "${b.name}" name as the domain of an unrelated site`)];
    }
    if (L.length < 5) continue;
    if (parts.sld.includes(L)) {
      weak.push(ind('brand-in-domain', 2, `Contains the "${b.name}" name inside unrelated domain ${parts.domain}`));
      continue;
    }
    if (normalizeLookalike(parts.sld) === L) {
      return [ind('homoglyph', 4, `Character substitution imitating ${b.name} (${b.domains[0]})`)];
    }
    const maxDistance = L.length >= 8 ? 2 : 1;
    if (levenshtein(parts.sld, L) <= maxDistance) {
      return [ind('typosquat', 3, `Looks like a misspelling of ${b.name} (${b.domains[0]})`)];
    }
  }
  return weak;
}

// Analyse a URL. Returns heuristic indicators and a score.
// level is 'suspicious' or 'low'. A 'high' level is only ever assigned from threat feeds.
export function analyzeUrl(input) {
  const u = parseUrl(input);
  if (!u) {
    return { valid: false, host: '', domain: '', official: false, indicators: [], score: 0, level: 'none' };
  }
  const parts = splitHost(u.hostname);
  const official = isOfficialHost(parts.host);
  const found = [];

  if (parts.ip) found.push(ind('ip-host', 3, 'Address is a raw IP number instead of a domain name'));
  if (u.username || u.password) found.push(ind('userinfo', 3, 'URL embeds a username or password before the host'));
  if (u.port && u.port !== '80' && u.port !== '443') found.push(ind('port', 1, `Uses non-standard port ${u.port}`));
  if (parts.host.split('.').some(label => label.startsWith('xn--'))) {
    found.push(ind('punycode', 2, 'Internationalised (punycode) domain: check for lookalike characters'));
  }

  if (!official && !parts.ip) {
    if (parts.host.length > 50) found.push(ind('long-host', 1, 'Unusually long hostname'));
    if (parts.subs.length >= 3) found.push(ind('deep-subdomains', 1, `${parts.subs.length + 1} subdomain levels`));
    if ((parts.sld.match(/-/g) || []).length >= 3) found.push(ind('hyphens', 1, 'Several hyphens in the domain name'));
    const tld = parts.host.split('.').pop();
    if (SUSPICIOUS_TLDS.has(tld)) found.push(ind('tld', 1, `.${tld} is often used for throwaway sites`));
    found.push(...checkBrands(parts));
  }

  if (!official && CREDENTIAL_WORDS.test(parts.host + u.pathname + u.search)) {
    found.push(ind('credential-wording', 2, 'Login or verification wording on a domain that is not a known service'));
    if (u.protocol === 'http:') found.push(ind('insecure-login', 2, 'Login-style page served over unencrypted HTTP'));
  }

  const score = found.reduce((sum, i) => sum + i.weight, 0);
  return {
    valid: true,
    host: parts.host,
    domain: parts.domain,
    official,
    indicators: found,
    score,
    level: score >= SUSPICIOUS_THRESHOLD ? 'suspicious' : 'low'
  };
}
