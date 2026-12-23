# CyberByte WebGuard: Privacy

WebGuard is designed so that your browsing stays on your device.

## What WebGuard never does

- It never sends the sites you visit to any server, including the threat-intelligence providers.
- It never collects or stores browsing history.
- It never reads, stores or transmits cookies, passwords, form data, authentication tokens or page content.
- It has no analytics, telemetry, accounts or remote configuration.

## What is stored on your device (`chrome.storage`)

| Data | Where | Why |
|---|---|---|
| Settings (switches, selected feeds, optional URLhaus Auth-Key and PhishTank API key) | `storage.local` | Your preferences |
| Allowlist and blocklist domains you added | `storage.local` | Your explicit choices |
| Threat-feed host lists (downloaded from URLhaus, OpenPhish, PhishTank) | `storage.local` | Local matching. Only the hostnames from the feeds are kept |
| Feed status (last update time, error message) | `storage.local` | Shown in the popup |
| Log of flagged hostnames (up to 50), with action and time | `storage.local` | "Recent threats" list. Contains only hostnames that were flagged, never other sites you visited |
| "Proceed anyway" grants (30 minutes per domain) | `storage.session` | Cleared when the browser session ends |
| Verdict cache (up to 500 entries, 6 hours) | Service-worker memory | Avoids recomputing verdicts |
| Notification throttle (one per domain per hour) | `storage.session` | Avoids repeated notifications |

## Network requests

WebGuard only makes requests to the three feed providers, and only to download the complete public lists:

- `https://urlhaus-api.abuse.ch/v2/files/exports/<your Auth-Key>/urls_recent.txt` (only if URLhaus is enabled and an Auth-Key is set)
- `https://openphish.com/feed.txt`
- `https://data.phishtank.com/data/<your key>/online-valid.json` (only if PhishTank is enabled and a key is set)

URLhaus now requires a free abuse.ch Auth-Key. It is optional and URLhaus is disabled by default. Your key is sent only to abuse.ch, in the download request, and is stored on this device only.

Downloads happen when you install the extension, when you press "Refresh feeds", and at most every 6 hours. Visiting a website never triggers a request to a third party.

## Permissions

| Permission | Why it is needed |
|---|---|
| `webNavigation` | Detect when a page is about to load, so flagged sites can be stopped |
| `storage` | Settings, lists, feed data and the flagged-site log |
| `alarms` | The 6-hour feed refresh (no polling loop) |
| `notifications` | Optional alerts about flagged sites |
| `activeTab` | Read the URL of the tab you open the popup for, only when you click the icon |
| Host access to the three feed domains | Download the feeds |

WebGuard does not request access to all websites, and it does not request the `tabs` or `history` permissions.

## Your data in the feeds

Feed providers publish public lists of malicious URLs. Matching is done on your device. A website you visit is never sent to a feed provider, so the providers cannot learn what you browse.
