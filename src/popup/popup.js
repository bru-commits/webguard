// Popup dashboard: protection status, current site reputation, feeds and recent threats.
const $ = id => document.getElementById(id);

const LEVEL_COPY = {
  high: {
    label: 'High Risk',
    tone: 'tone-high',
    text: 'Confirmed threat: this domain is listed in a threat-intelligence feed.'
  },
  suspicious: {
    label: 'Suspicious',
    tone: 'tone-warn',
    text: 'Suspicious indicators found. These are not confirmed as malicious.'
  },
  low: {
    label: 'Low Risk',
    tone: 'tone-low',
    text: 'No threat-feed match and no suspicious indicators. This does not verify the site is safe.'
  },
  invalid: {
    label: 'Not checked',
    tone: 'tone-muted',
    text: 'WebGuard only checks http and https pages.'
  }
};

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (key === 'class') node.className = value;
    else if (key === 'text') node.textContent = value;
    else node.setAttribute(key, value);
  }
  for (const child of children) {
    if (child == null) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

function send(msg) {
  return chrome.runtime.sendMessage(msg).then(res => {
    if (!res || !res.ok) throw new Error(res?.error || 'WebGuard did not respond');
    return res.data;
  });
}

function timeAgo(ts) {
  if (!ts) return 'never';
  const mins = Math.round((Date.now() - ts) / 60000);
  if (mins < 1) return 'just now';
  if (mins < 60) return `${mins} min ago`;
  const hours = Math.round(mins / 60);
  if (hours < 48) return `${hours} h ago`;
  return `${Math.round(hours / 24)} days ago`;
}

function plural(n) {
  return `${n.toLocaleString()} ${n === 1 ? 'entry' : 'entries'}`;
}

function renderFeeds(feeds) {
  const list = $('feeds');
  list.replaceChildren();
  for (const f of feeds) {
    let statusText;
    let cls;
    if (!f.enabled) { statusText = 'disabled'; cls = 'feed-status-disabled'; }
    else if (f.status === 'ok') { statusText = `${plural(f.loaded)} · updated ${timeAgo(f.at)}`; cls = 'feed-status-ok'; }
    else if (f.status === 'error') {
      const hasData = f.loaded > 0 ? ` · using ${plural(f.loaded)} from the last good update` : '';
      statusText = `unavailable: ${f.error || 'unknown error'}${hasData}`;
      cls = 'feed-status-error';
    } else { statusText = 'waiting for first update'; cls = 'feed-status-pending'; }
    list.append(el('li', {},
      el('strong', { text: f.name }),
      el('div', { class: `small ${cls}`, text: statusText })
    ));
  }
  const anyLoaded = feeds.some(f => f.enabled && f.loaded > 0);
  if (!anyLoaded) {
    list.append(el('li', { class: 'warning-note' },
      'No threat feeds are loaded. Only local analysis is active. Unknown sites are never treated as safe.'));
  }
}

function renderCurrent(state, url) {
  const box = $('current');
  box.replaceChildren();
  const v = state.verdict;
  if (!url) {
    box.append(el('p', { class: 'muted', text: 'No active tab.' }));
    return;
  }
  if (!v) {
    box.append(el('div', { class: 'verdict-head' }, el('span', { class: `pill ${LEVEL_COPY.invalid.tone}`, text: LEVEL_COPY.invalid.label })));
    box.append(el('p', { class: 'verdict-text muted', text: LEVEL_COPY.invalid.text }));
    return;
  }

  const copy = LEVEL_COPY[v.level] || LEVEL_COPY.low;
  box.append(el('div', { class: 'verdict-head' },
    el('span', { class: `pill ${copy.tone}`, text: copy.label }),
    el('span', { class: 'host small', text: v.host })
  ));
  box.append(el('p', { class: 'verdict-text' }, copy.text));

  if (v.allowlisted) {
    box.append(el('div', { class: 'warning-note', text: 'On your allowlist: WebGuard does not warn or block this domain. Feed matches are still shown below.' }));
  }
  if (v.userBlocked) {
    box.append(el('div', { class: 'warning-note', text: 'On your blocklist: access is blocked.' }));
  }

  box.append(el('div', { class: 'sub-title', text: 'Confirmed by threat intelligence' }));
  if (v.confirmedBy.length) {
    const names = v.confirmedBy.map(id => state.feeds.find(f => f.id === id)?.name || id);
    box.append(el('ul', { class: 'list small' }, ...names.map(n => el('li', { text: `Listed by ${n}` }))));
  } else {
    box.append(el('p', { class: 'small muted', text: 'Not found in the loaded feeds.' }));
  }

  box.append(el('div', { class: 'sub-title', text: 'Heuristic indicators (not confirmed)' }));
  if (v.indicators.length) {
    box.append(el('ul', { class: 'list small' }, ...v.indicators.map(i => el('li', { text: i.label }))));
  } else {
    box.append(el('p', { class: 'small muted', text: 'None found.' }));
  }

  const actions = el('div', { class: 'actions' });
  const canProceed = (v.level === 'high' || v.level === 'suspicious') && !v.allowlisted && !v.userBlocked;
  if (canProceed && !state.sessionAllowed) {
    actions.append(el('button', { id: 'proceed', class: 'danger', text: 'Proceed for 30 min' }));
  }
  if (!v.allowlisted) actions.append(el('button', { id: 'allow', text: 'Allow this site' }));
  if (!v.userBlocked) actions.append(el('button', { id: 'block', class: 'primary', text: 'Block this site' }));
  box.append(actions);
  if (v.allowlisted) {
    box.append(el('p', { class: 'note', text: 'Allowlisted domains skip warnings. Remove them in Settings.' }));
  }
}

function renderThreats(threats) {
  const list = $('threats');
  list.replaceChildren();
  if (!threats.length) {
    list.append(el('li', { class: 'muted small', text: 'No flagged sites yet. Only flagged hostnames are logged, never your browsing history.' }));
    return;
  }
  const actionLabel = { blocked: 'blocked', warned: 'warned' };
  for (const t of threats.slice(0, 8)) {
    const kind = t.kind === 'feed' ? 'Confirmed' : t.kind === 'user' ? 'Your blocklist' : 'Suspicious';
    list.append(el('li', {},
      el('div', { class: 'row' },
        el('span', { class: 'host small', text: t.host }),
        el('span', { class: 'spacer' }),
        el('span', { class: 'small muted', text: timeAgo(t.at) })
      ),
      el('div', { class: 'small muted', text: `${kind} · ${actionLabel[t.action] || t.action}${t.sources?.length ? ' · ' + t.sources.join(', ') : ''}` })
    ));
  }
}

let activeUrl = '';
let activeTabId;

async function refresh() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  activeTabId = tab?.id;
  activeUrl = tab?.url || '';
  const state = await send({ type: 'status', url: activeUrl });
  $('protection').checked = state.protectionEnabled;
  renderCurrent(state, activeUrl);
  renderFeeds(state.feeds);
  renderThreats(await send({ type: 'getThreats' }));
  wireActions(state);
}

function wireActions(state) {
  const allow = $('allow');
  if (allow) allow.onclick = async () => {
    await send({ type: 'listUpdate', list: 'allow', host: state.verdict.host, add: true });
    refresh();
  };
  const proceed = $('proceed');
  if (proceed) proceed.onclick = async () => {
    await send({ type: 'proceed', url: activeUrl, tabId: activeTabId });
    window.close();
  };
  const block = $('block');
  if (block) block.onclick = async () => {
    await send({ type: 'blockFromPopup', host: state.verdict.host, url: activeUrl, tabId: activeTabId });
    window.close();
  };
}

$('protection').addEventListener('change', async e => {
  await send({ type: 'setSettings', patch: { protectionEnabled: e.target.checked } });
  refresh();
});

$('refresh').addEventListener('click', async () => {
  $('refresh').disabled = true;
  $('refresh').textContent = 'Refreshing…';
  try {
    await send({ type: 'refreshFeeds' });
  } finally {
    $('refresh').disabled = false;
    $('refresh').textContent = 'Refresh feeds now';
    refresh();
  }
});

$('clear').addEventListener('click', async () => {
  await send({ type: 'clearThreats' });
  refresh();
});

$('openOptions').addEventListener('click', () => chrome.runtime.openOptionsPage());

refresh().catch(err => {
  $('current').replaceChildren(el('p', { class: 'warning-note', text: `WebGuard could not load: ${err.message}` }));
});
