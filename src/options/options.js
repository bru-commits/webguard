// Options page: switches, feed configuration, allowlist and blocklist management.
const $ = (sel, root = document) => root.querySelector(sel);

function send(msg) {
  return chrome.runtime.sendMessage(msg).then(res => {
    if (!res || !res.ok) throw new Error(res?.error || 'WebGuard did not respond');
    return res.data;
  });
}

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (key === 'class') node.className = value;
    else if (key === 'text') node.textContent = value;
    else node.setAttribute(key, value);
  }
  for (const child of children) {
    if (child != null) node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

function plural(n) {
  return `${n.toLocaleString()} ${n === 1 ? 'entry' : 'entries'}`;
}

function timeAgo(ts) {
  if (!ts) return 'never';
  const mins = Math.round((Date.now() - ts) / 60000);
  if (mins < 1) return 'just now';
  if (mins < 60) return `${mins} min ago`;
  const hours = Math.round(mins / 60);
  return hours < 48 ? `${hours} h ago` : `${Math.round(hours / 24)} days ago`;
}

let settings = null;
const API_KEY_SETTINGS = ['urlhausKey', 'phishtankKey'];

async function loadSettings() {
  settings = await send({ type: 'getSettings' });
  for (const input of document.querySelectorAll('input[data-key]')) {
    input.checked = !!settings[input.dataset.key];
  }
  for (const input of document.querySelectorAll('input[data-feed]')) {
    input.checked = !!settings.feeds[input.dataset.feed];
  }
  for (const keyName of API_KEY_SETTINGS) {
    $(`#${keyName}`).value = settings[keyName] || '';
  }
}

async function saveSetting(patch) {
  settings = await send({ type: 'setSettings', patch });
}

document.querySelectorAll('input[data-key]').forEach(input => {
  input.addEventListener('change', () => saveSetting({ [input.dataset.key]: input.checked }));
});

document.querySelectorAll('input[data-feed]').forEach(input => {
  input.addEventListener('change', async () => {
    await saveSetting({ feeds: { [input.dataset.feed]: input.checked } });
    if (input.checked) await refreshFeeds();
    else await renderFeeds();
  });
});

// Each API-key input is saved to the setting of the same name (urlhausKey, phishtankKey).
document.querySelectorAll('button[data-save-key]').forEach(button => {
  button.addEventListener('click', async () => {
    const keyName = button.dataset.saveKey;
    await saveSetting({ [keyName]: $(`#${keyName}`).value.trim() });
    $('#refreshNote').textContent = button.dataset.note;
  });
});

async function renderFeeds(feeds) {
  const list = feeds || (await send({ type: 'status', url: '' })).feeds;
  const ul = $('#feedStatus');
  ul.replaceChildren();
  for (const f of list) {
    let text;
    let cls;
    if (!f.enabled) { text = 'Disabled'; cls = 'status-off'; }
    else if (f.status === 'ok') { text = `${plural(f.loaded)} · updated ${timeAgo(f.at)}`; cls = 'status-ok'; }
    else if (f.status === 'error') {
      text = `Unavailable (${f.error || 'unknown'})${f.loaded ? `, using ${plural(f.loaded)} from the last good update` : ''}`;
      cls = 'status-error';
    } else { text = 'Waiting for first update'; cls = 'status-off'; }
    ul.append(el('li', {}, el('strong', { text: f.name }), el('span', { class: `small ${cls}`, text })));
  }
}

async function refreshFeeds() {
  const btn = $('#refreshFeeds');
  btn.disabled = true;
  $('#refreshNote').textContent = 'Downloading feeds…';
  try {
    const feeds = await send({ type: 'refreshFeeds' });
    await renderFeeds(feeds);
    $('#refreshNote').textContent = 'Feeds updated. Unavailable feeds keep their last good data.';
  } catch (err) {
    $('#refreshNote').textContent = `Refresh failed: ${err.message}`;
  } finally {
    btn.disabled = false;
  }
}

$('#refreshFeeds').addEventListener('click', refreshFeeds);

function renderList(listKey, items) {
  const ul = listKey === 'allow' ? $('#allowList') : $('#blockList');
  ul.replaceChildren();
  if (!items.length) {
    ul.append(el('li', { class: 'muted small', text: 'No domains added.' }));
    return;
  }
  for (const host of items) {
    ul.append(el('li', {},
      el('span', { class: 'host', text: host }),
      el('button', {
        type: 'button',
        text: 'Remove',
        onclick: async () => {
          await send({ type: 'listUpdate', list: listKey, host, add: false });
          loadLists();
        }
      })
    ));
  }
}

async function loadLists() {
  const { allowlist, userBlocklist } = await send({ type: 'getLists' });
  renderList('allow', allowlist);
  renderList('block', userBlocklist);
}

document.querySelectorAll('form[data-list]').forEach(form => {
  form.addEventListener('submit', async e => {
    e.preventDefault();
    const listKey = form.dataset.list;
    const errorEl = document.querySelector(`[data-error="${listKey}"]`);
    errorEl.textContent = '';
    const input = form.elements.host;
    try {
      await send({ type: 'listUpdate', list: listKey, host: input.value, add: true });
      input.value = '';
      loadLists();
    } catch (err) {
      errorEl.textContent = err.message;
    }
  });
});

(async () => {
  await loadSettings();
  await renderFeeds();
  await loadLists();
})().catch(err => {
  $('#refreshNote').textContent = `Could not load settings: ${err.message}`;
});
