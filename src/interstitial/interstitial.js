// Warning / block page shown in place of a flagged site.
// Confirmed threats and heuristic suspicions are presented as different things.
const $ = id => document.getElementById(id);

function send(msg) {
  return chrome.runtime.sendMessage(msg).then(res => {
    if (!res || !res.ok) throw new Error(res?.error || 'WebGuard did not respond');
    return res.data;
  });
}

const params = new URLSearchParams(location.search);
const mode = params.get('mode') === 'block' ? 'block' : 'warn';
const url = params.get('u') || '';
const isHttp = /^https?:\/\//i.test(url);

function setBadge(cls, text) {
  const badge = $('badge');
  badge.className = `badge ${cls}`;
  badge.textContent = text;
}

function goBack() {
  if (history.length > 1) history.back();
  else window.close();
}

$('back').addEventListener('click', goBack);

async function render() {
  if (!isHttp) {
    setBadge('', 'Nothing to check');
    $('title').textContent = 'This page cannot be checked';
    $('summary').textContent = 'WebGuard only evaluates http and https addresses.';
    return;
  }

  const { verdict: v, feeds } = await send({ type: 'status', url });
  const feedSources = Object.fromEntries(feeds.map(f => [f.id, f.name]));
  $('host').textContent = v.host;

  // Blocklist: user decision.
  if (v.userBlocked) {
    setBadge('high', 'Blocked by you');
    $('title').textContent = 'This site is on your blocklist';
    $('summary').textContent = 'You blocked this domain in WebGuard. Remove it in Settings to allow it again.';
    $('back').hidden = false;
    $('allow').hidden = false;
    $('allow').textContent = 'Remove from blocklist';
    $('allow').onclick = async () => {
      await send({ type: 'listUpdate', list: 'block', host: v.host, add: false });
      $('allow').disabled = true;
      $('fine').textContent = 'Removed from your blocklist. Go back and reload the page to continue.';
    };
    return;
  }

  if (v.level === 'high') {
    const sources = v.confirmedBy.map(id => feedSources[id] || id).join(', ');
    setBadge('high', 'Confirmed threat');
    $('title').textContent = mode === 'block'
      ? 'Access blocked: confirmed malicious site'
      : 'Warning: confirmed malicious site';
    $('summary').textContent = `${v.host} is listed by ${sources}. Sites on these lists are known to distribute malware or steal credentials.`;
    $('fine').textContent = 'Confirmed threats come from third-party threat-intelligence feeds. Leaving now is the safest choice.';
  } else {
    setBadge('suspicious', 'Suspicious · not confirmed');
    $('title').textContent = mode === 'block' ? 'Access blocked: suspicious site' : 'This site looks suspicious';
    $('summary').textContent = 'WebGuard found indicators that this site may be imitating another service. These are not confirmed as malicious, so you can still choose to continue.';
    $('fine').textContent = 'Heuristic indicators are based on the address alone. Check the spelling of the domain before entering any information.';
  }

  if (v.indicators.length) {
    $('details').hidden = false;
    $('detailsTitle').textContent = 'Why WebGuard flagged this';
    const reasons = $('reasons');
    reasons.replaceChildren(...v.indicators.map(i => {
      const li = document.createElement('li');
      li.textContent = i.label;
      return li;
    }));
  }

  // Confirmed threats can still be proceeded through, but the wording makes the risk clear.
  $('proceed').hidden = false;
  $('proceed').textContent = v.level === 'high' ? 'I understand the risk, proceed (30 min)' : 'Proceed anyway (30 min)';
  $('proceed').onclick = () => send({ type: 'proceed', url });

  $('allow').hidden = false;
  $('allow').textContent = v.level === 'high' ? 'Always allow (not recommended)' : 'Always allow this site';
  $('allow').onclick = async () => {
    await send({ type: 'listUpdate', list: 'allow', host: v.host, add: true });
    await send({ type: 'proceed', url });
  };

  $('block').hidden = false;
  $('block').onclick = async () => {
    await send({ type: 'listUpdate', list: 'block', host: v.host, add: true });
    $('block').disabled = true;
    $('proceed').hidden = true;
    $('allow').hidden = true;
    $('fine').textContent = 'This domain is now on your blocklist.';
  };
}

render().catch(err => {
  setBadge('', 'Check unavailable');
  $('title').textContent = 'WebGuard could not check this site';
  $('summary').textContent = `${err.message}. The site has not been verified. Use caution.`;
});
