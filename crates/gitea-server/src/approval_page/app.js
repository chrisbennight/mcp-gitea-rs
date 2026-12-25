'use strict';
const requests = document.querySelector('#requests');
const notice = document.querySelector('#notice');
let context;
let busy = false;
const selected = new URL(location.href).searchParams.get('request');
function node(tag, text, className) {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = text;
  if (className) element.className = className;
  return element;
}
function message(text, error = false) { notice.textContent = text; notice.className = error ? 'error' : ''; }
function duration(seconds) {
  if (seconds >= 60) return `${Math.floor(seconds / 60)} min ${seconds % 60} s`;
  return `${seconds} s`;
}
function detail(list, label, value) { list.append(node('dt', label), node('dd', value)); }
function button(text, action, className) {
  const result = node('button', text, className); result.type = 'button'; result.addEventListener('click', action); return result;
}
async function decide(id, decision, controls) {
  if (busy) return;
  busy = true; controls.querySelectorAll('button').forEach(item => { item.disabled = true; });
  try {
    const response = await fetch(`/approval/api/requests/${encodeURIComponent(id)}`, {
      method: 'POST', credentials: 'same-origin', headers: { 'content-type': 'application/json', 'x-csrf-token': context.csrf }, body: JSON.stringify({ decision }),
    });
    if (!response.ok) { message('The decision could not be recorded. Refresh to check the current state and your sign-in.', true); return; }
    message(decision === 'deny' ? 'Request denied.' : 'Approved once. Return to the client and retry. Nothing was changed by this decision.');
    await load();
  } catch { message('The approval service could not be reached. Refresh to check the current state.', true); }
  finally { busy = false; controls.querySelectorAll('button').forEach(item => { item.disabled = false; }); }
}
function render(request) {
  const card = node('article', undefined, `request${request.requestId === selected ? ' selected' : ''}`);
  card.append(node('span', request.state, 'badge'), node('h3', request.tool), node('p', `Request ${request.requestId}`, 'muted'));
  const details = node('dl');
  for (const line of request.summary) detail(details, line.label, line.value);
  if (request.state === 'pending' || request.state === 'approved') detail(details, 'Time remaining', duration(request.remainingSeconds));
  if (request.decidedBy) detail(details, 'Decided by', request.decidedBy);
  card.append(details);
  if (request.state === 'pending') {
    card.append(node('p', 'Approve once allows exactly this tool with exactly these arguments, from this caller, for one attempt.', 'muted'));
    const controls = node('div', undefined, 'actions');
    controls.append(button('Approve once', () => decide(request.requestId, 'approve', controls), 'primary'));
    controls.append(button('Deny', () => decide(request.requestId, 'deny', controls), 'danger'));
    card.append(controls);
  }
  return card;
}
async function load() {
  const response = await fetch('/approval/api', { credentials: 'same-origin', cache: 'no-store' });
  if (!response.ok) throw new Error('Approval context unavailable');
  context = await response.json();
  document.querySelector('#identity').textContent = `Signed in as ${context.approver}`;
  // A link names one request. Show only that one, so a human never decides a
  // different request by mistake when the linked one has gone.
  if (selected) {
    const linked = context.requests.filter(request => request.requestId === selected);
    const all = node('a', 'Show all requests'); all.href = '/approval';
    requests.replaceChildren(...(linked.length ? linked.map(render) : [node('p', 'This approval request is no longer available: it expired or the server restarted. Ask the client to request approval again.', 'muted')]), all);
    return;
  }
  requests.replaceChildren(...(context.requests.length ? context.requests.map(render) : [node('p', 'No requests.', 'muted')]));
}
function refresh() { return load().catch(() => message('Unable to load approvals. Check your sign-in and refresh.', true)); }
document.querySelector('#refresh').addEventListener('click', refresh);
refresh();
setInterval(() => { if (!busy) refresh(); }, 10000);
