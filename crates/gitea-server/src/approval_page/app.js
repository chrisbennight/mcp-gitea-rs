'use strict';
const requests = document.querySelector('#requests');
const notice = document.querySelector('#notice');
let context;
let busy = false;
// Chosen durations by request, so that a refresh keeps them.
const chosen = new Map();
function node(tag, text, className) {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = text;
  if (className) element.className = className;
  return element;
}
function message(text, error = false) { notice.textContent = text; notice.className = error ? 'error' : ''; }
function duration(seconds) {
  for (const [unit, size] of [['day', 86400], ['hour', 3600], ['minute', 60]]) {
    if (seconds > 0 && seconds % size === 0) return `${seconds / size} ${unit}${seconds / size === 1 ? '' : 's'}`;
  }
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
      method: 'POST', credentials: 'same-origin', headers: { 'content-type': 'application/json', 'x-csrf-token': context.csrf }, body: JSON.stringify(decision),
    });
    if (!response.ok) { const { error } = await response.json().catch(() => ({})); message(`Could not save your decision: ${error ?? `HTTP ${response.status}`}. Refresh to check the current status and your sign-in.`, true); return; }
    message(decision.decision === 'deny' ? 'Request denied.' : decision.decision === 'revoke' ? 'Approval revoked. New calls that use it are blocked.' : 'Approval saved. Return to the client and retry. No changes were made.');
    await load();
  } catch (error) { message(`Could not reach the approval service: ${error.message}. Refresh to check the current status.`, true); }
  finally { busy = false; controls.querySelectorAll('button').forEach(item => { item.disabled = false; }); }
}
function render(request) {
  const card = node('article', undefined, 'request');
  const { label: action, value: target } = request.heading;
  const heading = node('h3', target ? `${action}: ` : action);
  if (target) heading.append(node('span', target, 'target'));
  card.append(node('span', request.state, 'badge'), heading);
  const details = node('dl');
  detail(details, 'Tool', request.tool);
  for (const line of request.summary) detail(details, line.label, line.value);
  if (request.state === 'pending' || request.state === 'approved') detail(details, 'Time remaining', duration(request.remainingSeconds));
  if (request.mode) detail(details, 'Permission', request.mode === 'timed' ? 'Every call from this caller on this server that needs approval' : 'This exact call, one attempt');
  if (request.decidedBy) detail(details, 'Decided by', request.decidedBy);
  detail(details, 'Request ID', request.requestId);
  card.append(details);
  if (request.state === 'pending') {
    card.append(node('p', 'Approve once allows this exact tool and arguments from this caller for one attempt. Approve for duration allows every call from this caller on this server that needs approval, with any arguments, including calls that delete repositories, until it expires or you revoke it.', 'muted'));
    const controls = node('div', undefined, 'approval-controls');
    const presets = node('div', undefined, 'presets');
    const amount = node('input'); amount.type = 'number'; amount.min = '0.01'; amount.step = 'any'; amount.setAttribute('aria-label', 'Custom duration');
    const unit = node('select'); unit.setAttribute('aria-label', 'Duration unit');
    for (const [label, value] of [['seconds', 1], ['minutes', 60], ['hours', 3600], ['days', 86400]]) { const option = node('option', label); option.value = String(value); unit.append(option); }
    const keep = () => chosen.set(request.requestId, [amount.value, unit.value]);
    const choose = (value, size) => { amount.value = value; unit.value = size; keep(); };
    choose(...(chosen.get(request.requestId) ?? ['15', '60']));
    amount.addEventListener('input', keep); unit.addEventListener('input', keep);
    for (const minutes of [15, 30, 60]) presets.append(button(duration(minutes * 60), () => choose(String(minutes), '60')));
    const custom = node('div', undefined, 'duration'); custom.append(node('label', 'Duration'), amount, unit);
    const actions = node('div', undefined, 'actions');
    actions.append(button('Approve once', () => decide(request.requestId, { decision: 'approve' }, controls), 'primary'));
    actions.append(button('Approve for duration', () => {
      const seconds = Math.round(Number(amount.value) * Number(unit.value));
      if (!Number.isSafeInteger(seconds) || seconds < 1 || seconds > context.maxDurationSeconds) { message(`Choose a duration between 1 second and ${duration(context.maxDurationSeconds)}.`, true); return; }
      decide(request.requestId, { decision: 'timed', durationSeconds: seconds }, controls);
    }, 'primary'));
    actions.append(button('Deny', () => decide(request.requestId, { decision: 'deny' }, controls), 'danger'));
    controls.append(presets, custom, actions); card.append(controls);
  } else if (request.state === 'approved') {
    const controls = node('div', undefined, 'actions');
    controls.append(button('Revoke approval', () => decide(request.requestId, { decision: 'revoke' }, controls), 'danger')); card.append(controls);
  }
  return card;
}
// Redrawing can move another request under the pointer just before a click.
function inUse() {
  return busy || ['INPUT', 'SELECT'].includes(document.activeElement?.tagName) || requests.querySelector('.actions:hover, .approval-controls:hover');
}
async function load(automatic = false) {
  const response = await fetch('/approval/api', { credentials: 'same-origin', cache: 'no-store' });
  if (!response.ok) { const { error } = await response.json().catch(() => ({})); throw new Error(error ?? `HTTP ${response.status}`); }
  const latest = await response.json();
  if (automatic && inUse()) return;
  context = latest;
  document.querySelector('#identity').textContent = `Signed in as ${context.approver}`;
  requests.replaceChildren(...(context.requests.length ? context.requests.map(render) : [node('p', 'No requests.', 'muted')]));
}
function refresh(automatic = false) { return load(automatic).catch(error => message(`Could not load approvals: ${error.message}. Check your sign-in and refresh.`, true)); }
document.querySelector('#refresh').addEventListener('click', () => refresh());
refresh();
setInterval(() => { if (!inUse()) refresh(true); }, 10000);
