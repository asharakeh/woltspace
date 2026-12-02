(() => {
  'use strict';
  const byId = id => document.getElementById(id);
  let token = '';
  const sessionLifetime = 30 * 60 * 1000;
  let sessionDeadline = 0;
  let expiryTimer;
  let source = '';
  let folders = new Map();
  let selectedPath = '';
  let removeViewer = '';
  let active = null;

  const messages = new Map([
    ['unknown-wolt', 'Wolt name not found. Check the name and try again.'],
    ['not-provisioned', 'This workspace has not been provisioned.'],
    ['missing', 'That subfolder could not be found.'],
    ['invalid', 'Check the wolt name and relative subfolder path.'],
    ['full', 'The sharing limit has been reached.'],
    ['busy', 'The service is busy. Try again shortly.']
  ]);

  function element(tag, text, className) {
    const node = document.createElement(tag);
    node.textContent = text;
    if (className) node.className = className;
    return node;
  }

  function closeDialog() {
    if (byId('dialog').open) byId('dialog').close();
    selectedPath = '';
    removeViewer = '';
    byId('shareForm').reset();
    for (const id of ['members', 'title', 'context', 'question', 'dialogNotice']) byId(id).replaceChildren();
    byId('confirm').hidden = true;
  }

  function clearWorkspace() {
    closeDialog();
    source = '';
    folders = new Map();
    byId('rows').replaceChildren();
    byId('owner').textContent = '';
    byId('board').hidden = true;
  }

  function clearSession(message) {
    clearTimeout(expiryTimer);
    sessionDeadline = 0;
    token = '';
    clearWorkspace();
    byId('sourceForm').reset();
    byId('pairForm').reset();
    byId('sourcePanel').hidden = true;
    byId('end').hidden = true;
    byId('pairing').hidden = false;
    byId('notice').textContent = message;
  }

  function setBusy(busy) {
    for (const node of document.querySelectorAll('button, input')) node.disabled = busy;
  }

  async function perform(task) {
    if (active) return;
    const operation = new AbortController();
    active = operation;
    setBusy(true);
    try {
      await task(operation.signal);
    } catch (error) {
      if (operation.signal.aborted) return;
      const target = byId('dialog').open ? 'dialogNotice' : 'notice';
      byId(target).textContent = error instanceof UiError ? error.message : 'Could not reach the owner service. Try again.';
    } finally {
      if (active === operation) {
        active = null;
        setBusy(false);
      }
    }
  }

  class UiError extends Error {}
  async function post(route, body, signal) {
    const headers = {'Content-Type': 'application/json'};
    if (route !== '/pair') {
      if (!token) throw new UiError('Pair this browser to continue.');
      headers.Authorization = 'Bearer ' + token;
    }
    const response = await fetch(route, {
      method: 'POST', mode: 'same-origin', credentials: 'omit', redirect: 'error',
      cache: 'no-store', referrerPolicy: 'no-referrer', headers,
      body: JSON.stringify(body), signal: AbortSignal.any([signal, AbortSignal.timeout(15000)])
    });
    let data = null;
    try { data = await response.json(); } catch { /* Map non-JSON rejections by HTTP status. */ }
    signal.throwIfAborted();
    const result = data?.result;
    if ([401, 403].includes(response.status) || ['denied', 'expired', 'unauthorized', 'invalid-token'].includes(result)) {
      const message = route === '/pair' ? 'Pairing was denied. Use a fresh code from the owner launcher.' :
        'Owner access has ended or was denied. Pair again to continue.';
      clearSession(message);
      throw new UiError(message);
    }
    const validResult = result === 'ok' || (route === '/pair' && result === undefined);
    if (!response.ok || !data || !validResult) {
      throw new UiError(messages.get(result) || 'The service could not confirm this request.');
    }
    return data;
  }

  function renderFolders(provisioned) {
    const rows = byId('rows');
    rows.replaceChildren();
    byId('owner').textContent = source + (provisioned ? ' · Workspace ready' : ' · Workspace not provisioned');
    byId('newShare').hidden = !provisioned;
    for (const [path, viewers] of folders) {
      const button = element('button', '', 'row');
      button.setAttribute('aria-label', 'Manage ' + path + ', shared with ' + viewers.join(', '));
      button.append(element('span', '', 'folder'), element('strong', path, 'path'),
        element('span', viewers.join(', '), 'names'), element('span', '›', 'chevron'));
      button.addEventListener('click', () => openSharing(path));
      rows.append(button);
    }
    if (!folders.size) rows.append(element('p', provisioned ? 'No folders are shared yet.' : 'Folder sharing is unavailable for this workspace.', 'empty'));
    byId('board').hidden = false;
  }

  async function loadWorkspace(name, signal) {
    clearWorkspace();
    const data = await post('/folder-status', {wolt: name}, signal);
    if (typeof data.provisioned !== 'boolean' || !Array.isArray(data.grants) ||
        !data.grants.every(g => typeof g?.path === 'string' && g.path && typeof g.to === 'string' && g.to)) {
      throw new UiError('Workspace status could not be verified.');
    }
    for (const grant of data.grants) {
      if (!folders.has(grant.path)) folders.set(grant.path, []);
      folders.get(grant.path).push(grant.to);
    }
    source = name;
    renderFolders(data.provisioned);
  }

  function openSharing(path = '') {
    if (active || !source) return;
    selectedPath = path;
    byId('title').textContent = path || 'Share a folder';
    byId('context').textContent = source + ' workspace';
    byId('pathField').hidden = Boolean(path);
    byId('path').required = !path;
    byId('viewers').hidden = !path;
    for (const viewer of folders.get(path) || []) {
      const row = element('div', '', 'member');
      const remove = element('button', 'Remove');
      remove.setAttribute('aria-label', 'Remove access for ' + viewer);
      remove.addEventListener('click', () => {
        removeViewer = viewer;
        byId('question').textContent = 'Remove ' + viewer + ' from ' + path + '? Their next list or read will be blocked.';
        byId('confirm').hidden = false;
        byId('cancelRemove').focus();
      });
      row.append(element('strong', viewer), element('small', 'Can view'), remove);
      byId('members').append(row);
    }
    byId('dialog').showModal();
    byId(path ? 'recipient' : 'path').focus();
  }

  async function changeGrant(route, path, to, signal) {
    const wolt = source;
    try {
      await post(route, {wolt, path, to}, signal);
    } catch (error) {
      if (token && !signal.aborted) {
        clearWorkspace();
        const reason = error instanceof UiError ? error.message : 'The change could not be confirmed.';
        throw new UiError(reason + ' Show folders again to check current access.');
      }
      throw error;
    }
    // The broker is authoritative even when the write succeeded.
    try { await loadWorkspace(wolt, signal); }
    catch (error) {
      if (token && !signal.aborted) throw new UiError('Change accepted. Show folders again to refresh access.');
      throw error;
    }
    byId('notice').textContent = route === '/share' ?
      to + ' can view ' + path + ' at their next start or resume.' : 'Removed ' + to + ' from ' + path + '.';
  }

  byId('pairForm').onsubmit = event => {
    event.preventDefault();
    perform(async signal => {
      const code = byId('code').value.trim();
      byId('code').value = '';
      const data = await post('/pair', {code}, signal);
      if (typeof data.token !== 'string' || !data.token.length) throw new UiError('The service did not confirm pairing.');
      token = data.token;
      sessionDeadline = Date.now() + sessionLifetime;
      expiryTimer = setTimeout(expireSession, sessionLifetime);
      byId('pairing').hidden = true;
      byId('sourcePanel').hidden = false;
      byId('end').hidden = false;
      byId('notice').textContent = '';
    });
  };
  byId('source').oninput = () => { clearWorkspace(); byId('notice').textContent = ''; };
  byId('sourceForm').onsubmit = event => {
    event.preventDefault();
    const name = byId('source').value.trim();
    byId('notice').textContent = '';
    if (name) perform(signal => loadWorkspace(name, signal));
  };
  byId('newShare').onclick = () => openSharing();
  byId('close').onclick = closeDialog;
  byId('dialog').oncancel = event => { event.preventDefault(); if (!active) closeDialog(); };
  byId('cancelRemove').onclick = () => { byId('confirm').hidden = true; removeViewer = ''; };
  byId('shareForm').onsubmit = event => {
    event.preventDefault();
    const path = selectedPath || byId('path').value.trim();
    const to = byId('recipient').value.trim();
    if (!path || !to || to === source || folders.get(path)?.includes(to)) {
      byId('dialogNotice').textContent = 'Choose a subfolder and another wolt who does not already have access.';
      return;
    }
    perform(signal => changeGrant('/share', path, to, signal));
  };
  byId('remove').onclick = () => {
    if (selectedPath && removeViewer) perform(signal => changeGrant('/unshare', selectedPath, removeViewer, signal));
  };
  byId('end').onclick = () => perform(async signal => {
    try {
      await post('/pair-end', {}, signal);
      clearSession('Owner session ended.');
    } catch (error) {
      if (token) clearSession('Signed out in this browser. The service did not confirm the session ended.');
    }
  });
  function expireSession() {
    if (!token) return;
    active?.abort();
    clearSession('Owner session expired. Pair again to continue.');
  }
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden && token && Date.now() >= sessionDeadline) expireSession();
  });
  window.addEventListener('pagehide', () => {
    active?.abort();
    clearSession('');
  });
})();
