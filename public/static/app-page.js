(async function () {
  const root = document.getElementById('app-page'), name = root.dataset.appName;
  const base = `/apps/${encodeURIComponent(name)}`;
  const NO_TUNNEL_NOTE = "Phone and internet access isn't set up yet. Ask a wolt: set up phone access for my lodge.";
  const SHARING_OFF_NOTE = 'Public links are switched off on this lodge. Ask a wolt: turn on public app links.';
  const SETUP_FIRST_NOTE = 'Finish sign-in setup once before inviting people. Ask a wolt: finish my app sign-in setup.';
  let statusNote = '', warnNote = '', showInvite = false, draftGuest = '';
  const el = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
  };
  async function api(path, options) {
    const r = await fetch(path, options), data = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(data.error || `HTTP ${r.status}`);
    return data;
  }
  function button(text, cls, fn) {
    const b = el('button', ('tool-button ' + (cls || '')).trim(), text);
    b.type = 'button';
    b.onclick = fn;
    return b;
  }
  function row(label, value, mono = false) {
    const r = el('div', 'detail-row');
    r.append(el('span', '', label), el(mono ? 'code' : 'span', '', value || '—'));
    return r;
  }
  function guestNames(shares, guests) {
    return shares.length ? shares.join(', ') : `${guests} invited ${guests === 1 ? 'person' : 'people'}`;
  }
  function reachLabel(app) {
    const cf = Boolean(app.cloudflare_on || app.sharing);
    const shares = Array.isArray(app.shares) ? app.shares : [];
    const guests = shares.length || app.guests || 0;
    const port = app.configured_port || app.port;
    const tsLabel = port ? `Tailscale :${port}` : 'Tailscale';
    if (app.sharing) return app.tailnet_on ? 'Public link · Tailscale' : 'Public link';
    if (cf && guests > 0) return app.tailnet_on ? `Invited people · ${guests} · Tailscale` : `Invited people · ${guests}`;
    if (cf) return app.tailnet_on ? 'Just me · Tailscale' : 'Just me';
    if (app.tailnet_on) return tsLabel;
    return 'This computer only';
  }
  function accessBanner(app) {
    if (!app.tunnel_domain) return '';
    const st = app.access_status || 'unset';
    if (st === 'invalid') return 'Your sign-in setting is damaged, so nobody can open the Lodge from outside. On this computer, ask a wolt to repair it.';
    if (st === 'pending') return "Confirm it's you: open your Lodge at its Cloudflare address and sign in, within 10 minutes.";
    if (st === 'expired') return "The sign-in wasn't confirmed in time. Ask a wolt: finish my app sign-in setup.";
    if (st === 'unset' || !app.access_ready) return "One step left: confirm it's you. Then your apps open from bookmarks and you can invite people. Ask a wolt: finish my app sign-in setup.";
    return '';
  }
  async function run(fn) {
    statusNote = '';
    warnNote = '';
    try {
      const res = await fn();
      if (res && res.warning) warnNote = String(res.warning);
    } catch (e) {
      statusNote = e.message;
    }
    await load();
  }
  const postJson = (path, body) => api(path, {
    method: 'POST',
    headers: body ? { 'Content-Type': 'application/json' } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  });
  const putShares = (body) => api(`${base}/shares`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  async function load() {
    try {
      const [app, wolts] = await Promise.all([api(base), api('/wolts')]);
      root.replaceChildren();
      const cf = Boolean(app.cloudflare_on || app.sharing);
      const ts = Boolean(app.tailnet_on);
      const localOnly = !cf && !ts;
      const shares = Array.isArray(app.shares) ? app.shares : [];
      const guests = shares.length || app.guests || 0;
      const names = guestNames(shares, guests);
      const port = app.configured_port || app.port;

      const back = el('a', 'app-back', '‹ All apps');
      back.href = '/?view=apps';
      root.append(back);

      const notice = accessBanner(app);
      if (notice) root.append(el('div', 'reach-banner', notice));

      const header = el('header', 'detail-header'), identity = el('div', 'detail-identity');
      identity.append(el('div', 'detail-emoji', app.emoji || '🪓'));
      const titles = el('div');
      titles.append(
        el('h1', 'main-title', app.name),
        el('p', 'main-subtitle', `${app.running ? '● running' : '○ stopped'} · ${reachLabel(app)}`),
        el('p', '', app.description || '')
      );
      identity.append(titles);
      header.append(identity);

      const acts = el('div', 'detail-actions');
      if (app.running) {
        const open = el('a', 'tool-button primary', 'Open ↗');
        open.href = app.url;
        acts.append(open, button('■ Stop', 'danger', () => run(() => postJson(`${base}/stop`))), button('↻ Restart', '', () => run(() => postJson(`${base}/restart`))));
      } else if (app.start) {
        acts.append(button('▶ Start', 'primary', () => run(() => postJson(`${base}/start`))));
      }
      header.append(acts);
      root.append(header);

      const grid = el('div', 'detail-grid'), sharing = el('section', 'detail-card');
      sharing.append(el('h2', '', 'Who can open it'));
      const pills = el('div', 'reach-pills');
      pills.append(
        button('Just me', cf && !app.sharing && guests === 0 ? 'active' : '', () => {
          if (!cf) {
            if (!app.tunnel_domain) { statusNote = NO_TUNNEL_NOTE; load(); return; }
            const msg = guests > 0
              ? `Make ${app.name} reachable on Cloudflare for only you, and remove ${names}?`
              : `Make ${app.name} reachable on Cloudflare for whoever can open this Lodge?`;
            if (confirm(msg)) {
              run(async () => {
                if (guests > 0) await putShares({ shares: [] });
                return postJson(`${base}/cloudflare`, { on: true });
              });
            }
            return;
          }
          if (app.sharing && guests > 0) {
            run(async () => {
              await postJson(`${base}/unshare`);
              if (confirm(`Remove ${names} so only you can open ${app.name}?`)) {
                return putShares({ shares: [] });
              }
            });
            return;
          }
          if (app.sharing) {
            run(() => postJson(`${base}/unshare`));
            return;
          }
          if (guests > 0 && confirm(`Remove ${names} so only you can open ${app.name}?`)) {
            run(() => putShares({ shares: [] }));
          }
        }),
        button('Invited people', cf && !app.sharing && guests > 0 ? 'active' : '', () => {
          if (!cf) {
            if (!app.tunnel_domain) { statusNote = NO_TUNNEL_NOTE; load(); return; }
            const msg = guests > 0
              ? `Turn on Cloudflare access for ${app.name}? (${guests} saved guest${guests === 1 ? '' : 's'}${shares.length ? ': ' + names : ''} will regain access right away.)`
              : `Turn on Cloudflare access for ${app.name} so you can invite people?`;
            if (confirm(msg)) {
              showInvite = true;
              run(() => postJson(`${base}/cloudflare`, { on: true }));
            }
          } else {
            showInvite = !showInvite;
            load();
          }
        }),
        button('Public link', app.sharing ? 'active' : '', () => {
          if (app.sharing) {
            run(() => postJson(`${base}/unshare`));
          } else if (app.sharing_enabled === false) {
            statusNote = SHARING_OFF_NOTE;
            load();
          } else if (!app.running) {
            statusNote = 'Start the app first to open a public link.';
            load();
          } else {
            const extra = app.tunnel_domain ? '\n\nNote: if your domain asks everyone to sign in at Cloudflare, visitors will still see that sign-in.' : '';
            if (confirm(`Anyone with the link will be able to open ${app.name}.${extra}`)) {
              run(async () => {
                if (app.cloudflare === false) await postJson(`${base}/cloudflare`, { on: true });
                return postJson(`${base}/share`);
              });
            }
          }
        }),
        button('This computer only', localOnly ? 'active' : '', () => {
          if (!localOnly) run(async () => {
            await postJson(`${base}/cloudflare`, { on: false });
            await postJson(`${base}/tailnet`, { on: false });
          });
        }),
        button('Tailscale', ts ? 'active' : '', () => {
          if (ts) {
            run(() => postJson(`${base}/tailnet`, { on: false }));
          } else {
            const p = port ? `:${port}` : 'its port';
            if (confirm(`Anyone on your Tailscale network can open ${app.name} at ${p} without signing in (apps on the same Tailscale name share cookies). Turn on Tailscale?`)) {
              run(() => postJson(`${base}/tailnet`, { on: true }));
            }
          }
        })
      );
      sharing.append(pills);

      if (warnNote) sharing.append(el('div', 'reach-banner', warnNote));
      if (statusNote) sharing.append(el('div', 'reach-error', statusNote));

      if (localOnly) sharing.append(el('p', 'reach-copy', 'Only on this computer (.localhost).'));
      if (ts) sharing.append(el('p', 'reach-copy', port ? `Tailscale: answers on your tailnet name at :${port} when host tailscale serve --https=${port} forwards to the lodge.` : 'Tailscale: answers on your tailnet name when host tailscale serve forwards its port to the lodge.'));
      if (!cf && guests > 0) sharing.append(el('p', 'reach-copy', `${guests} saved guest${guests === 1 ? '' : 's'} will regain access if you turn Invited people back on.`));
      if (cf && app.sharing) {
        const p = el('p', 'reach-copy', 'Anyone with this link can open it: ');
        const link = el('a', '', app.tunnel_url || app.app_url || '');
        link.href = link.textContent;
        link.target = '_blank';
        link.rel = 'noopener noreferrer';
        p.append(link);
        sharing.append(p, button('Stop sharing', '', () => run(() => postJson(`${base}/unshare`))));
      } else if (cf) {
        const p = el('p', 'reach-copy', guests > 0 ? `You and ${guests} invited ${guests === 1 ? 'person' : 'people'}` : 'Only you (whoever can open this Lodge)');
        if (app.app_url) {
          p.append(document.createTextNode(' · '));
          const link = el('a', 'detail-mono', app.app_url);
          link.href = app.access_ready ? app.app_url : app.url;
          link.target = '_blank';
          link.rel = 'noopener noreferrer';
          p.append(link);
        } else {
          p.append(document.createTextNode('.'));
        }
        sharing.append(p);
      }

      if (cf && (showInvite || guests > 0 || app.tunnel_domain)) {
        const inv = el('div', 'reach-invites');
        const head = el('div', 'reach-invites-head');
        head.append(el('span', '', `Invited people${guests > 0 ? ` (${guests})` : ''}`));
        if (shares.length > 0 && app.access_ready) {
          head.append(button('Sync invites', '', () => run(() => putShares({ sync: true }))));
        }
        inv.append(head);
        if (shares.length > 0) {
          const chips = el('div', 'guest-chips');
          shares.forEach((entry) => {
            const chip = el('span', 'guest-chip');
            const rm = el('button', '', '×');
            rm.type = 'button';
            rm.setAttribute('aria-label', `Remove ${entry}`);
            rm.onclick = () => run(() => putShares({ remove: entry }));
            chip.append(el('span', '', entry), rm);
            chips.append(chip);
          });
          inv.append(chips);
        }
        if (app.access_ready) {
          const form = el('form', 'invite-form');
          const input = el('input');
          input.type = 'text';
          input.placeholder = 'sam@example.com or @team.org';
          input.value = draftGuest;
          input.setAttribute('aria-label', 'Invite email or @domain');
          input.oninput = () => { draftGuest = input.value; };
          form.onsubmit = (e) => {
            e.preventDefault();
            const who = input.value.trim();
            if (!who) return;
            draftGuest = '';
            run(() => putShares({ add: who }));
          };
          const submit = el('button', 'tool-button primary', 'Invite');
          submit.type = 'submit';
          form.append(input, submit);
          inv.append(form);
        } else {
          inv.append(el('p', 'reach-copy', app.tunnel_domain ? SETUP_FIRST_NOTE : NO_TUNNEL_NOTE));
        }
        sharing.append(inv);
      }
      grid.append(sharing);

      const side = el('div', 'detail-side'), where = el('section', 'detail-card');
      where.append(el('h2', '', 'Where it lives'), row('In the lodge', app.url, true), row('Its own address', app.tunnel_url || (cf && app.app_url) || 'not configured', true));
      if (ts && port) where.append(row('Tailscale port', `:${port}`, true));
      side.append(where);

      const keep = el('section', 'detail-card');
      keep.append(el('h2', '', 'Kept by'));
      const kr = el('div', 'keeper-row');
      kr.append(el('strong', '', app.keeper || 'unassigned'));
      const select = el('select');
      select.append(new Option('Change keeper…', ''));
      wolts.filter((w) => ['raccoon', 'rodent', 'beaver', 'otter'].includes(w.type) && (w.name || w.dir) !== app.keeper).forEach((w) => select.append(new Option(w.name || w.dir, w.name || w.dir)));
      select.onchange = async () => {
        if (!select.value) return;
        run(() => api(base, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ keeper: select.value }) }));
      };
      kr.append(select);
      keep.append(kr);
      const ask = button(`💬 Ask ${app.keeper || 'keeper'} about it`, '', async () => {
        const r = await postJson('/sessions/new/lodge', { wolt: app.keeper, prompt: `Help me with the ${app.name} app.` });
        location.href = '/tui?session=' + encodeURIComponent(r.name);
      });
      const logs = button('▤ Logs', '', () => window.WoltspaceTerminal?.openLogs(app.name));
      const bar = el('div', 'detail-actions');
      bar.append(ask, logs);
      keep.append(bar);
      side.append(keep);

      const stack = [app.stack, port ? `port ${port}` : ''].filter(Boolean).join(' · ') || '—';
      const runCard = el('section', 'detail-card');
      runCard.append(el('h2', '', 'How it runs'), row('Start', app.start, true), row('Install', app.install, true), row('Stack', stack, false), row('Source', app.source || 'local', true));
      side.append(runCard);
      grid.append(side);
      root.append(grid);
    } catch (e) {
      root.replaceChildren(el('p', '', e.message));
    }
  }
  await load();
})();
