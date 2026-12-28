// Tray.tsx (AppsSheet / AppDetail): unified 5-option reach controls (Just me, Invited people, Public link,
// This computer only, Tailscale), confirmation dialogs on widening exposure or removing guests,
// email/@domain invites & revocations, and plain-language access_status banners.
import assert from "node:assert/strict";
import test from "node:test";
import { JSDOM } from "jsdom";
import React, { act } from "react";
import { createServer } from "vite";

const dom = new JSDOM("<!doctype html><html><body></body></html>", { url: "https://lodge.example/" });
const GLOBALS = [
  "window",
  "document",
  "navigator",
  "HTMLElement",
  "Node",
  "Event",
  "MouseEvent",
  "localStorage",
  "Element",
  "KeyboardEvent",
  "CustomEvent",
  "FocusEvent",
  "MutationObserver",
  "NodeFilter",
  "getComputedStyle",
  "DocumentFragment",
  "location",
];
for (const key of GLOBALS) {
  Object.defineProperty(globalThis, key, {
    value:
      typeof dom.window[key] === "function" && key === "getComputedStyle"
        ? dom.window[key].bind(dom.window)
        : dom.window[key],
    configurable: true,
  });
}
window.matchMedia = () => ({
  matches: false,
  media: "",
  addEventListener() {},
  removeEventListener() {},
});
globalThis.addEventListener = dom.window.addEventListener.bind(dom.window);
globalThis.removeEventListener = dom.window.removeEventListener.bind(dom.window);
globalThis.IS_REACT_ACT_ENVIRONMENT = true;

let currentApps = [];
let nextWarning = "";
let nextError = null;
const changeCalls = [];
globalThis.fetch = async (url, init) => {
  const u = String(url);
  if (u === "/api/apps") {
    return { ok: true, status: 200, json: async () => ({ apps: currentApps }), headers: new Headers() };
  }
  if (u === "/api/apps/change") {
    const body = JSON.parse(init?.body || "{}");
    changeCalls.push(body);
    if (nextError) {
      const err = nextError;
      nextError = null;
      return { ok: false, status: err.status, json: async () => ({ error: err.error }), headers: new Headers() };
    }
    const found = currentApps.find((a) => a.name === body.name) || currentApps[0];
    const next = { ...found, shares: [...(found.shares || [])] };
    if (body.change === "tailnet_on") {
      next.tailnet = true;
      next.local_locked = false;
    }
    if (body.change === "tailnet_off") next.tailnet = false;
    if (body.change === "cloudflare_on") {
      next.cloudflare = true;
      next.local_locked = false;
    }
    if (body.change === "cloudflare_off") {
      next.cloudflare = false;
      next.shared = undefined;
    }
    if (body.change === "share") {
      next.cloudflare = true;
      next.local_locked = false;
      next.shared = "https://woodshop.example.test/s/abc123";
    }
    if (body.change === "unshare") next.shared = undefined;
    if (body.change === "local") {
      next.tailnet = false;
      next.cloudflare = false;
      next.local_locked = true;
      next.shared = undefined;
    }
    if (body.change === "invite" && body.entry) {
      next.shares = [...new Set([...next.shares, body.entry.toLowerCase()])].sort();
      next.guests = next.shares.length;
    }
    if (body.change === "revoke" && body.entry) {
      next.shares = next.shares.filter((s) => s !== body.entry.toLowerCase());
      next.guests = next.shares.length;
    }
    if (body.change === "clear_shares") {
      next.shares = [];
      next.guests = 0;
    }
    currentApps = currentApps.map((a) => (a.name === next.name ? next : a));
    const warning = nextWarning;
    nextWarning = "";
    return {
      ok: true,
      status: 200,
      json: async () => (warning ? { ok: true, app: next, warning } : { ok: true, app: next }),
      headers: new Headers(),
    };
  }
  return { ok: true, status: 200, json: async () => ({}), headers: new Headers() };
};

const { createRoot } = await import("react-dom/client");
const vite = await createServer({ server: { middlewareMode: true }, appType: "custom", logLevel: "error" });
const { AppsSheet } = await vite.ssrLoadModule("/src/Tray.tsx");
await vite.close();

async function flush() {
  await act(async () => {
    await new Promise((r) => setTimeout(r, 0));
  });
}

async function click(el) {
  assert.ok(el, "expected button to exist");
  await act(async () => {
    el.dispatchEvent(new MouseEvent("click", { bubbles: true }));
  });
}

async function setInputValue(input, value) {
  const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value")?.set;
  await act(async () => {
    setter.call(input, value);
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
  });
}

async function mountSheet(t, appOverrides = {}) {
  changeCalls.length = 0;
  nextWarning = "";
  nextError = null;
  currentApps = [
    {
      name: "woodshop",
      description: "Tracks lumber, cuts and the weekly plan.",
      emoji: "🪵",
      keeper: "birch",
      running: true,
      url: "https://lodge.example.test/app/woodshop/",
      app_url: "https://woodshop.example.test",
      tunnel_domain: "example.test",
      access_status: "ok",
      access_ready: true,
      sharing_enabled: true,
      port: 4006,
      cloudflare: false,
      local_locked: true,
      tailnet: false,
      guests: 0,
      shares: [],
      ...appOverrides,
    },
  ];
  const host = document.createElement("div");
  document.body.append(host);
  const root = createRoot(host);
  await act(async () => {
    root.render(React.createElement(AppsSheet, { onOpen: () => {}, onClose: () => {} }));
  });
  t.after(async () => {
    await act(async () => {
      root.unmount();
    });
    host.remove();
  });
  await flush();
  return host;
}

async function openDetail(t, appOverrides = {}) {
  const host = await mountSheet(t, appOverrides);
  const manage = host.querySelector('[aria-label="woodshop: manage"]');
  await click(manage);
  await flush();
  return host;
}

function findConfirmDialog() {
  return [...document.querySelectorAll('[role="dialog"]')].find((d) => d.textContent?.includes("Are you sure?"));
}

function findButton(container, label) {
  return [...container.querySelectorAll("button")].find((b) => b.textContent?.trim() === label);
}

test("turning Tailscale ON asks first with port, cookies and tailscale serve details; Cancel sends nothing, Confirm sends tailnet_on", async (t) => {
  const host = await openDetail(t, { tailnet: false, cloudflare: false, port: 4006 });

  await click(findButton(host, "Tailscale"));
  await flush();
  assert.equal(changeCalls.length, 0, "no API call before confirmation");

  let dialog = findConfirmDialog();
  assert.ok(dialog, "confirmation dialog opened");
  assert.ok(!host.contains(dialog), "dialog renders in a portal above the sheet");
  assert.match(dialog.textContent, /Are you sure\?/);
  assert.match(dialog.textContent, /woodshop/);
  assert.match(dialog.textContent, /:4006/);
  assert.match(dialog.textContent, /without signing in/);
  assert.match(dialog.textContent, /share cookies/);
  assert.match(dialog.textContent, /tailscale serve --https=4006/);

  await click(findButton(dialog, "Cancel"));
  await flush();
  assert.equal(changeCalls.length, 0, "Cancel sends zero API calls");
  assert.equal(findConfirmDialog(), undefined, "dialog closed on Cancel");

  await click(findButton(host, "Tailscale"));
  await flush();
  dialog = findConfirmDialog();
  assert.ok(dialog);
  await click(findButton(dialog, "Turn on"));
  await flush();
  assert.deepEqual(changeCalls, [{ name: "woodshop", change: "tailnet_on" }]);
  assert.equal(findConfirmDialog(), undefined, "dialog closed after Confirm");
});

test("tapping Just me from This computer only asks first, and with saved guests removes them so Just me means only me", async (t) => {
  const host = await openDetail(t, { cloudflare: false, guests: 0, shares: [] });

  await click(findButton(host, "Just me"));
  await flush();
  assert.equal(changeCalls.length, 0);
  let dialog = findConfirmDialog();
  assert.ok(dialog);
  assert.match(dialog.textContent, /Are you sure\?/);
  assert.match(dialog.textContent, /Cloudflare address for whoever can open this Lodge/);

  await act(async () => {
    dialog.dispatchEvent(new window.KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true }));
  });
  await flush();
  assert.equal(changeCalls.length, 0, "Escape closes dialog with zero API calls");
  assert.equal(findConfirmDialog(), undefined);

  const hostSaved = await openDetail(t, {
    cloudflare: false,
    guests: 2,
    shares: ["a@example.com", "b@example.com"],
  });
  await click(findButton(hostSaved, "Just me"));
  await flush();
  dialog = findConfirmDialog();
  assert.ok(dialog);
  assert.match(dialog.textContent, /removes a@example\.com, b@example\.com so only you can open it/);
  await click(findButton(dialog, "Turn on"));
  await flush();
  assert.deepEqual(changeCalls, [
    { name: "woodshop", change: "clear_shares" },
    { name: "woodshop", change: "cloudflare_on" },
  ]);
  assert.equal(currentApps[0].guests, 0);
  assert.equal(currentApps[0].cloudflare, true);

  // If guest removal fails, the app MUST stay locked (Cloudflare stays off)
  const hostFail = await openDetail(t, {
    cloudflare: false,
    local_locked: true,
    guests: 1,
    shares: ["a@example.com"],
  });
  nextError = { status: 500, error: "could not clear guest list" };
  await click(findButton(hostFail, "Just me"));
  await flush();
  await click(findButton(findConfirmDialog(), "Turn on"));
  await flush();
  assert.deepEqual(changeCalls, [{ name: "woodshop", change: "clear_shares" }]);
  assert.equal(currentApps[0].cloudflare, false, "app stays locked when guest removal fails");
  assert.match(hostFail.textContent, /could not clear guest list/);
});

test("tapping Invited people on a locked app with saved guests warns naming them before restoring access", async (t) => {
  const host = await openDetail(t, { cloudflare: false, guests: 2, shares: ["a@example.com", "b@example.com"] });

  await click(findButton(host, "Invited people"));
  await flush();
  assert.equal(changeCalls.length, 0);
  const dialog = findConfirmDialog();
  assert.ok(dialog);
  assert.match(dialog.textContent, /2 saved guests \(a@example\.com, b@example\.com\) will regain access right away\./);

  await click(findButton(dialog, "Turn on"));
  await flush();
  assert.deepEqual(changeCalls, [{ name: "woodshop", change: "cloudflare_on" }]);
  assert.equal(findConfirmDialog(), undefined);
});

test("tapping Public link asks first (with domain sign-in note); Cancel sends nothing, Share link sends share", async (t) => {
  const host = await openDetail(t, { cloudflare: true, local_locked: false, shared: undefined, running: true });

  await click(findButton(host, "Public link"));
  await flush();
  assert.equal(changeCalls.length, 0);
  let dialog = findConfirmDialog();
  assert.ok(dialog);
  assert.match(dialog.textContent, /Are you sure\?/);
  assert.match(dialog.textContent, /Anyone on the internet with the link/);
  assert.match(dialog.textContent, /visitors will still see that sign-in/);

  await click(findButton(dialog, "Cancel"));
  await flush();
  assert.equal(changeCalls.length, 0);
  assert.equal(findConfirmDialog(), undefined);

  await click(findButton(host, "Public link"));
  await flush();
  dialog = findConfirmDialog();
  await click(findButton(dialog, "Share link"));
  await flush();
  assert.deepEqual(changeCalls, [{ name: "woodshop", change: "share" }]);
  assert.equal(findConfirmDialog(), undefined);
});

test("Public link when sharing_enabled is false tells the user in plain words what to ask a wolt", async (t) => {
  const host = await openDetail(t, { cloudflare: true, local_locked: false, sharing_enabled: false });

  await click(findButton(host, "Public link"));
  await flush();
  assert.equal(findConfirmDialog(), undefined);
  assert.equal(changeCalls.length, 0);
  assert.match(host.textContent, /Ask a wolt: turn on public app links\./);
});

test("Just me never locks out the owner: no-op when already Just me, ends public link, and asks naming guests before clearing them", async (t) => {
  const host = await openDetail(t, {
    tailnet: true,
    cloudflare: true,
    local_locked: false,
    shared: "https://woodshop.example.test/s/abc123",
  });

  await click(findButton(host, "Stop sharing"));
  await flush();
  assert.equal(findConfirmDialog(), undefined);
  assert.deepEqual(changeCalls.at(-1), { name: "woodshop", change: "unshare" });

  // Already Just me: clicking Just me is a safe no-op!
  const beforeCount = changeCalls.length;
  await click(findButton(host, "Just me"));
  await flush();
  assert.equal(findConfirmDialog(), undefined);
  assert.equal(changeCalls.length, beforeCount);

  await click(findButton(host, "Tailscale"));
  await flush();
  assert.equal(findConfirmDialog(), undefined);
  assert.deepEqual(changeCalls.at(-1), { name: "woodshop", change: "tailnet_off" });

  await click(findButton(host, "This computer only"));
  await flush();
  assert.equal(findConfirmDialog(), undefined);
  assert.deepEqual(changeCalls.at(-1), { name: "woodshop", change: "local" });

  // Public link + saved guests -> tapping Just me ends the public link AND asks naming the guests
  const publicWithGuests = await openDetail(t, {
    cloudflare: true,
    local_locked: false,
    shared: "https://woodshop.example.test/s/abc123",
    guests: 2,
    shares: ["sam@example.com", "pat@example.com"],
  });
  await click(findButton(publicWithGuests, "Just me"));
  await flush();
  assert.deepEqual(changeCalls, [{ name: "woodshop", change: "unshare" }]);
  const dialog = findConfirmDialog();
  assert.ok(dialog, "asks about remaining guests after ending public link");
  assert.match(dialog.textContent, /Remove sam@example\.com, pat@example\.com so only you can open woodshop\?/);
  await click(findButton(dialog, "Remove guests"));
  await flush();
  assert.deepEqual(changeCalls.at(-1), { name: "woodshop", change: "clear_shares" });
  assert.equal(currentApps[0].cloudflare, true);
  assert.equal(currentApps[0].guests, 0);

  // When access_ready is false, inline app_url links through the Lodge (/app/woodshop/)
  const unreadyHost = await openDetail(t, {
    cloudflare: true,
    local_locked: false,
    access_ready: false,
    url: "https://lodge.example.test/app/woodshop/",
    app_url: "https://woodshop.example.test",
  });
  const addrLink = [...unreadyHost.querySelectorAll("a")].find(
    (a) => a.textContent === "https://woodshop.example.test",
  );
  assert.ok(addrLink);
  assert.equal(addrLink.getAttribute("href"), "https://lodge.example.test/app/woodshop/");
});

test("inviting and revoking guests routes through /api/apps/change and shows warnings or errors plainly", async (t) => {
  const host = await openDetail(t, {
    cloudflare: true,
    local_locked: false,
    access_status: "ok",
    access_ready: true,
    shares: [],
    guests: 0,
  });

  const input = host.querySelector('input[aria-label="Invite email or @domain"]');
  assert.ok(input, "invite input rendered");
  await setInputValue(input, "Sam@Example.com");
  await click(findButton(host, "Invite"));
  await flush();

  assert.deepEqual(changeCalls.at(-1), { name: "woodshop", change: "invite", entry: "Sam@Example.com" });
  assert.equal(input.value, "", "input cleared on success");
  assert.match(host.textContent, /sam@example\.com/);
  assert.match(host.textContent, /You and 1 invited person/);

  await click(findButton(host, "Sync invites"));
  await flush();
  assert.deepEqual(changeCalls.at(-1), { name: "woodshop", change: "sync_shares" });

  nextWarning = "closed in the lodge, entry left at Cloudflare";
  const removeBtn = host.querySelector('[aria-label="Remove sam@example.com"]');
  await click(removeBtn);
  await flush();
  assert.deepEqual(changeCalls.at(-1), { name: "woodshop", change: "revoke", entry: "sam@example.com" });
  assert.match(host.textContent, /closed in the lodge, entry left at Cloudflare/);

  nextError = { status: 409, error: "Nothing was shared: token lacks Access: Apps and Policies Edit" };
  await setInputValue(input, "pat@example.com");
  await click(findButton(host, "Invite"));
  await flush();
  assert.match(host.textContent, /Nothing was shared: token lacks Access/);
});

test("AppsSheet shows plain-language notice banners for unset, pending, expired, invalid, and missing apps login", async (t) => {
  for (const [overrides, expected] of [
    [{ access_status: "unset", access_ready: false }, /One step left: confirm it's you.*finish my app sign-in setup/],
    [{ access_status: "pending", access_ready: false }, /Confirm it's you: open your Lodge at its Cloudflare address/],
    [{ access_status: "expired", access_ready: false }, /The sign-in wasn't confirmed in time/],
    [{ access_status: "invalid", access_ready: false }, /Your sign-in setting is damaged/],
    [{ access_status: "ok", access_ready: false }, /One step left: confirm it's you.*finish my app sign-in setup/],
  ]) {
    const host = await mountSheet(t, { cloudflare: true, ...overrides });
    assert.match(host.textContent, expected);
  }

  const readyHost = await mountSheet(t, { cloudflare: true, access_status: "ok", access_ready: true });
  assert.doesNotMatch(readyHost.textContent, /finish my app sign-in setup/);
  assert.match(readyHost.textContent, /Just me/, "card badge shows Just me");

  const localHost = await mountSheet(t, { tunnel_domain: "", access_status: "unset", access_ready: false });
  assert.doesNotMatch(localHost.textContent, /finish my app sign-in setup/);
  assert.match(localHost.textContent, /This computer only/);

  const localDetail = await openDetail(t, { tunnel_domain: "", cloudflare: false, access_status: "unset" });
  await click(findButton(localDetail, "Just me"));
  await flush();
  assert.equal(findConfirmDialog(), undefined);
  assert.equal(changeCalls.length, 0);
  assert.match(localDetail.textContent, /Ask a wolt: set up phone access for my lodge\./);
});
