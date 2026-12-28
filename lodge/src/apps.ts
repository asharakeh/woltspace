// The lodge's apps as the page knows them: what /api/apps says of one, and when it can be opened from here.
export type AccessStatus = "ok" | "pending" | "expired" | "unset" | "invalid";
export type ExposureOn = "tailnet_on" | "cloudflare_on" | "share";
export type ConfirmAction = ExposureOn | "just_me_on" | "clear_shares";
export type AppChange =
  | "start"
  | "stop"
  | "restart"
  | "unshare"
  | "local"
  | "tailnet_off"
  | "cloudflare_off"
  | "invite"
  | "revoke"
  | "sync_shares"
  | "clear_shares"
  | ExposureOn;

export const APP_DOING: Record<AppChange, string> = {
  start: "Starting…",
  stop: "Stopping…",
  restart: "Restarting…",
  share: "Getting a public link…",
  unshare: "Taking the link back…",
  local: "Locking to this computer…",
  tailnet_on: "Turning on Tailscale…",
  tailnet_off: "Turning off Tailscale…",
  cloudflare_on: "Turning on phone and internet access…",
  cloudflare_off: "Turning off outside access…",
  invite: "Inviting…",
  revoke: "Removing guest…",
  sync_shares: "Syncing invites…",
  clear_shares: "Removing invited people…",
};

export const EXPOSURE_LABEL: Record<ConfirmAction, string> = {
  tailnet_on: "Tailscale",
  cloudflare_on: "Invited people",
  just_me_on: "Just me",
  share: "Public link",
  clear_shares: "Just me",
};

export const CONFIRM_BUTTON: Record<ConfirmAction, string> = {
  tailnet_on: "Turn on",
  cloudflare_on: "Turn on",
  just_me_on: "Turn on",
  share: "Share link",
  clear_shares: "Remove guests",
};

export const SHARING_OFF_NOTE = "Public links are switched off on this lodge. Ask a wolt: turn on public app links.";

export const NO_TUNNEL_NOTE =
  "Phone and internet access isn't set up yet. Ask a wolt: set up phone access for my lodge.";

export const SETUP_FIRST_NOTE =
  "Finish sign-in setup once before inviting people. Ask a wolt: finish my app sign-in setup.";

export type LodgeApp = {
  name: string;
  description: string;
  emoji: string;
  keeper: string;
  running: boolean;
  url: string;
  path?: string;
  shared?: string;
  port?: number;
  cloudflare?: boolean;
  tailnet?: boolean;
  local_locked?: boolean;
  guests?: number;
  shares?: string[];
  tunnel_domain?: string;
  app_url?: string;
  access_status?: AccessStatus;
  access_ready?: boolean;
  sharing_enabled?: boolean;
};

// where an app opens: its link on the lodge's public address, or its path when the page is at the lodge's own address
export const appLink = (a: { url: string; path?: string }) => a.url || a.path || "";

const isLoopbackHost = () =>
  typeof window !== "undefined" &&
  (/^(localhost|127\.0\.0\.1|\[::1\])$/.test(window.location.hostname) ||
    window.location.hostname.endsWith(".localhost"));

// On this computer any running app opens (.localhost). From elsewhere, a local-only app has no link.
export const canOpenApp = (a: LodgeApp) =>
  a.running && Boolean(appLink(a)) && (isLoopbackHost() || Boolean(a.tailnet || a.cloudflare || a.shared));

export const guestNames = (a: LodgeApp): string => {
  const shares = a.shares || [];
  if (shares.length > 0) return shares.join(", ");
  const count = a.guests ?? 0;
  return `${count} invited ${count === 1 ? "person" : "people"}`;
};

export const confirmParagraphs = (app: LodgeApp, what: ConfirmAction): { main: string; extra?: string } => {
  const shares = app.shares || [];
  const guests = shares.length || (app.guests ?? 0);
  const names = guestNames(app);
  if (what === "tailnet_on") {
    const at = app.port ? ` at :${app.port}` : "";
    const cmd = app.port ? `tailscale serve --https=${app.port}` : "tailscale serve";
    return {
      main: `Anyone on your Tailscale network can open ${app.name}${at} without signing in.`,
      extra: `Apps on the same Tailscale name share cookies, and host ${cmd} must forward ${app.port ? "to the lodge" : "its port to the lodge"}.`,
    };
  }
  if (what === "just_me_on") {
    return {
      main: `${app.name} becomes reachable at its Cloudflare address for whoever can open this Lodge.`,
      extra: guests > 0 ? `This also removes ${names} so only you can open it.` : undefined,
    };
  }
  if (what === "cloudflare_on") {
    const who = shares.length ? ` (${names})` : "";
    return {
      main: `${app.name} becomes reachable at its Cloudflare address for whoever can open this Lodge.`,
      extra:
        guests > 0 ? `${guests} saved guest${guests === 1 ? "" : "s"}${who} will regain access right away.` : undefined,
    };
  }
  if (what === "clear_shares") {
    return {
      main: `Remove ${names} so only you can open ${app.name}?`,
    };
  }
  return {
    main: `Anyone on the internet with the link will be able to open ${app.name} without signing in.`,
    extra: app.tunnel_domain
      ? `If your domain asks everyone to sign in at Cloudflare, visitors will still see that sign-in.`
      : undefined,
  };
};

// One five-term vocabulary everywhere: Just me, Invited people, Public link, This computer only, Tailscale.
export const appReachLabel = (a: LodgeApp, short = false): string => {
  const cf = Boolean(a.cloudflare || a.shared);
  const guests = a.shares?.length ?? a.guests ?? 0;
  const tsLabel = !short && a.port ? `Tailscale :${a.port}` : "Tailscale";
  if (a.shared) return a.tailnet ? "Public link · Tailscale" : "Public link";
  if (cf && guests > 0) {
    const inv = short ? "Invited people" : `Invited people · ${guests}`;
    return a.tailnet ? `${inv} · Tailscale` : inv;
  }
  if (cf) return a.tailnet ? "Just me · Tailscale" : "Just me";
  if (a.tailnet) return tsLabel;
  return "This computer only";
};

// Plain-language notice for a lodge on Cloudflare whose sign-in check is unset, pending, expired or damaged.
export const accessBannerText = (list: LodgeApp[]): string => {
  const named = list.find((a) => Boolean(a.tunnel_domain));
  if (!named) return "";
  const status = named.access_status || "unset";
  if (status === "invalid")
    return "Your sign-in setting is damaged, so nobody can open the Lodge from outside. On this computer, ask a wolt to repair it.";
  if (status === "pending")
    return "Confirm it's you: open your Lodge at its Cloudflare address and sign in, within 10 minutes.";
  if (status === "expired") return "The sign-in wasn't confirmed in time. Ask a wolt: finish my app sign-in setup.";
  if (status === "unset" || !named.access_ready)
    return "One step left: confirm it's you. Then your apps open from bookmarks and you can invite people. Ask a wolt: finish my app sign-in setup.";
  return "";
};
