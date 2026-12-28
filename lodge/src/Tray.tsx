// A lodge phone's apps: the lodge's apps as a sheet. A running one opens in its own tab; ⋯ is where its owner
// starts, stops, restarts and shares it, chooses who can open it, invites people, and reads what it last wrote.
import { ChevronLeft, Ellipsis, X } from "lucide-react";
import { type FormEvent, type ReactNode, useEffect, useState } from "react";
import {
  APP_DOING,
  type AppChange,
  accessBannerText,
  appLink,
  appReachLabel,
  CONFIRM_BUTTON,
  type ConfirmAction,
  canOpenApp,
  confirmParagraphs,
  EXPOSURE_LABEL,
  type LodgeApp,
  NO_TUNNEL_NOTE,
  SETUP_FIRST_NOTE,
  SHARING_OFF_NOTE,
} from "./apps";
import { Button, IconButton, LinkButton } from "./ui/Button";
import { Dialog } from "./ui/Dialog";
import { Pill } from "./ui/Pill";
import { Chip, Section } from "./ui/parts";
import { Sheet } from "./ui/Sheet";

function AppsFrame({
  label,
  title,
  onClose,
  children,
}: {
  label: string;
  title: string;
  onClose: () => void;
  children: ReactNode;
}) {
  return (
    <Sheet label={label} onClose={onClose} z="var(--z-index-sheet)" size="fit" bare still>
      {() => (
        <>
          <div className="flex-none px-4 pt-2">
            <div className="w-10 h-1 rounded-full bg-line mx-auto mb-1" />
            <div className="flex items-center">
              <b className="flex-1 font-mono text-ui text-dim tracking-wide">{title}</b>
              <IconButton press="none" label="Close" size="md" icon={<X size={18} />} onClick={onClose} />
            </div>
          </div>
          <div className="flex-1 min-h-0 overflow-y-auto px-4 pb-[calc(16px+env(safe-area-inset-bottom))]">
            {children}
          </div>
        </>
      )}
    </Sheet>
  );
}

// Widening who can reach an app, or clearing invited guests, asks first in a centered window over the sheet.
function ExposureConfirm({
  app,
  what,
  onCancel,
  onConfirm,
}: {
  app: LodgeApp;
  what: ConfirmAction;
  onCancel: () => void;
  onConfirm: () => void;
}) {
  const copy = confirmParagraphs(app, what);
  return (
    <Dialog label="Are you sure?" onClose={onCancel} kind="window" className="w-full max-w-sm border border-line p-4">
      <div className="font-mono text-label font-semibold uppercase tracking-wider text-acc">
        {EXPOSURE_LABEL[what]} · {app.name}
      </div>
      <div className="mt-0.5 text-lead font-semibold text-ink">Are you sure?</div>
      <div className="mt-2 flex flex-col gap-1.5 text-ui text-ink-soft leading-snug">
        <p className="m-0">{copy.main}</p>
        {copy.extra && (
          <p className="m-0 rounded-field border border-acc-edge bg-acc-soft px-3 py-2 text-small text-ink">
            {copy.extra}
          </p>
        )}
      </div>
      <div className="flex gap-2 mt-4">
        <Button size="lg" tone="plain" onClick={onCancel} className="flex-1">
          Cancel
        </Button>
        <Button size="lg" tone="main" onClick={onConfirm} className="flex-1">
          {CONFIRM_BUTTON[what]}
        </Button>
      </div>
    </Dialog>
  );
}

function AppDetail({
  app,
  onOpen,
  onChanged,
  onBack,
}: {
  app: LodgeApp;
  onOpen: (a: LodgeApp) => void;
  onChanged: (a: LodgeApp) => void;
  onBack: () => void;
}) {
  const [doing, setDoing] = useState<AppChange | "">(""),
    [note, setNote] = useState(""),
    [warn, setWarn] = useState(""),
    [asking, setAsking] = useState(false),
    [inviting, setInviting] = useState(false),
    [guest, setGuest] = useState(""),
    [confirming, setConfirming] = useState<ConfirmAction | null>(null),
    [lines, setLines] = useState<string[] | null>(null);
  const shares = app.shares || [],
    guests = shares.length || (app.guests ?? 0),
    cf = Boolean(app.cloudflare || app.shared),
    ts = Boolean(app.tailnet),
    localOnly = !cf && !ts,
    busy = !!doing;
  const askConfirm = (what: ConfirmAction) => {
    setNote("");
    setWarn("");
    setAsking(false);
    setConfirming(what);
  };
  const change = async (what: AppChange, entry?: string): Promise<boolean> => {
    setDoing(what);
    setNote("");
    setWarn("");
    setAsking(false);
    let ok = false;
    try {
      const body = entry !== undefined ? { name: app.name, change: what, entry } : { name: app.name, change: what };
      const r = await fetch("/api/apps/change", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const d = await r.json().catch(() => ({}));
      if (r.ok && d.app) {
        ok = true;
        onChanged(d.app);
        if (d.warning) setWarn(String(d.warning));
        window.dispatchEvent(new Event("apps:refresh"));
      } else setNote(d.error || "The lodge couldn't do that.");
    } catch {
      setNote("Couldn't reach the lodge. Try again.");
    }
    setDoing("");
    return ok;
  };
  const logs = async () => {
    setNote("");
    try {
      const r = await fetch(`/api/apps/logs?name=${encodeURIComponent(app.name)}`);
      const d = await r.json().catch(() => ({}));
      if (r.ok) setLines(d.lines || []);
      else setNote(d.error || "The lodge couldn't read them.");
    } catch {
      setNote("Couldn't reach the lodge. Try again.");
    }
  };
  const submitInvite = async (e: FormEvent) => {
    e.preventDefault();
    const who = guest.trim();
    if (who && !busy && (await change("invite", who))) setGuest("");
  };
  const onJustMe = async () => {
    if (!cf) {
      if (!app.tunnel_domain) setNote(NO_TUNNEL_NOTE);
      else askConfirm("just_me_on");
      return;
    }
    if (app.shared && !(await change("unshare"))) return;
    if (guests > 0) askConfirm("clear_shares");
  };
  const onInvited = () => {
    if (!cf) {
      if (!app.tunnel_domain) setNote(NO_TUNNEL_NOTE);
      else {
        setInviting(true);
        askConfirm("cloudflare_on");
      }
    } else setInviting((v) => !v);
  };
  const onPublicLink = () => {
    if (app.shared) change("unshare");
    else if (app.sharing_enabled === false) setNote(SHARING_OFF_NOTE);
    else if (!app.running) setNote("Start the app first to open a public link.");
    else askConfirm("share");
  };
  const openHref = app.access_ready ? app.app_url : appLink(app) || app.app_url;
  return (
    <div className="mt-1">
      <LinkButton tone="quiet" onClick={onBack} icon={<ChevronLeft size={16} />}>
        Apps
      </LinkButton>
      <div className="mt-2 flex items-center gap-2">
        <span className="text-lead leading-none">{app.emoji || "🧩"}</span>
        <b className="flex-1 min-w-0 truncate font-mono text-chat">{app.name}</b>
        <span className="flex-none text-label font-mono text-dim border border-line rounded px-1">
          {app.running ? "running" : "off"}
        </span>
      </div>
      {(app.description || app.keeper) && (
        <p className="mt-1 mb-0 text-small text-dim">{app.description || `${app.keeper}'s app`}</p>
      )}
      <div className="mt-3 flex flex-wrap gap-2">
        {canOpenApp(app) && (
          <Button size="tool" tone="main" onClick={() => onOpen(app)}>
            Open
          </Button>
        )}
        {!app.running && (
          <Button size="tool" tone="main" disabled={busy} onClick={() => change("start")}>
            Start
          </Button>
        )}
        {app.running && (
          <Button size="tool" tone="plain" disabled={busy} onClick={() => change("restart")}>
            Restart
          </Button>
        )}
        {app.running &&
          (asking ? (
            <Button size="tool" tone="main" press="none" disabled={busy} onClick={() => change("stop")}>
              Stop?
            </Button>
          ) : (
            <Button size="tool" tone="plain" disabled={busy} onClick={() => setAsking(true)}>
              Stop
            </Button>
          ))}
        <Button size="tool" tone="plain" onClick={logs}>
          Logs
        </Button>
      </div>
      {doing && <p className="mt-2 mb-0 text-small text-dim">{APP_DOING[doing]}</p>}
      {warn && (
        <p className="mt-2 mb-0 rounded-field border border-acc-edge bg-acc-soft px-3 py-2 text-small text-ink">
          {warn}
        </p>
      )}
      {note && <p className="mt-2 mb-0 text-small text-acc">{note}</p>}
      <Section title="Who can open it">
        <div className="flex flex-wrap gap-1.5">
          <Pill size="lg" on={cf && !app.shared && guests === 0} disabled={busy} onClick={onJustMe}>
            Just me
          </Pill>
          <Pill size="lg" on={cf && !app.shared && guests > 0} disabled={busy} onClick={onInvited}>
            Invited people
          </Pill>
          <Pill size="lg" on={Boolean(app.shared)} disabled={busy} onClick={onPublicLink}>
            Public link
          </Pill>
          <Pill size="lg" on={localOnly} disabled={busy} onClick={() => !localOnly && change("local")}>
            This computer only
          </Pill>
          <Pill
            size="lg"
            on={ts}
            disabled={busy}
            onClick={() => (ts ? change("tailnet_off") : askConfirm("tailnet_on"))}
          >
            Tailscale
          </Pill>
        </div>
        <div className="mt-2 flex flex-col gap-1.5 text-small text-dim">
          {localOnly && <p className="m-0">Only on this computer (.localhost).</p>}
          {ts && (
            <p className="m-0">
              Tailscale: answers on your tailnet name
              {app.port ? (
                <>
                  {" "}
                  at <span className="font-mono text-ink">:{app.port}</span> when host{" "}
                  <span className="font-mono text-ink">tailscale serve --https={app.port}</span> forwards to the lodge.
                </>
              ) : (
                <>
                  {" "}
                  when host <span className="font-mono text-ink">tailscale serve</span> forwards its port to the lodge.
                </>
              )}
            </p>
          )}
          {!cf && guests > 0 && (
            <p className="m-0">
              {guests} saved guest{guests === 1 ? "" : "s"} will regain access if you turn Invited people back on.
            </p>
          )}
          {cf && app.shared && (
            <>
              <p className="m-0 break-all">
                Anyone with this link can open it:{" "}
                <a href={app.shared} target="_blank" rel="noopener noreferrer" className="text-acc">
                  {app.shared}
                </a>
              </p>
              <div>
                <Button size="tool" tone="plain" disabled={busy} onClick={() => change("unshare")}>
                  Stop sharing
                </Button>
              </div>
            </>
          )}
          {cf && !app.shared && (
            <p className="m-0">
              {guests > 0
                ? `You and ${guests} invited ${guests === 1 ? "person" : "people"}`
                : "Only you (whoever can open this Lodge)"}
              {app.app_url && openHref ? (
                <>
                  {" · "}
                  <a href={openHref} target="_blank" rel="noopener noreferrer" className="font-mono text-acc">
                    {app.app_url}
                  </a>
                </>
              ) : (
                "."
              )}
            </p>
          )}
        </div>
        {cf && (inviting || guests > 0 || Boolean(app.tunnel_domain)) && (
          <div className="mt-3 pt-2.5 border-t border-line flex flex-col gap-2">
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono text-label uppercase tracking-wider text-dim">
                Invited people{guests > 0 ? ` (${guests})` : ""}
              </span>
              {shares.length > 0 && app.access_ready && (
                <LinkButton tone="quiet" disabled={busy} onClick={() => change("sync_shares")}>
                  Sync invites
                </LinkButton>
              )}
            </div>
            {shares.length > 0 && (
              <div className="flex flex-wrap gap-1.5">
                {shares.map((entry) => (
                  <Chip key={entry}>
                    <span>{entry}</span>
                    <IconButton
                      press="none"
                      size="xs"
                      label={`Remove ${entry}`}
                      icon={<X size={12} />}
                      disabled={busy}
                      onClick={() => change("revoke", entry)}
                    />
                  </Chip>
                ))}
              </div>
            )}
            {app.access_ready ? (
              <form onSubmit={submitInvite} className="flex items-center gap-1.5">
                <input
                  type="text"
                  value={guest}
                  onChange={(e) => setGuest(e.target.value)}
                  aria-label="Invite email or @domain"
                  placeholder="sam@example.com or @team.org"
                  disabled={busy}
                  className="flex-1 min-w-0 h-10 px-2.5 rounded-field border border-line bg-surface font-mono text-small text-ink"
                />
                <Button size="tool" tone="main" type="submit" disabled={busy || !guest.trim()}>
                  Invite
                </Button>
              </form>
            ) : (
              <p className="m-0 text-small text-dim">{app.tunnel_domain ? SETUP_FIRST_NOTE : NO_TUNNEL_NOTE}</p>
            )}
          </div>
        )}
      </Section>
      {confirming && (
        <ExposureConfirm
          app={app}
          what={confirming}
          onCancel={() => setConfirming(null)}
          onConfirm={async () => {
            const what = confirming;
            setConfirming(null);
            if (what === "just_me_on") {
              if (guests > 0 && !(await change("clear_shares"))) return;
              await change("cloudflare_on");
              return;
            }
            if (what === "share" && app.local_locked && !(await change("cloudflare_on"))) return;
            await change(what);
          }}
        />
      )}
      {lines && (
        <pre className="mt-3 mb-0 max-h-64 overflow-auto rounded-xl border border-line bg-surface p-2.5 font-mono text-label leading-snug whitespace-pre-wrap break-all">
          {lines.length ? lines.join("\n") : "Nothing written yet."}
        </pre>
      )}
    </div>
  );
}

export function AppsSheet({ onOpen, onClose }: { onOpen: (a: LodgeApp) => void; onClose: () => void }) {
  const [list, setList] = useState<LodgeApp[] | null>(null),
    [err, setErr] = useState(false),
    [more, setMore] = useState("");
  const shown = list?.find((a) => a.name === more);
  const notice = list ? accessBannerText(list) : "";
  useEffect(() => {
    let on = true;
    fetch("/api/apps")
      .then((r) => (r.ok ? r.json() : Promise.reject()))
      .then((d) => {
        if (on) setList(d.apps || []);
      })
      .catch(() => {
        if (on) setErr(true);
      });
    return () => {
      on = false;
    };
  }, []);
  return (
    <AppsFrame label="Apps" title="LODGE · APPS" onClose={onClose}>
      {err ? (
        <p className="text-ui text-dim">The lodge isn't answering.</p>
      ) : !list ? (
        <p className="text-ui text-dim">…</p>
      ) : !list.length ? (
        <p className="text-ui text-dim">No apps on this lodge yet.</p>
      ) : (
        <>
          {notice && (
            <div className="mb-2.5 rounded-xl border border-acc-edge bg-acc-soft px-3 py-2 text-small text-ink leading-snug">
              {notice}
            </div>
          )}
          {shown ? (
            <AppDetail
              app={shown}
              onOpen={onOpen}
              onBack={() => setMore("")}
              onChanged={(next) => setList((l) => (l || []).map((a) => (a.name === next.name ? next : a)))}
            />
          ) : (
            <div className="grid grid-cols-2 gap-2.5 mt-1">
              {list.map((a) => (
                <div key={a.name} className="relative">
                  <button
                    type="button"
                    onClick={() => (canOpenApp(a) ? onOpen(a) : setMore(a.name))}
                    className={`flex flex-col items-start gap-1 p-3 w-full h-full rounded-2xl border border-line bg-surface text-left cursor-pointer active:scale-95 transition-transform ${a.running ? "" : "opacity-60"}`}
                  >
                    <span className="flex items-center gap-1.5 w-full pr-8">
                      <span className="text-lead leading-none">{a.emoji || "🧩"}</span>
                      {!a.running && (
                        <span className="ml-auto text-label font-mono text-dim border border-line rounded px-1">
                          off
                        </span>
                      )}
                    </span>
                    <b className="font-mono text-ui-lg truncate w-full">{a.name}</b>
                    <span className="text-small text-dim leading-snug line-clamp-2">
                      {a.description || (a.keeper ? `${a.keeper}'s app` : "")}
                    </span>
                    <span
                      className={`mt-auto pt-1 font-mono text-label truncate w-full ${a.shared ? "text-acc" : "text-dim"}`}
                    >
                      {appReachLabel(a)}
                    </span>
                  </button>
                  <span className="absolute top-1.5 right-1.5">
                    <IconButton
                      press="none"
                      label={`${a.name}: manage`}
                      size="md"
                      icon={<Ellipsis size={17} />}
                      onClick={() => setMore(a.name)}
                    />
                  </span>
                </div>
              ))}
            </div>
          )}
        </>
      )}
    </AppsFrame>
  );
}
