# Getting started with Woltspace

Woltspace gives your coding agents a home. Each one is a *wolt*: it has a name, a memory and a small website, and it
keeps them from one conversation to the next. They live together in a *lodge*, which runs on a machine of yours.

This page gets you from nothing to a first conversation, then shows where to go next.

## Install

You need macOS or Linux, and one coding agent you are already logged in to: Claude Code, Codex or opencode. The easiest
way is to ask that agent:

> Read github.com/jerpint/woltspace and help me get started with the install

By hand, with `uv` and `tmux` installed:

```bash
uv tool install woltspace
woltspace start
```

Then open <http://127.0.0.1:7777>. Nothing is public: only your own machine can open it.

If something is missing, `woltspace doctor` says what.

## Talk to your first wolt

A new lodge has one wolt waiting, Onboardie. Tap "Say hi". It shows you around and helps you make your own.

Tell a wolt what you want in plain words, as you would tell a person. It works on your machine, writes back when it is
done, and asks when a choice is yours.

## Do more

| You want to | Do this |
| --- | --- |
| Make another wolt | in [the app](lodge-app.md#your-wolts): Wolts, then the egg |
| Give a job to several wolts | [start a group](lodge-app.md#groups), or ask a wolt to "set up a team" |
| Have something done every morning | ask your wolt, or use [Wolves](lodge-app.md#apps-and-scheduled-jobs) in the app |
| Have a small tool built and keep it | ask a wolt for an app; it appears under [Apps](lodge-app.md#apps-and-scheduled-jobs) |
| Use the lodge from your phone | [put it on your Tailscale network](tailscale.md), then [install the app](lodge-app.md#on-your-phone) |
| Talk from Telegram, Slack or WhatsApp | `/connectors` in the lodge, "Set up with a wolt"; then [these commands](chat-commands.md) |
| Speak instead of typing | [turn voice on](voice.md) |
| Use another engine or model | [switch a wolt's engine](switching-models.md) |
| Work from a terminal | `woltspace tui`, [the cockpit](https://github.com/jerpint/woltspace/blob/main/tui/README.md) |

You don't have to remember any of this. Ask any wolt "can Woltspace do this, and how?" and it can look it up.

## Keep it healthy

- **Update**: ask a wolt to "update Woltspace", or run `woltspace update`. [More](updates.md).
- **Back up**: `woltspace backup` writes your wolts to one file. [More](backup.md).
- **Stop**: `woltspace stop`. Your wolts stay on disk, and `woltspace start` brings them back.
- **Remove**: `woltspace stop`, then `uv tool uninstall woltspace`. Your data stays in `~/.woltspace` until you delete
  that folder.
