"""The enrolled owner's desktop launcher for the folder sharing page.

Run from the enrolled human login. It reads the origin the running supervisor published root-owned from the host enrollment, refuses any other login,
and refuses outright without a private graphical session, before any code exists. It asks the broker for one
code (issued only while the reserved bridge is ready), shows it in a native dialog inside this process, and
opens the browser with the fixed loopback URL as its only argument. The code never reaches a URL, argument,
environment, standard stream, log, notification or the clipboard; the dialog closes on cancel or expiry."""
import os
import shutil
import subprocess
import sys
import time

from . import owner_startup

CODE_SECONDS = 5 * 60  # the broker's pairing lifetime; the dialog never outlives the code it shows
OPENERS = ("xdg-open",)


def _refuse(message: str) -> int:
    print(message, file=sys.stderr)  # fixed text only: never a code, path detail or exception
    return 1


def private_display(env) -> bool:
    """A graphical session of this login; without one there is no private place to show a code."""
    return bool(env.get("WAYLAND_DISPLAY") or env.get("DISPLAY"))


def open_browser(url: str, env) -> bool:
    """The fixed URL as the opener's only argument; the opener inherits this login's session, nothing else."""
    opener = next((path for path in (shutil.which(name, path="/usr/bin:/bin") for name in OPENERS) if path), None)
    if opener is None:
        return False
    try:
        subprocess.Popen([opener, url], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, close_fds=True, start_new_session=True)
    except OSError:
        return False
    return True


def dialog(code: str, url: str, deadline: float, opened: bool, tk=None) -> None:
    """A native window in this process: the code as plain, non-selectable text, gone at expiry or cancel."""
    if tk is None:
        import tkinter as tk
    root = tk.Tk()
    root.title("Folder sharing pairing")
    where = "The folder sharing page has opened." if opened else f"Open {url} in your browser."
    tk.Label(root, text=f"{where}\nEnter this one-time code there:").pack(padx=16, pady=(16, 4))
    shown = tk.Label(root, text=code, font=("TkFixedFont", 18))
    shown.pack(padx=16, pady=4)
    remaining = tk.Label(root)
    remaining.pack(padx=16, pady=4)
    tk.Button(root, text="Cancel", command=root.destroy).pack(padx=16, pady=(4, 16))
    root.protocol("WM_DELETE_WINDOW", root.destroy)

    def tick():
        left = int(deadline - time.monotonic())
        if left <= 0:
            root.destroy()  # the code has expired: nothing of it stays on screen
            return
        remaining.configure(text=f"Expires in {left // 60}:{left % 60:02d}")
        root.after(1000, tick)

    tick()
    root.mainloop()


def launch(env=None, *, origin=None, request=None, show=dialog, browse=open_browser, toolkit=None) -> int:
    env = dict(os.environ) if env is None else env
    try:  # published root-owned by the running supervisor from the host enrollment
        owner_uid, port = (origin or owner_startup.read_origin)()
    except (OSError, ValueError):
        return _refuse("Folder sharing is not running on this host.")
    if os.getuid() != owner_uid:
        return _refuse("Folder sharing pairing is only for the enrolled owner login.")
    if not private_display(env):
        return _refuse("Folder sharing pairing needs your desktop session; no code was requested.")
    try:
        if toolkit is None:
            import tkinter as toolkit  # noqa: F401  the private dialog must be possible before any code exists
    except ImportError:
        return _refuse("Folder sharing pairing needs a desktop dialog; no code was requested.")
    code = (request or owner_startup.request_code)()
    if code is None:
        return _refuse("Folder sharing pairing is unavailable right now.")
    deadline = time.monotonic() + CODE_SECONDS
    url = f"http://127.0.0.1:{port}/"
    try:
        show(code, url, deadline, browse(url, env), toolkit)
    except Exception:  # noqa: BLE001  a dialog that cannot open shows nothing, and says nothing more
        return _refuse("Folder sharing pairing could not show its dialog.")
    finally:
        code = None  # noqa: F841  drop this process's reference as soon as the dialog is gone
    return 0


if __name__ == "__main__":  # the installed desktop entry runs `python -I -m woltspace.owner_launcher`
    sys.exit(launch())
