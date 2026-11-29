"""Emit only fixed failure labels from the disposable host prerequisite check."""

import json
import sys

CHECKS = {
    "platform": "platform",
    "architecture": "architecture",
    "landlock": "landlock",
    "systemd": "systemd",
    "system-python": "system-python",
    "install-root-trust": "install-root",
    "libseccomp": "libseccomp",
    "account-service": "broker-account",
    "account-worker": "worker-account",
    "account-node": "node-account",
    "account-bridge": "bridge-account",
    "node-identity": "candidate-node-account",
    "node-admin-groups": "node-groups",
    "/var/lib/woltspace-secrets": "policy-path",
    "/var/lib/woltspace-private-folders": "folders-path",
    "/var/lib/woltspace-broker": "broker-path",
    "/run/woltspace-broker": "socket-path",
    "/run/woltspace-engine": "engine-path",
    "/opt/woltspace": "python-path",
}


def failed_checks():
    try:
        report = json.load(sys.stdin)
    except (ValueError, RecursionError):
        return {"unknown"}
    checks = report.get("checks") if isinstance(report, dict) else None
    if not isinstance(checks, list):
        return {"unknown"}
    failed = set()
    for check in checks:
        if isinstance(check, dict) and check.get("status") == "fail":
            name = check.get("name")
            failed.add(CHECKS.get(name, "unknown") if isinstance(name, str) else "unknown")
    return failed or {"unknown"}


if __name__ == "__main__":
    for phase in sorted(failed_checks()):
        print(f"::error::broker-smoke phase=host-check-{phase} line=1")
