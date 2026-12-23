#!/usr/bin/env python3
"""
Cryptojacker Smacker — Responder (Step 2)

Acts on findings from detector.py, on THIS machine only. Every action is
reversible and DRY-RUN by default: it prints what it *would* do and changes
nothing until you pass --apply.

Pipeline for a flagged process:
    1. kill       -- stop the running miner process (SIGTERM, then SIGKILL)
    2. quarantine -- move its binary into a quarantine folder with a manifest,
                     so it can be restored
    3. delete     -- (optional, --delete) permanently remove the quarantined
                     binary, only AFTER it was quarantined ("delete if safe")

Usage:
    python3 responder.py findings.json                 # dry-run, show plan
    python3 responder.py findings.json --apply          # kill + quarantine
    python3 responder.py findings.json --apply --delete # also delete after quarantine
    python3 responder.py --pid 1234 --apply             # act on one PID directly
    python3 responder.py --restore <quarantine_id>      # undo a quarantine

Safety rules:
    - Only acts on HIGH-severity findings unless --include-medium is given.
    - Never deletes a binary that wasn't quarantined first.
    - Refuses to touch obvious system paths (/System, /usr/bin, /bin, /sbin).
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import shutil
import signal
import sys
import time
from pathlib import Path

QUARANTINE_DIR = Path.home() / ".cryptojacker-smacker" / "quarantine"
PROTECTED_PREFIXES = ("/System/", "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/")


def _log(dry: bool, msg: str) -> None:
    print(("[dry-run] would " if dry else "[apply] ") + msg)


def _proc_exe(pid: int) -> str | None:
    """Best-effort path to a process's executable (macOS: `ps -o comm=`)."""
    import subprocess
    out = subprocess.run(["ps", "-p", str(pid), "-o", "comm="],
                         capture_output=True, text=True, check=False)
    path = out.stdout.strip()
    return path or None


def _is_protected(path: str) -> bool:
    return any(path.startswith(p) for p in PROTECTED_PREFIXES)


# ---------------------------------------------------------------------------
# Actions
# ---------------------------------------------------------------------------

def kill_process(pid: int, dry: bool) -> bool:
    if not _pid_alive(pid):
        print(f"  pid {pid} is not running; nothing to kill.")
        return True
    _log(dry, f"send SIGTERM to pid {pid}")
    if dry:
        return True
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return True
    except PermissionError:
        print(f"  ! no permission to kill pid {pid} (try sudo).")
        return False
    # give it a moment, then force if needed
    for _ in range(10):
        time.sleep(0.2)
        if not _pid_alive(pid):
            return True
    _log(dry, f"send SIGKILL to pid {pid}")
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    return not _pid_alive(pid)


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def quarantine_binary(path: str, dry: bool) -> str | None:
    """Move a binary into quarantine; return a quarantine id, or None."""
    src = Path(path)
    if not src.exists():
        print(f"  binary {path} not found on disk; skipping quarantine.")
        return None
    if _is_protected(str(src.resolve())):
        print(f"  ! {path} is in a protected system location; refusing to touch it.")
        return None

    qid = _dt.datetime.now().strftime("%Y%m%d-%H%M%S-") + src.name
    dest_dir = QUARANTINE_DIR / qid
    _log(dry, f"move {path} -> {dest_dir}/ (quarantine)")
    if dry:
        return qid

    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / src.name
    shutil.move(str(src), str(dest))
    # make it non-executable so it can't run from quarantine
    try:
        dest.chmod(0o600)
    except OSError:
        pass
    manifest = {
        "quarantined_at": _dt.datetime.now().isoformat(timespec="seconds"),
        "original_path": str(src),
        "stored_as": str(dest),
    }
    (dest_dir / "manifest.json").write_text(json.dumps(manifest, indent=2))
    print(f"  quarantined as {qid}")
    return qid


def delete_quarantined(qid: str, dry: bool) -> bool:
    """Permanently delete a quarantined item (only quarantined items)."""
    qdir = QUARANTINE_DIR / qid
    if not qdir.exists():
        print(f"  quarantine id {qid} not found; refusing to delete anything.")
        return False
    _log(dry, f"permanently delete quarantined item {qid}")
    if dry:
        return True
    shutil.rmtree(qdir)
    print(f"  deleted {qid}")
    return True


def restore(qid: str, dry: bool) -> bool:
    qdir = QUARANTINE_DIR / qid
    manifest_path = qdir / "manifest.json"
    if not manifest_path.exists():
        print(f"  no manifest for {qid}; cannot restore.")
        return False
    manifest = json.loads(manifest_path.read_text())
    original = Path(manifest["original_path"])
    stored = Path(manifest["stored_as"])
    _log(dry, f"restore {stored} -> {original}")
    if dry:
        return True
    original.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(stored), str(original))
    shutil.rmtree(qdir, ignore_errors=True)
    print(f"  restored {original}")
    return True


# ---------------------------------------------------------------------------
# Driver
# ---------------------------------------------------------------------------

def load_targets(args) -> list[dict]:
    """Return a list of {pid, path, summary} to act on."""
    targets: list[dict] = []
    if args.pid:
        targets.append({"pid": args.pid, "path": _proc_exe(args.pid),
                        "summary": f"pid {args.pid}"})
        return targets
    if not args.findings:
        return targets
    data = json.loads(Path(args.findings).read_text())
    for f in data.get("findings", []):
        if f["severity"] == "high" or (args.include_medium and f["severity"] == "medium"):
            pid = f.get("pid")
            path = None
            if f.get("kind") == "process":
                path = f.get("detail", {}).get("command", "").split()[0] or None
            if pid and not path:
                path = _proc_exe(pid)
            targets.append({"pid": pid, "path": path, "summary": f["summary"]})
    return targets


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Respond to cryptojacking findings (reversible).")
    ap.add_argument("findings", nargs="?", help="findings.json from detector.py")
    ap.add_argument("--pid", type=int, help="act on a single PID instead of a findings file")
    ap.add_argument("--apply", action="store_true", help="actually make changes (default: dry-run)")
    ap.add_argument("--delete", action="store_true", help="delete after quarantine (delete-if-safe)")
    ap.add_argument("--include-medium", action="store_true", help="also act on medium-severity findings")
    ap.add_argument("--restore", metavar="QID", help="restore a quarantined item and exit")
    args = ap.parse_args(argv)

    dry = not args.apply

    if args.restore:
        return 0 if restore(args.restore, dry) else 1

    targets = load_targets(args)
    if not targets:
        print("No targets to act on. (Pass a findings.json with high-severity hits, or --pid.)")
        return 0

    if dry:
        print("DRY-RUN: nothing will change. Re-run with --apply to act.\n")

    for t in targets:
        print(f"Target: {t['summary']}")
        if t.get("pid"):
            kill_process(t["pid"], dry)
        qid = None
        if t.get("path"):
            qid = quarantine_binary(t["path"], dry)
        else:
            print("  no binary path known; killed only (nothing to quarantine).")
        if args.delete and qid:
            delete_quarantined(qid, dry)
        elif args.delete and not qid:
            print("  --delete skipped: nothing was quarantined (never delete un-quarantined files).")
        print()

    if dry:
        print("End of dry-run. Add --apply to perform these actions.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
