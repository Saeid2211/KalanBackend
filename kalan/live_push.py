"""Mirror each newly signed pool snapshot to the repository during a scan.

The Android client can fetch public/pool.json and public/pool.sig from raw GitHub
before the final GitHub Pages deployment completes.
"""
import argparse
import fcntl
import json
import os
import subprocess
import sys
import time
from pathlib import Path

from . import config, signing


def git(args, check=False):
    result = subprocess.run(["git", *args], capture_output=True, text=True)
    if check and result.returncode != 0:
        detail = (result.stderr or result.stdout or "git command failed").strip()
        raise RuntimeError(detail)
    return result


def valid_snapshot(cfg):
    body_path = Path(cfg["public_dir"]) / "pool.json"
    sig_path = Path(cfg["public_dir"]) / "pool.sig"
    if not body_path.is_file() or not sig_path.is_file():
        return None
    body = body_path.read_bytes()
    signature = sig_path.read_text(encoding="utf-8").strip()
    key_path = Path(cfg["data_dir"]) / "keys" / "private.pem"
    private_key = signing.load_private(str(key_path))
    if not signing.verify(signing.public_b64(private_key), body, signature):
        raise RuntimeError("refusing to publish: pool signature does not match pool.json")
    document = json.loads(body.decode("utf-8"))
    if int(document.get("seq", 0)) <= 0 or not document.get("servers"):
        raise RuntimeError("refusing to publish an empty or invalid pool snapshot")
    return int(document["seq"])


def commit_latest(cfg):
    os.makedirs(cfg["data_dir"], exist_ok=True)
    lock_path = Path(cfg["data_dir"]) / "pool-publish.lock"
    with open(lock_path, "a+b") as lock_file:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
        try:
            sequence = valid_snapshot(cfg)
            if sequence is None:
                return None
            git(["add", "-f", "--", "public/pool.json", "public/pool.sig"], check=True)
            diff = git(["diff", "--cached", "--quiet", "--", "public/pool.json", "public/pool.sig"])
            if diff.returncode == 0:
                return sequence
            if diff.returncode != 1:
                raise RuntimeError("could not inspect staged pool changes")
            git(["-c", "user.name=github-actions[bot]",
                 "-c", "user.email=41898282+github-actions[bot]@users.noreply.github.com",
                 "commit", "-m", "Publish live KALAN pool seq %d" % sequence], check=True)
            return sequence
        finally:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


def push(branch, attempts=3):
    for number in range(attempts):
        result = git(["push", "origin", "HEAD:refs/heads/" + branch])
        if result.returncode == 0:
            return True
        message = (result.stderr or result.stdout or "push failed").strip()
        print("live mirror push attempt %d/%d failed: %s" % (number + 1, attempts, message), flush=True)
        if number + 1 < attempts:
            time.sleep(2 ** number)
    return False


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--watch", action="store_true")
    mode.add_argument("--once", action="store_true")
    parser.add_argument("--interval", type=float, default=3.0)
    parser.add_argument("--branch", default=os.environ.get("GITHUB_REF_NAME", "main"))
    args = parser.parse_args()

    if not args.branch or any(ch.isspace() for ch in args.branch) or args.branch.startswith("-"):
        parser.error("invalid branch name")
    cfg = config.load("config.json")

    if args.once:
        sequence = commit_latest(cfg)
        if sequence is None:
            print("no signed pool is ready; nothing to mirror", flush=True)
        # Always push once: this also retries a commit made by the watcher if its push failed.
        if not push(args.branch):
            return 2
        if sequence is not None:
            print("live pool mirrored: seq=%d" % sequence, flush=True)
        return 0

    interval = max(2.0, args.interval)
    last_push_failed = False
    last_sequence = None
    print("watching signed pool files; branch=%s interval=%.1fs" % (args.branch, interval), flush=True)
    while True:
        try:
            sequence = commit_latest(cfg)
            changed = sequence is not None and sequence != last_sequence
            if changed:
                last_sequence = sequence
                print("new signed pool snapshot detected: seq=%d" % sequence, flush=True)
                last_push_failed = True
            if last_push_failed:
                if push(args.branch):
                    print("live pool pushed successfully: seq=%s" % last_sequence, flush=True)
                    last_push_failed = False
        except Exception as exc:
            print("live mirror watcher error: %s" % exc, file=sys.stderr, flush=True)
            # Keep the scan alive. The final --once step will retry and report failure.
        time.sleep(interval)


if __name__ == "__main__":
    raise SystemExit(main())