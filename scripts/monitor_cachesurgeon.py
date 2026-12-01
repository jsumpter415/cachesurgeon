#!/usr/bin/env python3
"""CacheSurgeon Launch & Account Monitoring Agent CLI.

Checks live health, GitHub repo metrics, PyPI status, and all active Reddit
threads, compares against the previous snapshot in `data/monitor_state.json`,
and prints a concise delta report.
"""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

ROOT = Path(__file__).resolve().parent.parent
STATE_FILE = ROOT / "data" / "monitor_state.json"

REDDIT_THREADS: dict[str, str] = {
    "r/mcp": "https://www.reddit.com/r/mcp/comments/1ya2gfu/opensourced_an_inflight_mcptoolcall_firewall/",
    "r/LLMDevs": "https://www.reddit.com/r/LLMDevs/comments/1ya2hht/why_codingagent_kv_prefix_caches_silently/",
    "r/SideProject": "https://www.reddit.com/r/SideProject/comments/1ya2x1y/i_built_cachesurgeon_an_opensource_proxy_that/",
    "r/cursor": "https://www.reddit.com/r/cursor/comments/1ya2rg7/built_an_opensource_local_proxy_that_heals_broken/",
}

HEADERS = {"User-Agent": "CacheSurgeonMonitor/0.1 (https://cachesurgeon.com)"}


def check_endpoints(client: httpx.Client) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, url in {
        "site": "https://cachesurgeon.com/",
        "api_health": "https://api.cachesurgeon.com/api/health",
        "pypi": "https://pypi.org/pypi/cachesurgeon/json",
    }.items():
        try:
            r = client.get(url, timeout=10.0)
            entry: dict[str, Any] = {"status": r.status_code}
            if name == "pypi" and r.status_code == 200:
                entry["version"] = r.json().get("info", {}).get("version")
            out[name] = entry
        except Exception as exc:
            out[name] = {"status": "error", "error": str(exc)}
    return out


def check_github() -> dict[str, Any]:
    try:
        raw = subprocess.check_output(
            [
                "gh",
                "api",
                "repos/jsumpter415/cachesurgeon",
                "--jq",
                "{stars: .stargazers_count, forks: .forks_count, watchers: .subscribers_count, open_issues: .open_issues_count}",
            ],
            text=True,
            timeout=10,
        )
        return json.loads(raw)
    except Exception as exc:
        return {"error": str(exc)}


def check_reddit(client: httpx.Client) -> dict[str, Any]:
    results: dict[str, Any] = {}
    for sub, url in REDDIT_THREADS.items():
        json_url = url.rstrip("/") + ".json"
        try:
            r = client.get(json_url, timeout=10.0)
            if r.status_code != 200:
                results[sub] = {"http_status": r.status_code}
                continue
            payload = r.json()
            post = payload[0]["data"]["children"][0]["data"]
            results[sub] = {
                "score": post.get("score", 0),
                "upvote_ratio": post.get("upvote_ratio", 0.0),
                "num_comments": post.get("num_comments", 0),
                "removed_by_category": post.get("removed_by_category"),
            }
        except Exception as exc:
            results[sub] = {"error": str(exc)}
    return results


def load_previous() -> dict[str, Any]:
    if not STATE_FILE.exists():
        return {}
    try:
        return json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}


def format_delta(curr: int | None, prev: int | None) -> str:
    if curr is None or prev is None:
        return ""
    diff = curr - prev
    if diff == 0:
        return ""
    sign = "+" if diff > 0 else ""
    return f" ({sign}{diff})"


def main() -> int:
    prev = load_previous()
    now = datetime.now(timezone.utc).isoformat()

    with httpx.Client(headers=HEADERS, follow_redirects=True) as client:
        snapshot = {
            "checked_at": now,
            "endpoints": check_endpoints(client),
            "github": check_github(),
            "reddit": check_reddit(client),
        }

    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(json.dumps(snapshot, indent=2), encoding="utf-8")

    print(f"=== CacheSurgeon Monitor Snapshot ({now}) ===")
    ep = snapshot["endpoints"]
    print(
        f"Health: site={ep['site'].get('status')} | "
        f"api={ep['api_health'].get('status')} | "
        f"pypi={ep['pypi'].get('status')} (v{ep['pypi'].get('version', '?')})"
    )

    gh = snapshot["github"]
    p_gh = prev.get("github", {})
    if "error" not in gh:
        print(
            f"GitHub: stars={gh['stars']}{format_delta(gh['stars'], p_gh.get('stars'))} | "
            f"forks={gh['forks']}{format_delta(gh['forks'], p_gh.get('forks'))} | "
            f"issues={gh['open_issues']}{format_delta(gh['open_issues'], p_gh.get('open_issues'))}"
        )
    else:
        print(f"GitHub: error ({gh['error']})")

    print("Reddit:")
    p_red = prev.get("reddit", {})
    for sub, info in snapshot["reddit"].items():
        if "score" in info:
            prev_sub = p_red.get(sub, {})
            rem = f" [removed={info['removed_by_category']}]" if info.get("removed_by_category") else " [live]"
            print(
                f"  - {sub}: score={info['score']}{format_delta(info['score'], prev_sub.get('score'))} | "
                f"comments={info['num_comments']}{format_delta(info['num_comments'], prev_sub.get('num_comments'))} | "
                f"ratio={info['upvote_ratio']}{rem}"
            )
        else:
            print(f"  - {sub}: {info}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
