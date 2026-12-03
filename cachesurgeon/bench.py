"""Paired Anthropic Messages benchmark over real streaming HTTP connections."""

from __future__ import annotations

import argparse
import json
import math
import os
import secrets
import socket
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from statistics import median

import httpx
import uvicorn

from cachesurgeon import __version__
from cachesurgeon.config import MODEL_PRICING, CacheSurgeonSettings, GuardrailPolicy, estimate_costs, resolve_model_key
from cachesurgeon.proxy.server import create_app


class BenchError(Exception):
    """Safe to display without revealing upstream content or credentials."""


def _origin(value: str) -> tuple[str, str]:
    url = httpx.URL(value)
    if url.userinfo or url.query or url.fragment or url.path != "/":
        raise BenchError("Expected an upstream origin without a path, credentials, query or fragment.")
    if url in (httpx.URL("https://api.anthropic.com"), httpx.URL("https://api.anthropic.com/")):
        return "https://api.anthropic.com", "live Anthropic"
    if url.host in {"127.0.0.1", "::1", "localhost"} and url.scheme in {"http", "https"}:
        return str(url).rstrip("/"), "loopback fixture"
    raise BenchError("Only the official Anthropic HTTPS origin or a loopback fixture is supported.")


@contextmanager
def _gateway(upstream: str, directory: str, key: str) -> Iterator[str]:
    settings = CacheSurgeonSettings(
        data_dir=Path(directory), anthropic_upstream=upstream,
        openai_upstream="http://127.0.0.1:1", ollama_upstream="http://127.0.0.1:1",
        admin_token=secrets.token_hex(24), proxy_api_keys=[key], cors_origins=[],
        license_key="", webhook_secret="", vendor_private_key_b64="", resend_api_key="",
        policy=GuardrailPolicy(cascade_mode="off", failover_on_refusal=False,
                               circuit_breaker_enabled=False, ttl_warmer_enabled=False),
    )
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        server = uvicorn.Server(uvicorn.Config(create_app(settings), log_config=None, access_log=False,
                                              timeout_graceful_shutdown=2))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 10
            while not server.started:
                if not thread.is_alive() or time.monotonic() >= deadline:
                    raise BenchError("The disposable gateway could not start.")
                time.sleep(0.01)
            yield f"http://127.0.0.1:{listener.getsockname()[1]}"
        finally:
            server.should_exit = True
            thread.join(12)
            if thread.is_alive():
                raise BenchError("The disposable gateway did not shut down in time.")


def _payload(model: str, namespace: str, turn: int, workload: str) -> tuple[dict, str]:
    def bin_code(index: int) -> str:
        return f"B{(index * 137 + 41) % 997:03d}"

    catalog = "\n".join(f"Inventory record {i:04d} | assigned shelf {bin_code(i)}." for i in range(600))
    timestamp = f"\nGenerated at 2026-01-01T12:03:{turn:02d}Z" if workload == "timestamp" else ""
    system = f"Catalog {namespace}{timestamp}\nReturn only the assigned shelf code for the requested record.\n{catalog}"
    index = (turn * 71 + 17) % 600
    return {
        "model": model, "stream": True, "max_tokens": 32,
        "system": [{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}],
        "messages": [{"role": "user", "content": f"Which shelf holds inventory record {index:04d}?"}],
    }, bin_code(index)


def _events(response: httpx.Response) -> Iterator[dict]:
    data = []
    for line in response.iter_lines():
        if line.startswith("data:"):
            data.append(line[5:].lstrip(" "))
        elif not line and data:
            yield json.loads("\n".join(data))
            data.clear()
    if data:
        raise BenchError("Incomplete SSE frame.")


def _sample(client: httpx.Client, origin: str, headers: dict, payload: dict, expected: str) -> dict:
    start = time.perf_counter()
    first_text = None
    answer = []
    usage = {}
    served = stop = None
    finished = False
    with client.stream("POST", origin + "/v1/messages", headers=headers, json=payload) as response:
        if response.status_code != 200:
            raise BenchError(f"HTTP {response.status_code}.")
        for event in _events(response):
            kind = event["type"]
            if kind == "message_start":
                served = event["message"]["model"]
                usage.update(event["message"]["usage"])
            elif kind == "content_block_delta" and event["delta"].get("type") == "text_delta":
                fragment = event["delta"]["text"]
                if fragment:
                    if first_text is None:
                        first_text = (time.perf_counter() - start) * 1000
                    answer.append(fragment)
            elif kind == "message_delta":
                stop = event["delta"].get("stop_reason")
                if "output_tokens" not in event.get("usage", {}):
                    raise BenchError("Missing final output usage.")
                usage.update(event["usage"])
            elif kind == "error":
                raise BenchError("Provider returned a stream error.")
            elif kind == "message_stop":
                finished = True
                break

    if not finished or stop != "end_turn" or first_text is None or "".join(answer).strip() != expected:
        raise BenchError("The stream did not complete the lookup with the expected answer.")
    if resolve_model_key(served) != resolve_model_key(payload["model"]):
        raise BenchError("Provider returned a different model family.")
    fields = ("input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens", "output_tokens")
    if any(type(usage.get(field)) is not int or usage[field] < 0 for field in fields):
        raise BenchError("Missing or invalid provider token usage.")
    uncached, read, write, output = (usage[k] for k in fields)
    # Both arms explicitly request the native five-minute cache TTL.
    _, cost, _ = estimate_costs(served, uncached + read + write, read, output, cache_creation_5m_tokens=write)
    return dict(model=served, first_text_ms=round(first_text, 2), estimated_usd=cost,
                input_tokens=uncached, read_tokens=read, write_tokens=write, output_tokens=output)


def _summary(samples: list[dict]) -> dict:
    return dict(completed=len(samples), usd_per_task=sum(s["estimated_usd"] for s in samples) / len(samples),
                median_first_text_ms=median(s["first_text_ms"] for s in samples),
                read_tokens=sum(s["read_tokens"] for s in samples), write_tokens=sum(s["write_tokens"] for s in samples))


def _card(report: dict) -> str:
    rows = [f"CacheSurgeon {__version__} | {report['source']} | {report['model']}",
            f"Catalog lookup ({report['workload']}) | {report['pairs']} pairs including cold start",
            "Route | Correct | Estimated USD/task | Median first text | Cache read/write tokens",
            "--- | ---: | ---: | ---: | ---:"]
    for arm, stats in report["routes"].items():
        rows.append(f"{arm} | {stats['completed']}/{report['pairs']} | ${stats['usd_per_task']:.6f} | "
                    f"{stats['median_first_text_ms']:.1f} ms | {stats['read_tokens']}/{stats['write_tokens']}")
    rows.append(f"Gateway cost change vs direct: {report['cost_change_pct']:+.2f}% | {report['verdict']}")
    rows.append("USD estimated from provider token counts and bundled list prices. Native caching enabled on both routes.")
    return "\n".join(rows)


def main(args: argparse.Namespace) -> int:
    try:
        if not 2 <= args.pairs <= 30:
            raise BenchError("Choose between 2 and 30 pairs.")
        limit = args.max_cost_increase_pct
        if limit is not None and (not math.isfinite(limit) or limit < 0):
            raise BenchError("Cost increase threshold must be finite and nonnegative.")
        if args.model not in MODEL_PRICING or not args.model.startswith("claude-"):
            raise BenchError("Choose an Anthropic model with an exact bundled price.")
        upstream, source = _origin(os.environ.get("CACHESURGEON_ANTHROPIC_UPSTREAM", "https://api.anthropic.com"))
        api_key = "dummy-loopback" if source == "loopback fixture" else os.environ.get("ANTHROPIC_API_KEY", "").strip()
        if not api_key:
            raise BenchError("Set ANTHROPIC_API_KEY to run the benchmark.")
        key = secrets.token_hex(24)
        headers = {"x-api-key": api_key, "anthropic-version": "2023-06-01"}
        run_id = secrets.token_hex(8)
        samples = {"direct": [], "gateway": []}
        with (
            tempfile.TemporaryDirectory(prefix="cachesurgeon-bench-") as directory,
            _gateway(upstream, directory, key) as gateway,
            httpx.Client(timeout=60, trust_env=False) as client,
        ):
            for turn in range(args.pairs):
                order = ("direct", "gateway") if turn % 2 == 0 else ("gateway", "direct")
                for arm in order:
                    local = arm == "gateway"
                    namespace = run_id + (" West" if local else " East")
                    payload, expected = _payload(args.model, namespace, turn, args.workload)
                    auth = {**headers, "x-cachesurgeon-key": key} if local else headers
                    try:
                        sample = _sample(client, gateway if local else upstream, auth, payload, expected)
                    except BenchError as exc:
                        raise BenchError(f"Pair {turn + 1}, {arm}: {exc}") from exc
                    samples[arm].append(sample)
        if len({s["model"] for series in samples.values() for s in series}) != 1:
            raise BenchError("Serving model changed between measurements.")
        routes = {arm: _summary(series) for arm, series in samples.items()}
        baseline = routes["direct"]["usd_per_task"]
        if not baseline:
            raise BenchError("Direct cost is zero; percentage comparison is undefined.")
        change = (routes["gateway"]["usd_per_task"] / baseline - 1) * 100
        failed = limit is not None and change > limit + 1e-9
        report = dict(version=__version__, model=samples["direct"][0]["model"], source=source, workload=args.workload,
                      pairs=args.pairs, routes=routes, samples=samples, cost_change_pct=change,
                      max_cost_increase_pct=limit, verdict="over threshold" if failed else "complete")
        print(json.dumps(report, indent=2) if args.json else _card(report))
        return 2 if failed else 0
    except (BenchError, httpx.HTTPError, httpx.InvalidURL, OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        message = str(exc) if isinstance(exc, BenchError) else "Transport, local storage, or stream format error."
        print(f"Benchmark incomplete: {message}", file=sys.stderr)
        return 1
