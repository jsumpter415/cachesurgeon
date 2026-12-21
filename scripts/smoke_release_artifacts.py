#!/usr/bin/env python3
"""Pre-publish installed-artifact smoke gate for CacheSurgeon wheel and sdist distributions.

Verifies outside the repository checkout in fresh isolated venvs with read-only site-packages:
1. Wheel and sdist package parity, sdist test inputs, and PyPI link integrity.
2. Clean pip installation + `pip check`.
3. CLI commands (`--help`, `start --help`, `sentinel audit --json`, `sentinel verify --json`,
   `demo`, `receipt`) using writable `CACHESURGEON_DATA_DIR` while `site-packages` is read-only.
4. Port-conflict startup failure suppresses the `listening on` banner and exits non-zero.
5. Gateway `/api/health` and all 5 dashboard static/HTML assets match the wheel bytes.
6. Playwright Chromium clicks `#simulate-btn` and confirms `0 -> 5` turns with zero page errors.
7. Real `openai` and `anthropic` SDK calls (non-streaming & streaming) against loopback mocks
   verify route, model, auth headers, `?beta=true` query preservation, and zero cloud leaks for
   `ollama:gpt-oss:20b`, bare `gpt-oss:20b`, and `qwen2.5-coder:32b`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from email.parser import Parser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

DASHBOARD_FILES: dict[str, str] = {
    "cachesurgeon/web/index.html": "/",
    "cachesurgeon/web/app.js": "/static/app.js",
    "cachesurgeon/web/styles.css": "/static/styles.css",
    "cachesurgeon/web/tokens.css": "/static/tokens.css",
    "cachesurgeon/web/logo.png": "/static/logo.png",
}

# These files live outside the runtime package and are only needed in the sdist.
SDIST_TEST_INPUTS = {
    "tests/fixtures/legacy_requests.sql",
    "tests/fixtures/stripe_checkout_completed.json",
    "site/index.html",
    "site/app.js",
    "site/styles.css",
    "site/tokens.css",
    "scripts/verify_release_version.py",
    ".github/workflows/publish.yml",
    ".github/workflows/ci.yml",
    ".dockerignore",
}


class MockRecorder:
    """Thread-safe loopback mock HTTP recorder for OpenAI, Anthropic, and Ollama upstreams."""

    def __init__(self, provider: str) -> None:
        self.provider = provider
        self.lock = threading.Lock()
        self.requests: list[dict[str, Any]] = []

    def clear(self) -> None:
        with self.lock:
            self.requests.clear()

    def snapshot(self) -> list[dict[str, Any]]:
        with self.lock:
            return list(self.requests)

    def record(self, entry: dict[str, Any]) -> None:
        with self.lock:
            self.requests.append(entry)


def _start_mock_server(provider: str) -> tuple[ThreadingHTTPServer, MockRecorder, int]:
    recorder = MockRecorder(provider)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw_body = self.rfile.read(length) if length > 0 else b"{}"
            body = json.loads(raw_body.decode("utf-8"))
            parsed = urllib.parse.urlsplit(self.path)
            lower_headers = {k.lower(): v for k, v in self.headers.items()}
            recorder.record(
                {
                    "method": "POST",
                    "path": parsed.path,
                    "query": parsed.query,
                    "headers": lower_headers,
                    "body": body,
                }
            )

            model = str(body.get("model") or "unknown")
            is_stream = bool(body.get("stream"))

            if parsed.path == "/v1/responses" and provider in ("openai", "ollama"):
                text = f"{provider} responses ok"
                part = {"type": "output_text", "text": text, "annotations": []}
                message = {"id": "msg_smoke", "type": "message", "role": "assistant",
                           "status": "completed", "content": [part]}
                response = {"id": "resp_smoke", "object": "response", "created_at": 1700000000,
                            "model": model, "status": "completed", "output": [message],
                            "usage": {"input_tokens": 100, "input_tokens_details": {"cached_tokens": 60},
                                      "output_tokens": 4, "total_tokens": 104}}
                if is_stream:
                    item = {"output_index": 0, "item_id": message["id"]}
                    content = {**item, "content_index": 0}
                    events = [
                        ("response.created", {"response": {**response, "status": "in_progress", "output": [], "usage": None}}),
                        ("response.output_item.added", {"output_index": 0, "item": {**message, "status": "in_progress", "content": []}}),
                        ("response.content_part.added", {**content, "part": {**part, "text": ""}}),
                        ("response.output_text.delta", {**content, "delta": text}),
                        ("response.output_text.done", {**content, "text": text}),
                        ("response.content_part.done", {**content, "part": part}),
                        ("response.output_item.done", {"output_index": 0, "item": message}),
                        ("response.completed", {"response": response}),
                    ]
                    frames = []
                    for seq, (name, fields) in enumerate(events):
                        event = {"type": name, "sequence_number": seq, **fields}
                        frames.append(f"event: {name}\ndata: {json.dumps(event)}\n\n")
                    self._send_bytes(200, "text/event-stream", "".join(frames).encode())
                else:
                    self._send_bytes(200, "application/json", json.dumps(response).encode())
                return

            if provider == "anthropic" and parsed.path == "/v1/messages/count_tokens":
                self._send_bytes(200, "application/json", b'{"input_tokens":42}')
                return

            if provider == "anthropic" and model == "smoke-rate-limited":
                self._send_bytes(429, "application/json", b'{"type":"error","error":{"type":"rate_limit_error","message":"retry later"}}',
                                 {"Retry-After": "7"})
                return

            if provider == "anthropic":
                if is_stream:
                    events = [
                        (
                            "message_start",
                            {
                                "type": "message_start",
                                "message": {
                                    "id": "msg_smoke_stream",
                                    "type": "message",
                                    "role": "assistant",
                                    "model": model,
                                    "content": [],
                                    "stop_reason": None,
                                    "stop_sequence": None,
                                    "usage": {
                                        "input_tokens": 120,
                                        "cache_read_input_tokens": 80,
                                        "output_tokens": 1,
                                    },
                                },
                            },
                        ),
                        ("ping", {"type": "ping"}),
                        (
                            "content_block_start",
                            {
                                "type": "content_block_start",
                                "index": 0,
                                "content_block": {"type": "text", "text": ""},
                            },
                        ),
                        (
                            "content_block_delta",
                            {
                                "type": "content_block_delta",
                                "index": 0,
                                "delta": {"type": "text_delta", "text": "anthropic stream ok"},
                            },
                        ),
                        ("content_block_stop", {"type": "content_block_stop", "index": 0}),
                        (
                            "message_delta",
                            {
                                "type": "message_delta",
                                "delta": {"stop_reason": "end_turn", "stop_sequence": None},
                                "usage": {"output_tokens": 4},
                            },
                        ),
                        ("message_stop", {"type": "message_stop"}),
                    ]
                    payload = "".join(
                        f"event: {ev}\ndata: {json.dumps(data)}\n\n" for ev, data in events
                    ).encode("utf-8")
                    self._send_bytes(200, "text/event-stream", payload)
                    return

                payload = json.dumps(
                    {
                        "id": "msg_smoke_json",
                        "type": "message",
                        "role": "assistant",
                        "model": model,
                        "content": [{"type": "text", "text": "anthropic json ok"}],
                        "stop_reason": "end_turn",
                        "stop_sequence": None,
                        "usage": {
                            "input_tokens": 120,
                            "cache_read_input_tokens": 80,
                            "output_tokens": 4,
                        },
                    }
                ).encode("utf-8")
                self._send_bytes(200, "application/json", payload)
                return

            if is_stream:
                chunks = [
                    {
                        "id": "chatcmpl_smoke_stream",
                        "object": "chat.completion.chunk",
                        "created": 1700000000,
                        "model": model,
                        "choices": [
                            {"index": 0, "delta": {"role": "assistant", "content": f"{provider} stream ok"}, "finish_reason": None}
                        ],
                    },
                    {
                        "id": "chatcmpl_smoke_stream",
                        "object": "chat.completion.chunk",
                        "created": 1700000000,
                        "model": model,
                        "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                        "usage": {
                            "prompt_tokens": 100,
                            "completion_tokens": 4,
                            "total_tokens": 104,
                            "prompt_tokens_details": {"cached_tokens": 60},
                        },
                    },
                ]
                sse = "".join(f"data: {json.dumps(c)}\n\n" for c in chunks) + "data: [DONE]\n\n"
                self._send_bytes(200, "text/event-stream", sse.encode("utf-8"))
                return

            payload = json.dumps(
                {
                    "id": f"chatcmpl_{provider}_json",
                    "object": "chat.completion",
                    "created": 1700000000,
                    "model": model,
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": f"{provider} json ok"},
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {
                        "prompt_tokens": 100,
                        "completion_tokens": 4,
                        "total_tokens": 104,
                        "prompt_tokens_details": {"cached_tokens": 60},
                    },
                }
            ).encode("utf-8")
            self._send_bytes(200, "application/json", payload)

        def _send_bytes(self, code: int, content_type: str, data: bytes, headers: dict[str, str] | None = None) -> None:
            self.send_response(code)
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, recorder, int(server.server_address[1])


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _verify_archive_parity(
    dist_dir: Path, expected_version: str | None = None
) -> tuple[Path, Path, str, dict[str, bytes]]:
    wheels = sorted(dist_dir.glob("*.whl"))
    sdists = sorted(dist_dir.glob("*.tar.gz"))
    if len(wheels) != 1 or len(sdists) != 1:
        raise RuntimeError(
            f"Expected exactly 1 wheel and 1 sdist in {dist_dir}, found wheels={wheels}, sdists={sdists}"
        )
    wheel_path, sdist_path = wheels[0], sdists[0]

    wheel_files: dict[str, bytes] = {}
    wheel_meta = ""
    with zipfile.ZipFile(wheel_path) as zf:
        for name in zf.namelist():
            if name.endswith("/"):
                continue
            if name.startswith("cachesurgeon/"):
                wheel_files[name] = zf.read(name)
            elif name.endswith(".dist-info/METADATA"):
                wheel_meta = zf.read(name).decode("utf-8")

    if not wheel_meta:
        raise RuntimeError("Missing .dist-info/METADATA in wheel")
    wheel_msg = Parser().parsestr(wheel_meta)
    wheel_version = str(wheel_msg["Version"] or "").strip()
    if not wheel_version:
        raise RuntimeError("Missing Version in wheel METADATA")
    if expected_version and wheel_version != expected_version:
        raise RuntimeError(
            f"Wheel version {wheel_version!r} does not match expected version {expected_version!r}"
        )

    sdist_files: dict[str, bytes] = {}
    sdist_pkg_info = ""
    missing_inputs = SDIST_TEST_INPUTS.copy()
    with tarfile.open(sdist_path, "r:gz") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                continue
            parts = member.name.split("/", 1)
            if len(parts) != 2:
                continue
            rel = parts[1]
            missing_inputs.discard(rel)
            if rel == "PKG-INFO":
                fobj = tf.extractfile(member)
                assert fobj is not None
                sdist_pkg_info = fobj.read().decode("utf-8")
            elif rel.startswith("cachesurgeon/"):
                fobj = tf.extractfile(member)
                assert fobj is not None
                sdist_files[rel] = fobj.read()

    if missing_inputs:
        raise RuntimeError(f"Missing test inputs in sdist: {sorted(missing_inputs)}")
    if not sdist_pkg_info:
        raise RuntimeError("Missing PKG-INFO in sdist")
    sdist_msg = Parser().parsestr(sdist_pkg_info)
    sdist_version = str(sdist_msg["Version"] or "").strip()
    if sdist_version != wheel_version:
        raise RuntimeError(f"Version mismatch: wheel={wheel_version} vs sdist={sdist_version}")

    if set(wheel_files.keys()) != set(sdist_files.keys()):
        only_whl = sorted(set(wheel_files) - set(sdist_files))
        only_sdist = sorted(set(sdist_files) - set(wheel_files))
        raise RuntimeError(f"Package file mismatch: only_wheel={only_whl}, only_sdist={only_sdist}")

    for rel, wbytes in wheel_files.items():
        if _sha256(wbytes) != _sha256(sdist_files[rel]):
            raise RuntimeError(f"SHA-256 mismatch between wheel and sdist for {rel}")

    for asset in DASHBOARD_FILES:
        if asset not in wheel_files:
            raise RuntimeError(f"Missing dashboard asset in distribution: {asset}")

    readme_body = wheel_msg.get_payload()
    if not isinstance(readme_body, str):
        readme_body = ""
    relative_links = re.findall(r"\]\((?!https?://|#|mailto:)([^)]+)\)", readme_body)
    if relative_links:
        raise RuntimeError(f"Found relative links in PyPI METADATA description: {relative_links}")
    expected_rollout_url = (
        f"https://github.com/jsumpter415/cachesurgeon/blob/v{wheel_version}/docs/team-rollout.md"
    )
    if expected_rollout_url not in readme_body:
        raise RuntimeError(
            f"Expected tagged rollout link {expected_rollout_url!r} in PyPI METADATA description"
        )

    print(
        f"[parity] OK version={wheel_version} files={len(wheel_files)} "
        f"dashboard_assets={len(DASHBOARD_FILES)} wheel={wheel_path.name} sdist={sdist_path.name}"
    )
    return wheel_path, sdist_path, wheel_version, wheel_files


def _clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env.pop("PYTHONHOME", None)
    env.pop("VIRTUAL_ENV", None)
    if extra:
        env.update(extra)
    return env


def _run(cmd: list[str], *, cwd: Path, env: dict[str, str], check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True, text=True)
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"Command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def _chmod_tree_write(root: Path, writable: bool) -> list[tuple[Path, int]]:
    changed: list[tuple[Path, int]] = []
    for dirpath, dirnames, filenames in os.walk(root):
        for name in filenames:
            p = Path(dirpath) / name
            if p.is_symlink():
                continue
            mode = p.stat().st_mode
            changed.append((p, mode))
            p.chmod((mode | 0o200) if writable else (mode & ~0o222))
        dp = Path(dirpath)
        dmode = dp.stat().st_mode
        changed.append((dp, dmode))
        dp.chmod((dmode | 0o200) if writable else (dmode & ~0o222))
    return changed


def _restore_modes(saved: list[tuple[Path, int]]) -> None:
    for p, mode in reversed(saved):
        try:
            p.chmod(mode)
        except OSError:
            pass


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_for_health(base_url: str, expected_version: str, timeout_s: float = 20.0) -> None:
    deadline = time.monotonic() + timeout_s
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"{base_url}/api/health", timeout=2.0) as resp:
                if resp.status == 200:
                    data = json.loads(resp.read().decode("utf-8"))
                    if data.get("version") != expected_version:
                        raise RuntimeError(f"Unexpected health version: {data}")
                    return
        except Exception as exc:
            last_err = exc
        time.sleep(0.2)
    raise RuntimeError(f"Gateway did not become healthy at {base_url}/api/health: {last_err}")


def _verify_browser_demo(base_url: str) -> None:
    from playwright.sync_api import sync_playwright

    page_errors: list[str] = []
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        try:
            page = browser.new_page(viewport={"width": 1440, "height": 900})
            page.on("pageerror", lambda err: page_errors.append(str(err)))
            page.goto(base_url, wait_until="networkidle")
            initial = page.locator("#kpi-requests").inner_text().strip()
            if not initial.startswith("0 turns"):
                raise RuntimeError(f"Expected initial #kpi-requests to start with '0 turns', got {initial!r}")

            with page.expect_response(
                lambda r: r.url.endswith("/api/demo/simulate") and r.request.method == "POST"
            ) as resp_info:
                page.click("#simulate-btn")
            if resp_info.value.status != 200:
                raise RuntimeError(f"/api/demo/simulate returned HTTP {resp_info.value.status}")

            page.wait_for_function(
                "() => (document.getElementById('kpi-requests')?.textContent?.trim() || '').startsWith('5 turns')",
                timeout=15_000,
            )
            row_count = page.locator("#requests-body tr").count()
            if row_count < 5:
                raise RuntimeError(f"Expected >= 5 rows in #requests-body after demo, got {row_count}")
            if page_errors:
                raise RuntimeError(f"Uncaught page errors during browser check: {page_errors}")
        finally:
            browser.close()


def _verify_provider_sdks(
    base_url: str,
    openai_rec: MockRecorder,
    anthropic_rec: MockRecorder,
    ollama_rec: MockRecorder,
) -> None:
    import anthropic
    import openai

    def clear_all() -> None:
        openai_rec.clear()
        anthropic_rec.clear()
        ollama_rec.clear()

    # 1. OpenAI Chat Completions (non-streaming + streaming)
    clear_all()
    oa = openai.OpenAI(
        base_url=f"{base_url}/v1",
        api_key="sk-openai-dummy",
        organization="org-smoke",
    )
    oa_json = oa.chat.completions.create(
        model="gpt-5.4-mini",
        messages=[{"role": "user", "content": "hello openai"}],
    )
    assert oa_json.choices[0].message.content == "openai json ok"

    stream_text = ""
    stream = oa.chat.completions.create(
        model="gpt-5.4-mini",
        messages=[{"role": "user", "content": "hello openai stream"}],
        stream=True,
    )
    for chunk in stream:
        if chunk.choices and chunk.choices[0].delta and chunk.choices[0].delta.content:
            stream_text += chunk.choices[0].delta.content
    assert stream_text == "openai stream ok"

    oa_reqs = openai_rec.snapshot()
    assert len(oa_reqs) == 2, f"Expected 2 OpenAI requests, got {len(oa_reqs)}"
    assert len(anthropic_rec.snapshot()) == 0
    assert len(ollama_rec.snapshot()) == 0
    for req in oa_reqs:
        assert req["path"] == "/v1/chat/completions"
        assert req["body"]["model"] == "gpt-5.4-mini"
        assert req["headers"].get("authorization") == "Bearer sk-openai-dummy"
        assert req["headers"].get("openai-organization") == "org-smoke"

    # 2. Anthropic Messages with ?beta=true query + headers (non-streaming + streaming)
    clear_all()
    ant = anthropic.Anthropic(
        base_url=base_url,
        api_key="sk-ant-dummy",
    )
    ant_json = ant.messages.create(
        model="claude-sonnet-4-6",
        max_tokens=32,
        messages=[{"role": "user", "content": "hello anthropic"}],
        extra_query={"beta": "true"},
        extra_headers={"anthropic-beta": "prompt-caching-2024-07-31"},
    )
    assert ant_json.content[0].text == "anthropic json ok"

    ant_stream_text = ""
    with ant.messages.stream(
        model="claude-sonnet-4-6",
        max_tokens=32,
        messages=[{"role": "user", "content": "hello anthropic stream"}],
        extra_query={"beta": "true"},
        extra_headers={"anthropic-beta": "prompt-caching-2024-07-31"},
    ) as s:
        for text in s.text_stream:
            ant_stream_text += text
    assert ant_stream_text == "anthropic stream ok"

    ant_reqs = anthropic_rec.snapshot()
    assert len(ant_reqs) == 2, f"Expected 2 Anthropic requests, got {len(ant_reqs)}"
    assert len(openai_rec.snapshot()) == 0
    assert len(ollama_rec.snapshot()) == 0
    expected_ant_auth = {k.lower(): v for k, v in ant.auth_headers.items()}
    assert expected_ant_auth, "Anthropic SDK produced no auth headers"
    for req in ant_reqs:
        assert req["path"] == "/v1/messages"
        assert req["query"] == "beta=true"
        assert req["body"]["model"] == "claude-sonnet-4-6"
        for auth_k, auth_v in expected_ant_auth.items():
            assert req["headers"].get(auth_k) == auth_v
        assert req["headers"].get("anthropic-version")
        assert req["headers"].get("anthropic-beta") == "prompt-caching-2024-07-31"

    # 3. Ollama routing boundaries against distinct OpenAI vs Ollama upstreams
    ol = openai.OpenAI(
        base_url=f"{base_url}/v1",
        api_key="ollama",
        default_headers={"x-api-key": "must-be-stripped"},
    )

    # 3a. Explicit ollama: prefix on an unrecognized model routes to Ollama with prefix stripped
    clear_all()
    res_prefixed = ol.chat.completions.create(
        model="ollama:smollm2:1.7b",
        messages=[{"role": "user", "content": "ping ollama:smollm2"}],
    )
    assert res_prefixed.choices[0].message.content == "ollama json ok"
    assert len(openai_rec.snapshot()) == 0
    assert len(anthropic_rec.snapshot()) == 0
    ol_prefixed_reqs = ollama_rec.snapshot()
    assert len(ol_prefixed_reqs) == 1
    assert ol_prefixed_reqs[0]["path"] == "/v1/chat/completions"
    assert ol_prefixed_reqs[0]["body"]["model"] == "smollm2:1.7b"
    assert "x-api-key" not in ol_prefixed_reqs[0]["headers"]

    # 3b. Bare unknown model & hosted-style provider/model stay on OpenAI upstream (not Ollama)
    clear_all()
    for cloud_model in ("smollm2:1.7b", "openai/gpt-oss-20b"):
        res_cloud = oa.chat.completions.create(
            model=cloud_model,
            messages=[{"role": "user", "content": f"ping {cloud_model}"}],
        )
        assert res_cloud.choices[0].message.content == "openai json ok"
    assert len(ollama_rec.snapshot()) == 0, (
        f"Cloud-scoped model leaked to Ollama mock: {ollama_rec.snapshot()}"
    )
    assert len(anthropic_rec.snapshot()) == 0
    oa_boundary_reqs = openai_rec.snapshot()
    assert [r["body"]["model"] for r in oa_boundary_reqs] == [
        "smollm2:1.7b",
        "openai/gpt-oss-20b",
    ]

    # 3c. Explicit ollama:gpt-oss:20b and local open-weight models route to Ollama, never OpenAI
    clear_all()
    for req_model in ("ollama:gpt-oss:20b", "gpt-oss:20b", "qwen2.5-coder:32b"):
        res = ol.chat.completions.create(
            model=req_model,
            messages=[{"role": "user", "content": f"ping {req_model}"}],
        )
        assert res.choices[0].message.content == "ollama json ok"

    assert len(openai_rec.snapshot()) == 0, (
        f"Local model leaked to OpenAI cloud mock: {openai_rec.snapshot()}"
    )
    assert len(anthropic_rec.snapshot()) == 0
    ol_reqs = ollama_rec.snapshot()
    assert len(ol_reqs) == 3, f"Expected 3 Ollama requests, got {len(ol_reqs)}"
    assert [r["body"]["model"] for r in ol_reqs] == [
        "gpt-oss:20b",
        "gpt-oss:20b",
        "qwen2.5-coder:32b",
    ]
    for req in ol_reqs:
        assert req["path"] == "/v1/chat/completions"
        assert req["query"] == ""
        assert "x-api-key" not in req["headers"]

    def metrics() -> dict[str, Any]:
        with urllib.request.urlopen(f"{base_url}/api/metrics", timeout=5) as resp:
            return json.load(resp)["summary"]

    before = metrics()
    clear_all()
    for client, model, upstream in ((oa, "gpt-5.4-mini", "openai"), (ol, "ollama:smollm2:1.7b", "ollama")):
        assert client.responses.create(model=model, input="hello").output_text == f"{upstream} responses ok"
        with client.responses.stream(model=model, input="hello stream") as stream:
            assert stream.get_final_response().output_text == f"{upstream} responses ok"
    for recorder in (openai_rec, ollama_rec):
        requests = recorder.snapshot()
        assert [r["path"] for r in requests] == ["/v1/responses"] * 2
        for req in requests:
            if recorder is ollama_rec:
                assert req["body"]["model"] == "smollm2:1.7b"
                assert "authorization" not in req["headers"] and "x-api-key" not in req["headers"]
            else:
                assert req["body"]["model"] == "gpt-5.4-mini"
    assert not anthropic_rec.snapshot()
    after = metrics()
    assert after["total_prompt_tokens"] - before["total_prompt_tokens"] == 400
    assert after["total_cached_tokens"] - before["total_cached_tokens"] == 240

    count = ant.messages.count_tokens(model="claude-sonnet-4-6", messages=[{"role": "user", "content": "count me"}])
    assert count.input_tokens == 42
    assert metrics()["total_requests"] == after["total_requests"]
    try:
        ant.with_options(max_retries=0).messages.create(model="smoke-rate-limited", max_tokens=10,
            messages=[{"role": "user", "content": "rate limit smoke"}], stream=True)
    except anthropic.RateLimitError as exc:
        assert exc.response.headers["retry-after"] == "7"
    else:
        raise AssertionError("Expected upstream streaming rate limit")


def _smoke_one_artifact(
    *,
    kind: str,
    artifact_path: Path,
    target_python: str,
    expected_version: str,
    wheel_files: dict[str, bytes],
    openai_port: int,
    anthropic_port: int,
    ollama_port: int,
    openai_rec: MockRecorder,
    anthropic_rec: MockRecorder,
    ollama_rec: MockRecorder,
) -> None:
    print(f"[{kind}] Installing {artifact_path.name} into isolated environment...")
    with tempfile.TemporaryDirectory(prefix=f"cs-smoke-{kind}-") as tmp_str:
        tmp = Path(tmp_str)
        venv_dir = tmp / "venv"
        scratch_dir = tmp / "scratch"
        home_dir = tmp / "home"
        default_home_dir = tmp / "default-home"
        cli_data_dir = tmp / "cli-data"
        gw_data_dir = tmp / "gw-data"
        for d in (scratch_dir, home_dir, default_home_dir, cli_data_dir, gw_data_dir):
            d.mkdir(parents=True, exist_ok=True)

        base_env = _clean_env({"HOME": str(home_dir), "XDG_DATA_HOME": str(home_dir / ".xdg")})
        _run([target_python, "-m", "venv", str(venv_dir)], cwd=scratch_dir, env=base_env)

        vbin = venv_dir / ("Scripts" if os.name == "nt" else "bin")
        vpy = str(vbin / ("python.exe" if os.name == "nt" else "python"))
        vcli = str(vbin / ("cachesurgeon.exe" if os.name == "nt" else "cachesurgeon"))

        _run([vpy, "-m", "pip", "install", "--no-input", "--upgrade", "pip"], cwd=scratch_dir, env=base_env)
        _run([vpy, "-m", "pip", "install", "--no-input", str(artifact_path)], cwd=scratch_dir, env=base_env)
        _run([vpy, "-m", "pip", "check"], cwd=scratch_dir, env=base_env)

        loc_proc = _run(
            [vpy, "-c", "import cachesurgeon, pathlib; print(pathlib.Path(cachesurgeon.__file__).resolve())"],
            cwd=scratch_dir,
            env=base_env,
        )
        installed_init = Path(loc_proc.stdout.strip())
        if venv_dir.resolve() not in installed_init.parents:
            raise RuntimeError(f"Expected cachesurgeon inside {venv_dir}, got {installed_init}")
        site_packages = installed_init.parent.parent

        saved_modes: list[tuple[Path, int]] = []
        gw_proc: subprocess.Popen[str] | None = None
        try:
            geteuid = getattr(os, "geteuid", None)
            is_root = bool(callable(geteuid) and geteuid() == 0)
            if os.name != "nt" and not is_root:
                saved_modes = _chmod_tree_write(site_packages, writable=False)

            cli_env = _clean_env(
                {
                    "HOME": str(home_dir),
                    "XDG_DATA_HOME": str(home_dir / ".xdg"),
                    "CACHESURGEON_DATA_DIR": str(cli_data_dir),
                }
            )
            _run([vcli, "--help"], cwd=scratch_dir, env=cli_env)
            _run([vcli, "start", "--help"], cwd=scratch_dir, env=cli_env)

            audit_proc = _run([vcli, "sentinel", "audit", "--json"], cwd=scratch_dir, env=cli_env)
            audit_json = json.loads(audit_proc.stdout)
            assert "status" in audit_json and "forensics" in audit_json

            verify_proc = _run([vcli, "sentinel", "verify", "--json"], cwd=scratch_dir, env=cli_env)
            verify_json = json.loads(verify_proc.stdout)
            assert verify_json["passed"] is True
            assert str(verify_json["receipt_token"]).startswith("CS-VERIFY-")

            _run([vcli, "demo"], cwd=scratch_dir, env=cli_env)
            receipt_file = scratch_dir / "receipt.html"
            _run([vcli, "receipt", "--out", str(receipt_file)], cwd=scratch_dir, env=cli_env)
            assert receipt_file.exists() and "CacheSurgeon" in receipt_file.read_text(encoding="utf-8")

            # Port-conflict negative test: must exit non-zero and must not emit "listening on"
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as held:
                held.bind(("127.0.0.1", 0))
                held.listen(1)
                held_port = held.getsockname()[1]
                conflict_proc = _run(
                    [vcli, "start", "--host", "127.0.0.1", "--port", str(held_port)],
                    cwd=scratch_dir,
                    env=cli_env,
                    check=False,
                )
            assert conflict_proc.returncode != 0
            assert "listening on" not in f"{conflict_proc.stdout}\n{conflict_proc.stderr}".lower()

            # Installed default storage check: read-only site-packages + fresh HOME + CACHESURGEON_DATA_DIR unset
            default_gw_port = _find_free_port()
            default_gw_env = _clean_env({"HOME": str(default_home_dir)})
            default_gw_env.pop("XDG_DATA_HOME", None)
            default_gw_env.pop("CACHESURGEON_DATA_DIR", None)
            default_proc = subprocess.Popen(
                [vcli, "start", "--host", "127.0.0.1", "--port", str(default_gw_port)],
                cwd=str(scratch_dir),
                env=default_gw_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                _wait_for_health(f"http://127.0.0.1:{default_gw_port}", expected_version=expected_version)
                expected_default_dir = default_home_dir / ".cachesurgeon" / "data"
                assert (expected_default_dir / "cachesurgeon.db").is_file(), (
                    f"Missing default ledger in {expected_default_dir}"
                )
                assert (expected_default_dir / "sentinel_node.key").is_file(), (
                    f"Missing default Sentinel key in {expected_default_dir}"
                )
                assert not (installed_init.parent / "data").exists(), (
                    "Fresh install must not create package-relative data/ directory"
                )
            finally:
                if default_proc.poll() is None:
                    default_proc.terminate()
                try:
                    def_stdout, def_stderr = default_proc.communicate(timeout=10)
                except subprocess.TimeoutExpired:
                    default_proc.kill()
                    def_stdout, def_stderr = default_proc.communicate(timeout=5)
            assert "listening on" in f"{def_stdout}\n{def_stderr}".lower()

            gw_port = _find_free_port()
            gw_env = _clean_env(
                {
                    "HOME": str(home_dir),
                    "XDG_DATA_HOME": str(home_dir / ".xdg"),
                    "CACHESURGEON_DATA_DIR": str(gw_data_dir),
                    "CACHESURGEON_OPENAI_UPSTREAM": f"http://127.0.0.1:{openai_port}/v1",
                    "CACHESURGEON_ANTHROPIC_UPSTREAM": f"http://127.0.0.1:{anthropic_port}",
                    "CACHESURGEON_OLLAMA_UPSTREAM": f"http://127.0.0.1:{ollama_port}/v1",
                }
            )
            gw_proc = subprocess.Popen(
                [vcli, "start", "--host", "127.0.0.1", "--port", str(gw_port)],
                cwd=str(scratch_dir),
                env=gw_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            base_url = f"http://127.0.0.1:{gw_port}"
            _wait_for_health(base_url, expected_version=expected_version)
            assert (gw_data_dir / "cachesurgeon.db").is_file()
            assert (gw_data_dir / "sentinel_node.key").is_file()

            for pkg_rel, route_path in DASHBOARD_FILES.items():
                with urllib.request.urlopen(f"{base_url}{route_path}", timeout=5.0) as resp:
                    assert resp.status == 200
                    served_bytes = resp.read()
                assert served_bytes == wheel_files[pkg_rel], f"Byte mismatch on {route_path}"

            _verify_browser_demo(base_url)
            _verify_provider_sdks(base_url, openai_rec, anthropic_rec, ollama_rec)

            gw_proc.terminate()
            stdout, stderr = gw_proc.communicate(timeout=10)
            gw_proc = None
            assert "listening on" in f"{stdout}\n{stderr}".lower()
            print(f"[{kind}] PASSED all installed-artifact smoke checks")
        finally:
            if gw_proc is not None and gw_proc.poll() is None:
                gw_proc.terminate()
                try:
                    gw_proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    gw_proc.kill()
                    gw_proc.communicate(timeout=5)
            if saved_modes:
                _restore_modes(saved_modes)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Smoke-test built CacheSurgeon wheel and sdist artifacts.")
    parser.add_argument("--dist-dir", type=Path, required=True, help="Directory containing built .whl and .tar.gz.")
    parser.add_argument("--python", default=sys.executable, help="Python executable used to create isolated venvs.")
    parser.add_argument("--expected-version", default="", help="Optional exact version expected in both artifacts.")
    args = parser.parse_args(argv)

    wheel_path, sdist_path, expected_version, wheel_files = _verify_archive_parity(
        args.dist_dir.resolve(),
        expected_version=args.expected_version.strip() or None,
    )

    oa_srv, oa_rec, oa_port = _start_mock_server("openai")
    ant_srv, ant_rec, ant_port = _start_mock_server("anthropic")
    ol_srv, ol_rec, ol_port = _start_mock_server("ollama")
    try:
        for kind, artifact in (("wheel", wheel_path), ("sdist", sdist_path)):
            _smoke_one_artifact(
                kind=kind,
                artifact_path=artifact,
                target_python=args.python,
                expected_version=expected_version,
                wheel_files=wheel_files,
                openai_port=oa_port,
                anthropic_port=ant_port,
                ollama_port=ol_port,
                openai_rec=oa_rec,
                anthropic_rec=ant_rec,
                ollama_rec=ol_rec,
            )
    finally:
        for srv in (oa_srv, ant_srv, ol_srv):
            srv.shutdown()
            srv.server_close()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
