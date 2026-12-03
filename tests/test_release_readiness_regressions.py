"""Regression tests for release readiness: version gate, legacy continuity, SQLite failures, Ollama boundaries, query forwarding, CLI startup, and PyPI links."""

from __future__ import annotations

import io
import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tarfile
import threading
import tomllib
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from cachesurgeon import __version__
from cachesurgeon.config import (
    LOCAL_FREE_PRICE,
    CacheSurgeonSettings,
    detect_legacy_data_dir,
    lookup_model_price,
    resolve_default_data_dir,
)
from cachesurgeon.engine.cascade_router import CascadeRouter
from cachesurgeon.proxy.server import CacheSurgeonRuntime, create_app
from cachesurgeon.sentinel.verifier import SentinelVerifier, verify_sentinel_receipt
from cachesurgeon.storage.ledger import TelemetryLedger

REPO_ROOT = Path(__file__).resolve().parent.parent


def _is_posix_root() -> bool:
    geteuid = getattr(os, "geteuid", None)
    return bool(callable(geteuid) and geteuid() == 0)


_SUPPORTS_POSIX_DIR_PERMS = os.name != "nt" and not _is_posix_root()


def test_candidate_version_is_0_3_0_and_matches_pyproject() -> None:
    pyproject_ver = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    assert __version__ == "0.3.0"
    assert pyproject_ver == __version__


def _build_synthetic_dist(
    dist_dir: Path,
    *,
    wheel_ver: str = "0.3.0",
    wheel_init_ver: str | None = None,
    sdist_ver: str = "0.3.0",
    sdist_pkg_ver: str | None = None,
    sdist_init_ver: str | None = None,
) -> None:
    dist_dir.mkdir(parents=True, exist_ok=True)
    w_init = wheel_init_ver or wheel_ver
    s_pkg = sdist_pkg_ver or sdist_ver
    s_init = sdist_init_ver or sdist_ver

    whl_path = dist_dir / f"cachesurgeon-{wheel_ver}-py3-none-any.whl"
    with zipfile.ZipFile(whl_path, "w") as zf:
        zf.writestr("cachesurgeon/__init__.py", f'__version__ = "{w_init}"\n')
        zf.writestr(
            f"cachesurgeon-{wheel_ver}.dist-info/METADATA",
            f"Metadata-Version: 2.1\nName: cachesurgeon\nVersion: {wheel_ver}\n\nBody\n",
        )

    sdist_path = dist_dir / f"cachesurgeon-{sdist_ver}.tar.gz"
    prefix = f"cachesurgeon-{sdist_ver}"
    entries = {
        f"{prefix}/PKG-INFO": f"Metadata-Version: 2.1\nName: cachesurgeon\nVersion: {s_pkg}\n".encode("utf-8"),
        f"{prefix}/pyproject.toml": f'[project]\nname = "cachesurgeon"\nversion = "{sdist_ver}"\n'.encode("utf-8"),
        f"{prefix}/cachesurgeon/__init__.py": f'__version__ = "{s_init}"\n'.encode("utf-8"),
    }
    with tarfile.open(sdist_path, "w:gz") as tf:
        for arcname, content in entries.items():
            info = tarfile.TarInfo(name=arcname)
            info.size = len(content)
            tf.addfile(info, io.BytesIO(content))


def test_verify_release_version_gate_matrix(tmp_path: Path) -> None:
    gate_script = REPO_ROOT / "scripts" / "verify_release_version.py"
    good_dist = tmp_path / "good_dist"
    _build_synthetic_dist(good_dist, wheel_ver="0.3.0", sdist_ver="0.3.0")

    class PyPIHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            body = json.dumps({"releases": {"0.1.0": [{}], "0.1.1": [{}], "0.2.0": [{}]}}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), PyPIHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    pypi_url = f"http://127.0.0.1:{srv.server_address[1]}/pypi/cachesurgeon/json"
    try:
        def run_gate(*extra_args: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [sys.executable, str(gate_script), *extra_args],
                capture_output=True,
                text=True,
                timeout=15,
            )

        # Matching release tag + unpublished PyPI check passes
        gh_out = tmp_path / "gh_output.txt"
        ok_rel = run_gate(
            "--dist-dir",
            str(good_dist),
            "--project-root",
            str(REPO_ROOT),
            "--event-name",
            "release",
            "--release-tag",
            "v0.3.0",
            "--check-pypi",
            "--pypi-json-url",
            pypi_url,
            "--github-output",
            str(gh_out),
        )
        assert ok_rel.returncode == 0, ok_rel.stderr
        assert "expected_version=0.3.0" in gh_out.read_text(encoding="utf-8")

        # Matching workflow_dispatch with explicit expected_version passes
        ok_manual = run_gate(
            "--dist-dir",
            str(good_dist),
            "--project-root",
            str(REPO_ROOT),
            "--event-name",
            "workflow_dispatch",
            "--expected-version",
            "0.3.0",
            "--check-pypi",
            "--pypi-json-url",
            pypi_url,
        )
        assert ok_manual.returncode == 0, ok_manual.stderr

        # Missing manual expected_version fails
        missing_manual = run_gate(
            "--dist-dir",
            str(good_dist),
            "--event-name",
            "workflow_dispatch",
            "--expected-version",
            "",
        )
        assert missing_manual.returncode != 0

        # Mismatching release tag fails
        bad_tag = run_gate(
            "--dist-dir",
            str(good_dist),
            "--event-name",
            "release",
            "--release-tag",
            "v0.2.0",
        )
        assert bad_tag.returncode != 0

        # Mismatching manual expected_version fails
        bad_manual = run_gate(
            "--dist-dir",
            str(good_dist),
            "--event-name",
            "workflow_dispatch",
            "--expected-version",
            "0.2.0",
        )
        assert bad_manual.returncode != 0

        # Manual dispatch on mismatched tag ref fails
        bad_ref = run_gate(
            "--dist-dir",
            str(good_dist),
            "--event-name",
            "workflow_dispatch",
            "--expected-version",
            "0.3.0",
            "--git-ref",
            "refs/tags/v0.2.0",
        )
        assert bad_ref.returncode != 0

        # Already-published 0.2.0 fails --check-pypi even if local dist matches 0.2.0
        pub_dist = tmp_path / "pub_dist"
        _build_synthetic_dist(pub_dist, wheel_ver="0.2.0", sdist_ver="0.2.0")
        already_pub = run_gate(
            "--dist-dir",
            str(pub_dist),
            "--event-name",
            "release",
            "--release-tag",
            "v0.2.0",
            "--check-pypi",
            "--pypi-json-url",
            pypi_url,
        )
        assert already_pub.returncode != 0
        assert "already published" in already_pub.stderr.lower()

        # Wheel vs sdist metadata disagreement fails
        mismatch_dist = tmp_path / "mismatch_dist"
        _build_synthetic_dist(mismatch_dist, wheel_ver="0.3.0", sdist_ver="0.3.0", sdist_init_ver="0.2.0")
        bad_artifact = run_gate(
            "--dist-dir",
            str(mismatch_dist),
            "--event-name",
            "release",
            "--release-tag",
            "v0.3.0",
        )
        assert bad_artifact.returncode != 0
    finally:
        srv.shutdown()
        srv.server_close()


def test_anthropic_messages_preserves_beta_query_and_headers_json_and_stream(tmp_path: Path) -> None:
    seen: list[tuple[str, dict[str, str], dict]] = []

    async def mock_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        seen.append((str(request.url), {k.lower(): v for k, v in request.headers.items()}, body))
        if body.get("stream"):
            sse = (
                'event: message_start\n'
                'data: {"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"claude-sonnet-4-6","usage":{"input_tokens":100,"cache_read_input_tokens":80,"output_tokens":1}}}\n\n'
                'event: content_block_delta\n'
                'data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"ok"}}\n\n'
                'event: message_delta\n'
                'data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":5}}\n\n'
                'event: message_stop\n'
                'data: {"type":"message_stop"}\n\n'
            )
            return httpx.Response(200, text=sse, headers={"content-type": "text/event-stream"})
        return httpx.Response(
            200,
            json={
                "id": "msg_json",
                "type": "message",
                "role": "assistant",
                "content": [{"type": "text", "text": "ok"}],
                "usage": {"input_tokens": 100, "cache_read_input_tokens": 80, "output_tokens": 5},
            },
        )

    settings = CacheSurgeonSettings(
        data_dir=tmp_path / "data",
        anthropic_upstream="https://api.anthropic.com",
    )
    app = create_app(settings=settings)
    with TestClient(app) as client:
        app.state.runtime._client = httpx.AsyncClient(transport=httpx.MockTransport(mock_handler))

        req_headers = {
            "x-api-key": "sk-ant-dummy-123",
            "anthropic-version": "2023-06-01",
            "anthropic-beta": "prompt-caching-2024-07-31",
        }
        r_json = client.post(
            "/v1/messages?beta=true",
            headers=req_headers,
            json={
                "model": "claude-sonnet-4-6",
                "max_tokens": 64,
                "messages": [{"role": "user", "content": "hi"}],
            },
        )
        assert r_json.status_code == 200

        r_sse = client.post(
            "/v1/messages?beta=true",
            headers=req_headers,
            json={
                "model": "claude-sonnet-4-6",
                "max_tokens": 64,
                "stream": True,
                "messages": [{"role": "user", "content": "hi stream"}],
            },
        )
        assert r_sse.status_code == 200
        assert "message_stop" in r_sse.text

    assert len(seen) == 2
    for url, headers, _ in seen:
        assert url == "https://api.anthropic.com/v1/messages?beta=true"
        assert headers.get("x-api-key") == "sk-ant-dummy-123"
        assert headers.get("anthropic-version") == "2023-06-01"
        assert headers.get("anthropic-beta") == "prompt-caching-2024-07-31"


@pytest.mark.parametrize(
    "requested_model,expected_target",
    [
        ("ollama:gpt-oss:20b", "gpt-oss:20b"),
        ("Ollama:gpt-oss:20b", "gpt-oss:20b"),
        ("local:gpt-oss:20b", "gpt-oss:20b"),
        ("ollama:smollm2:1.7b", "smollm2:1.7b"),
        ("gpt-oss:20b", "gpt-oss:20b"),
        ("gpt-oss:120b", "gpt-oss:120b"),
        ("gemma4:e4b", "gemma4:e4b"),
        ("qwen2.5-coder:32b", "qwen2.5-coder:32b"),
        ("llama3.3:70b", "llama3.3:70b"),
        ("deepseek-r1:14b", "deepseek-r1:14b"),
        ("mistral-small:24b", "mistral-small:24b"),
    ],
)
def test_local_models_route_to_ollama_never_cloud_and_strip_api_key(
    tmp_path: Path, requested_model: str, expected_target: str
) -> None:
    decision = CascadeRouter().decide(
        payload={"model": requested_model, "messages": [{"role": "user", "content": "hi"}]},
        incoming_provider="openai",
    )
    assert decision.target_provider == "ollama"
    assert decision.target_model == expected_target
    assert lookup_model_price(requested_model) == LOCAL_FREE_PRICE

    seen: list[tuple[str, dict[str, str], dict]] = []

    async def mock_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        seen.append((str(request.url), {k.lower(): v for k, v in request.headers.items()}, body))
        return httpx.Response(
            200,
            json={
                "id": "ollama-ok",
                "choices": [{"message": {"role": "assistant", "content": "local ok"}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 2},
            },
        )

    settings = CacheSurgeonSettings(
        data_dir=tmp_path / "data",
        openai_upstream="https://api.openai.com/v1",
        ollama_upstream="http://127.0.0.1:11434/v1",
    )
    app = create_app(settings=settings)
    with TestClient(app) as client:
        app.state.runtime._client = httpx.AsyncClient(transport=httpx.MockTransport(mock_handler))
        resp = client.post(
            "/v1/chat/completions?beta=true",
            headers={"Authorization": "Bearer ollama", "x-api-key": "should-not-forward"},
            json={"model": requested_model, "messages": [{"role": "user", "content": "ping"}]},
        )
        assert resp.status_code == 200
        assert resp.headers["X-CacheSurgeon-Route"] == f"ollama:{expected_target}"

    assert len(seen) == 1
    url, headers, body = seen[0]
    assert url == "http://127.0.0.1:11434/v1/chat/completions"
    assert "api.openai.com" not in url
    assert "beta=true" not in url
    assert "x-api-key" not in headers
    assert body["model"] == expected_target


def test_ollama_routing_boundaries_against_distinct_upstreams(tmp_path: Path) -> None:
    seen: list[tuple[str, str]] = []

    async def mock_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        seen.append((str(request.url), str(body.get("model"))))
        return httpx.Response(
            200,
            json={
                "id": "boundary-ok",
                "choices": [{"message": {"role": "assistant", "content": "ok"}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 2},
            },
        )

    settings = CacheSurgeonSettings(
        data_dir=tmp_path / "data",
        openai_upstream="http://127.0.0.1:19001/v1",
        ollama_upstream="http://127.0.0.1:19002/v1",
    )
    app = create_app(settings=settings)
    with TestClient(app) as client:
        app.state.runtime._client = httpx.AsyncClient(transport=httpx.MockTransport(mock_handler))
        cases = [
            ("ollama:smollm2:1.7b", "http://127.0.0.1:19002/v1/chat/completions", "smollm2:1.7b"),
            ("smollm2:1.7b", "http://127.0.0.1:19001/v1/chat/completions", "smollm2:1.7b"),
            ("openai/gpt-oss-20b", "http://127.0.0.1:19001/v1/chat/completions", "openai/gpt-oss-20b"),
            ("ollama:gpt-oss:20b", "http://127.0.0.1:19002/v1/chat/completions", "gpt-oss:20b"),
            ("gpt-oss:20b", "http://127.0.0.1:19002/v1/chat/completions", "gpt-oss:20b"),
            ("qwen2.5-coder:32b", "http://127.0.0.1:19002/v1/chat/completions", "qwen2.5-coder:32b"),
        ]
        for req_model, _, _ in cases:
            resp = client.post(
                "/v1/chat/completions",
                json={"model": req_model, "messages": [{"role": "user", "content": "ping"}]},
            )
            assert resp.status_code == 200

    assert seen == [(expected_url, expected_model) for _, expected_url, expected_model in cases]


@pytest.mark.parametrize(
    "cloud_model,incoming_provider,expected_provider",
    [
        ("gpt-5.4-mini", "openai", "openai"),
        ("gpt-6-luna", "openai", "openai"),
        ("gpt-4.1", "openai", "openai"),
        ("o3", "openai", "openai"),
        ("claude-sonnet-4-6", "anthropic", "anthropic"),
        ("gemini-2.5-pro", "openai", "openai"),
        ("smollm2:1.7b", "openai", "openai"),
        ("openai/gpt-oss-20b", "openai", "openai"),
    ],
)
def test_cloud_models_still_route_to_cloud_upstreams(
    cloud_model: str, incoming_provider: str, expected_provider: str
) -> None:
    decision = CascadeRouter().decide(
        payload={"model": cloud_model, "messages": [{"role": "user", "content": "hi"}]},
        incoming_provider=incoming_provider,
    )
    assert decision.target_provider == expected_provider
    assert decision.target_model == cloud_model
    assert lookup_model_price(cloud_model) != LOCAL_FREE_PRICE


def test_resolve_default_data_dir_precedence_and_legacy_preservation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pkg_root = tmp_path / "site-packages-pkg"
    pkg_root.mkdir()
    home_dir = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home_dir))
    monkeypatch.setenv("USERPROFILE", str(home_dir))
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    monkeypatch.delenv("CACHESURGEON_DATA_DIR", raising=False)

    # 1. Fresh install without legacy package ledger uses ~/.cachesurgeon/data even when pkg_root is read-only
    if _SUPPORTS_POSIX_DIR_PERMS:
        pkg_root.chmod(0o555)
    try:
        assert detect_legacy_data_dir(package_root=pkg_root) is None
        assert resolve_default_data_dir(package_root=pkg_root) == (
            home_dir / ".cachesurgeon" / "data"
        ).resolve()

        # 2. XDG_DATA_HOME is respected when CACHESURGEON_DATA_DIR is unset and no legacy ledger exists
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
        assert resolve_default_data_dir(package_root=pkg_root) == (
            tmp_path / "xdg" / "cachesurgeon"
        ).resolve()
    finally:
        if _SUPPORTS_POSIX_DIR_PERMS:
            pkg_root.chmod(0o755)

    # 3. Existing writable package-relative ledger is preserved on upgrade
    legacy_dir = pkg_root / "data"
    legacy_dir.mkdir()
    db_file = legacy_dir / "cachesurgeon.db"
    db_file.write_bytes(b"sqlite")
    assert detect_legacy_data_dir(package_root=pkg_root) == legacy_dir.resolve()
    assert resolve_default_data_dir(package_root=pkg_root) == legacy_dir.resolve()

    # 4. Read-only legacy state STILL resolves to legacy_dir (never silently falls back to fresh dir)
    db_file.chmod(0o444)
    if _SUPPORTS_POSIX_DIR_PERMS:
        legacy_dir.chmod(0o555)
    try:
        assert detect_legacy_data_dir(package_root=pkg_root) == legacy_dir.resolve()
        assert resolve_default_data_dir(package_root=pkg_root) == legacy_dir.resolve()
    finally:
        if _SUPPORTS_POSIX_DIR_PERMS:
            legacy_dir.chmod(0o755)
        db_file.chmod(0o644)

    # 5. CACHESURGEON_DATA_DIR overrides everything
    override = tmp_path / "custom-data"
    monkeypatch.setenv("CACHESURGEON_DATA_DIR", str(override))
    assert resolve_default_data_dir(package_root=pkg_root) == override.resolve()


@pytest.mark.skipif(
    not _SUPPORTS_POSIX_DIR_PERMS,
    reason="Requires POSIX directory read-only permissions",
)
def test_legacy_ledger_and_sentinel_identity_continuity_and_recovery(tmp_path: Path) -> None:
    isolated_site = tmp_path / "isolated_site"
    isolated_site.mkdir()
    shutil.copytree(
        REPO_ROOT / "cachesurgeon",
        isolated_site / "cachesurgeon",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
    )

    legacy_dir = isolated_site / "data"
    ledger = TelemetryLedger(legacy_dir / "cachesurgeon.db")
    ledger.record_request(
        {
            "session_id": "legacy-sess-001",
            "seat_id": "legacy-alice",
            "repo": "acme/legacy-core",
            "provider": "openai",
            "original_model": "gpt-4.1",
            "target_model": "gpt-4.1",
            "route_reason": "primary_upstream",
            "prompt_tokens": 1000,
            "cached_tokens": 800,
            "completion_tokens": 50,
            "raw_cost_usd": 12.0,
            "actual_cost_usd": 2.25,
            "saved_usd": 9.75,
        }
    )
    ledger.upsert_tool_pin(
        tool_name="legacy_mcp_search",
        canonical_hash="abc123legacyhash",
        description_snapshot="Search legacy internal docs",
        schema_snapshot='{"type":"object"}',
    )
    verifier = SentinelVerifier(ledger=ledger, data_dir=legacy_dir)
    known_pub_key = verifier.public_key_b64

    fresh_home = tmp_path / "fresh_home"
    fresh_home.mkdir()

    def iso_env(extra: dict[str, str] | None = None) -> dict[str, str]:
        env = os.environ.copy()
        env["PYTHONPATH"] = str(isolated_site)
        env["HOME"] = str(fresh_home)
        env["USERPROFILE"] = str(fresh_home)
        env.pop("XDG_DATA_HOME", None)
        env.pop("CACHESURGEON_DATA_DIR", None)
        if extra:
            env.update(extra)
        return env

    # 1. Writable legacy storage is preserved directly
    writable_audit = subprocess.run(
        [sys.executable, "-m", "cachesurgeon.cli", "sentinel", "audit", "--json"],
        cwd=str(tmp_path),
        env=iso_env(),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert writable_audit.returncode == 0, writable_audit.stderr
    writable_payload = json.loads(writable_audit.stdout)
    assert writable_payload["status"]["node_public_key"] == known_pub_key
    assert any(p["tool_name"] == "legacy_mcp_search" for p in writable_payload["pins"])
    assert any(
        s["seat_id"] == "legacy-alice" for s in writable_payload["forensics"]["attribution"]["by_seat"]
    )
    assert not (fresh_home / ".cachesurgeon").exists()

    # 2. Read-only legacy storage must refuse to start an empty replacement ledger or new Sentinel key
    for item in legacy_dir.iterdir():
        item.chmod(0o444)
    legacy_dir.chmod(0o555)
    try:
        ro_audit = subprocess.run(
            [sys.executable, "-m", "cachesurgeon.cli", "sentinel", "audit", "--json"],
            cwd=str(tmp_path),
            env=iso_env(),
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert ro_audit.returncode != 0
        assert not (fresh_home / ".cachesurgeon").exists()
        assert str(legacy_dir) in ro_audit.stderr
        assert "cachesurgeon.db" in ro_audit.stderr
        assert "sentinel_node.key" in ro_audit.stderr
        assert "CACHESURGEON_DATA_DIR" in ro_audit.stderr
        assert "--data-dir" in ro_audit.stderr

        ro_start = subprocess.run(
            [sys.executable, "-m", "cachesurgeon.cli", "start", "--host", "127.0.0.1", "--port", "0"],
            cwd=str(tmp_path),
            env=iso_env(),
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert ro_start.returncode != 0
        assert "listening on" not in f"{ro_start.stdout}\n{ro_start.stderr}".lower()
        assert not (fresh_home / ".cachesurgeon").exists()
        assert str(legacy_dir) in ro_start.stderr
        assert "sentinel_node.key" in ro_start.stderr

        # 3. Supported recovery path: copy ledger + Sentinel key together into writable directory
        recovery_dir = tmp_path / "writable_recovery"
        recovery_dir.mkdir()
        for f in legacy_dir.iterdir():
            dest = recovery_dir / f.name
            shutil.copy2(f, dest)
            dest.chmod(0o600)
    finally:
        legacy_dir.chmod(0o755)
        for item in legacy_dir.iterdir():
            item.chmod(0o644)

    rec_audit = subprocess.run(
        [sys.executable, "-m", "cachesurgeon.cli", "sentinel", "audit", "--json"],
        cwd=str(tmp_path),
        env=iso_env({"CACHESURGEON_DATA_DIR": str(recovery_dir)}),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert rec_audit.returncode == 0, rec_audit.stderr
    rec_audit_json = json.loads(rec_audit.stdout)
    assert rec_audit_json["status"]["node_public_key"] == known_pub_key
    assert any(p["tool_name"] == "legacy_mcp_search" for p in rec_audit_json["pins"])
    assert any(
        s["seat_id"] == "legacy-alice" for s in rec_audit_json["forensics"]["attribution"]["by_seat"]
    )

    rec_verify = subprocess.run(
        [
            sys.executable,
            "-m",
            "cachesurgeon.cli",
            "sentinel",
            "verify",
            "--data-dir",
            str(recovery_dir),
            "--json",
        ],
        cwd=str(tmp_path),
        env=iso_env(),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert rec_verify.returncode == 0, rec_verify.stderr
    rec_verify_json = json.loads(rec_verify.stdout)
    assert rec_verify_json["passed"] is True
    ok, _ = verify_sentinel_receipt(rec_verify_json["receipt_token"], known_pub_key)
    assert ok is True


def _cli_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{REPO_ROOT}{os.pathsep}{existing_pp}" if existing_pp else str(REPO_ROOT)
    if extra:
        env.update(extra)
    return env


def test_cli_start_suppresses_listening_banner_when_port_occupied(tmp_path: Path) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    held_port = sock.getsockname()[1]
    try:
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "cachesurgeon.cli",
                "start",
                "--host",
                "127.0.0.1",
                "--port",
                str(held_port),
                "--data-dir",
                str(tmp_path / "gw-data"),
            ],
            capture_output=True,
            text=True,
            timeout=15,
            env=_cli_env(),
        )
    finally:
        sock.close()

    combined = f"{proc.stdout}\n{proc.stderr}"
    assert proc.returncode != 0
    assert "listening on" not in combined.lower()


@pytest.mark.skipif(
    not _SUPPORTS_POSIX_DIR_PERMS,
    reason="Requires POSIX directory read-only permissions",
)
def test_cli_start_reports_storage_error_without_listening_banner(tmp_path: Path) -> None:
    ro_parent = tmp_path / "ro-parent"
    ro_parent.mkdir()
    ro_parent.chmod(0o555)
    try:
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "cachesurgeon.cli",
                "start",
                "--host",
                "127.0.0.1",
                "--port",
                "0",
                "--data-dir",
                str(ro_parent / "blocked-data"),
            ],
            capture_output=True,
            text=True,
            timeout=15,
            env=_cli_env(),
        )
    finally:
        ro_parent.chmod(0o755)

    combined = f"{proc.stdout}\n{proc.stderr}"
    assert proc.returncode != 0
    assert "listening on" not in combined.lower()
    assert "Traceback" not in combined
    assert "CACHESURGEON_DATA_DIR" in proc.stderr


def test_cli_sqlite_unusable_database_paths_fail_cleanly_without_banner(tmp_path: Path) -> None:
    # 1. --data-dir points to a regular file instead of a directory
    file_as_dir = tmp_path / "data_file"
    file_as_dir.write_text("not a directory", encoding="utf-8")

    # 2. cachesurgeon.db is a directory instead of a file
    db_is_dir = tmp_path / "db_is_dir"
    db_is_dir.mkdir()
    (db_is_dir / "cachesurgeon.db").mkdir()

    # 3. cachesurgeon.db contains corrupt non-SQLite bytes
    corrupt_db_dir = tmp_path / "corrupt_db"
    corrupt_db_dir.mkdir()
    (corrupt_db_dir / "cachesurgeon.db").write_bytes(b"not-a-valid-sqlite-file-header-0000")

    for target_dir in (file_as_dir, db_is_dir, corrupt_db_dir):
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "cachesurgeon.cli",
                "start",
                "--host",
                "127.0.0.1",
                "--port",
                "0",
                "--data-dir",
                str(target_dir),
            ],
            capture_output=True,
            text=True,
            timeout=15,
            env=_cli_env(),
        )
        combined = f"{proc.stdout}\n{proc.stderr}"
        assert proc.returncode != 0
        assert "listening on" not in combined.lower()
        assert "Traceback" not in combined
        assert "CACHESURGEON_DATA_DIR" in proc.stderr
        assert "--data-dir" in proc.stderr


def test_readme_links_resolve_externally_for_pypi() -> None:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    relative_links = re.findall(r"\]\((?!https?://|#|mailto:)([^)]+)\)", readme)
    assert relative_links == []
    assert f"https://github.com/jsumpter415/cachesurgeon/blob/v{__version__}/docs/team-rollout.md" in readme
    assert "OLLAMA_BASE_URL" not in readme


def test_ledger_and_runtime_initialize_when_geteuid_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delattr(os, "geteuid", raising=False)
    assert not hasattr(os, "geteuid")

    data_dir = tmp_path / "win-sim-data"
    settings = CacheSurgeonSettings(data_dir=data_dir)
    runtime = CacheSurgeonRuntime(settings)
    runtime.ledger.record_request(
        {
            "session_id": "win-sim-1",
            "provider": "openai",
            "original_model": "gpt-4.1",
            "target_model": "gpt-4.1",
            "route_reason": "primary_upstream",
            "prompt_tokens": 100,
            "cached_tokens": 80,
            "completion_tokens": 10,
            "raw_cost_usd": 0.01,
            "actual_cost_usd": 0.002,
            "saved_usd": 0.008,
        }
    )
    assert runtime.ledger.summary()["total_requests"] == 1
    assert (data_dir / "cachesurgeon.db").is_file()
    assert (data_dir / "sentinel_node.key").is_file()

    app = create_app(settings=settings)
    with TestClient(app) as client:
        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.json()["version"] == __version__

    # Read-only DB and corrupt DB failures still raise actionable errors without os.geteuid
    if not _is_posix_root():
        ro_dir = tmp_path / "ro-db-dir"
        ro_dir.mkdir()
        ro_db = ro_dir / "cachesurgeon.db"
        ro_db.write_bytes(b"SQLite format 3\x00")
        ro_db.chmod(0o444)
        try:
            with pytest.raises(PermissionError):
                TelemetryLedger(ro_db)
        finally:
            ro_db.chmod(0o644)

    corrupt_dir = tmp_path / "corrupt-db-dir"
    corrupt_dir.mkdir()
    (corrupt_dir / "cachesurgeon.db").write_bytes(b"not-a-valid-sqlite-file-header-0000")
    with pytest.raises(sqlite3.DatabaseError):
        TelemetryLedger(corrupt_dir / "cachesurgeon.db")

    # Verify pytest collection and CLI execution succeed when os.geteuid does not exist at startup
    collect_proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import os, sys, pytest; "
                "os.geteuid = None; delattr(os, 'geteuid'); "
                "raise SystemExit(pytest.main(['--collect-only', '-q', sys.argv[1]]))"
            ),
            str(Path(__file__).resolve()),
        ],
        cwd=str(REPO_ROOT),
        env=_cli_env(),
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert collect_proc.returncode == 0, f"{collect_proc.stdout}\n{collect_proc.stderr}"

    cli_dir = tmp_path / "win-cli-data"
    cli_proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import os, sys; "
                "os.geteuid = None; delattr(os, 'geteuid'); "
                "from cachesurgeon.cli import main; "
                "raise SystemExit(main(['sentinel', 'audit', '--data-dir', sys.argv[1], '--json']))"
            ),
            str(cli_dir),
        ],
        cwd=str(REPO_ROOT),
        env=_cli_env(),
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert cli_proc.returncode == 0, f"{cli_proc.stdout}\n{cli_proc.stderr}"
    audit_payload = json.loads(cli_proc.stdout)
    assert "status" in audit_payload


def test_publish_workflow_uses_consistent_workspace_relative_dist_dir(tmp_path: Path) -> None:
    workflow_text = (REPO_ROOT / ".github" / "workflows" / "publish.yml").read_text(encoding="utf-8")

    # Extract jobs.publish block cleanly without requiring PyYAML
    publish_match = re.search(r"^  publish:\n(?P<body>(?:    .*\n|\s*\n)*)", workflow_text, re.MULTILINE)
    assert publish_match is not None, "Missing jobs.publish in publish.yml"
    publish_block = publish_match.group("body")

    needs_match = re.search(r"^    needs:\s*\[(?P<needs>[^\]]+)\]", publish_block, re.MULTILINE)
    assert needs_match is not None
    needs_list = [item.strip() for item in needs_match.group("needs").split(",")]
    assert "build" in needs_list
    assert "smoke-test" in needs_list

    # Split publish steps in execution order
    steps_section = publish_block.split("    steps:\n", 1)[1]
    raw_steps = re.split(r"^      -\s+", steps_section, flags=re.MULTILINE)
    steps = [s for s in raw_steps if s.strip()]

    download_idx = next(i for i, s in enumerate(steps) if "actions/download-artifact@v4" in s)
    gate_idx = next(i for i, s in enumerate(steps) if "python scripts/verify_release_version.py" in s)
    upload_idx = next(i for i, s in enumerate(steps) if "pypa/gh-action-pypi-publish@release/v1" in s)
    assert download_idx < gate_idx < upload_idx

    dl_path_m = re.search(r"^\s*path:\s*(\S+)", steps[download_idx], re.MULTILINE)
    gate_dir_m = re.search(r"--dist-dir\s+(\S+)", steps[gate_idx])
    pkg_dir_m = re.search(r"^\s*packages-dir:\s*(\S+)", steps[upload_idx], re.MULTILINE)
    assert dl_path_m and gate_dir_m and pkg_dir_m

    download_path = dl_path_m.group(1).strip("\"'")
    gate_dist_dir = gate_dir_m.group(1).strip("\"'")
    upload_packages_dir = pkg_dir_m.group(1).strip("\"'")

    assert download_path == gate_dist_dir == upload_packages_dir == "dist"
    assert not download_path.startswith("/")
    assert ".." not in Path(download_path).parts
    assert "--check-pypi" in steps[gate_idx]

    # Simulate container WORKDIR (/github/workspace) visibility for download -> gate -> packages-dir
    sim_workspace = tmp_path / "github_workspace"
    _build_synthetic_dist(sim_workspace / download_path, wheel_ver="0.3.0", sdist_ver="0.3.0")

    gate_proc = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "scripts" / "verify_release_version.py"),
            "--dist-dir",
            gate_dist_dir,
            "--event-name",
            "release",
            "--release-tag",
            "v0.3.0",
        ],
        cwd=str(sim_workspace),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert gate_proc.returncode == 0, gate_proc.stderr

    upload_dir = sim_workspace / upload_packages_dir
    assert (upload_dir / "cachesurgeon-0.3.0-py3-none-any.whl").is_file()
    assert (upload_dir / "cachesurgeon-0.3.0.tar.gz").is_file()


def test_ci_docker_smoke_job_and_dockerignore_configured() -> None:
    ci_text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    docker_match = re.search(r"^  docker-smoke:\n(?P<body>(?:    .*\n|\s*\n)*)", ci_text, re.MULTILINE)
    assert docker_match is not None, "Missing jobs.docker-smoke in .github/workflows/ci.yml"
    block = docker_match.group("body")
    assert "runs-on: ubuntu-latest" in block
    assert "docker compose up -d" in block
    assert "/api/health" in block
    assert "10001" in block
    assert "/data/cachesurgeon.db" in block
    assert "/data/sentinel_node.key" in block
    assert "docker compose down -v" in block

    dockerignore = (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8")
    for ignored in (".git", ".venv", "data", "dist", "branding"):
        assert ignored in dockerignore.splitlines()
