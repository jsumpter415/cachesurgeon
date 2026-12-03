#!/usr/bin/env python3
"""Cross-platform installed-wheel gateway smoke test (used by Windows CI and local checks).

Installs the built wheel into a fresh isolated venv outside the checkout, starts the installed
gateway with a temporary data directory, verifies `/api/health` returns HTTP 200 with the
expected version, confirms ledger/key initialization, and shuts down cleanly.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path


def _clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env.pop("PYTHONHOME", None)
    env.pop("VIRTUAL_ENV", None)
    if extra:
        env.update(extra)
    return env


def _run(cmd: list[str], *, cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_for_health(base_url: str, expected_version: str, timeout_s: float = 25.0) -> dict[str, str]:
    deadline = time.monotonic() + timeout_s
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"{base_url}/api/health", timeout=2.0) as resp:
                if resp.status == 200:
                    payload = json.loads(resp.read().decode("utf-8"))
                    if payload.get("version") != expected_version:
                        raise RuntimeError(f"Unexpected health payload: {payload}")
                    return payload
        except Exception as exc:
            last_err = exc
        time.sleep(0.25)
    raise RuntimeError(f"Gateway did not become healthy at {base_url}/api/health: {last_err}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Cross-platform installed wheel gateway smoke check.")
    parser.add_argument("--dist-dir", type=Path, required=True, help="Directory containing built .whl.")
    parser.add_argument("--expected-version", required=True, help="Expected version from /api/health.")
    parser.add_argument("--python", default=sys.executable, help="Python executable for venv creation.")
    args = parser.parse_args(argv)

    wheels = sorted(args.dist_dir.resolve().glob("*.whl"))
    if len(wheels) != 1:
        raise RuntimeError(f"Expected 1 wheel in {args.dist_dir}, found {wheels}")
    wheel_path = wheels[0]

    with tempfile.TemporaryDirectory(prefix="cs-wheel-gw-") as tmp_str:
        tmp = Path(tmp_str)
        venv_dir = tmp / "venv"
        scratch_dir = tmp / "scratch"
        home_dir = tmp / "home"
        data_dir = tmp / "gw-data"
        for d in (scratch_dir, home_dir, data_dir):
            d.mkdir(parents=True, exist_ok=True)

        base_env = _clean_env(
            {
                "HOME": str(home_dir),
                "USERPROFILE": str(home_dir),
            }
        )
        _run([args.python, "-m", "venv", str(venv_dir)], cwd=scratch_dir, env=base_env)

        vbin = venv_dir / ("Scripts" if os.name == "nt" else "bin")
        vpy = str(vbin / ("python.exe" if os.name == "nt" else "python"))
        vcli = str(vbin / ("cachesurgeon.exe" if os.name == "nt" else "cachesurgeon"))

        _run([vpy, "-m", "pip", "install", "--no-input", str(wheel_path)], cwd=scratch_dir, env=base_env)
        _run([vpy, "-m", "pip", "check"], cwd=scratch_dir, env=base_env)

        loc_proc = _run(
            [vpy, "-c", "import cachesurgeon, pathlib; print(pathlib.Path(cachesurgeon.__file__).resolve())"],
            cwd=scratch_dir,
            env=base_env,
        )
        installed_init = Path(loc_proc.stdout.strip())
        if venv_dir.resolve() not in installed_init.parents:
            raise RuntimeError(f"Expected cachesurgeon inside {venv_dir}, got {installed_init}")

        _run([vcli, "--help"], cwd=scratch_dir, env=base_env)

        gw_port = _find_free_port()
        gw_env = _clean_env(
            {
                "HOME": str(home_dir),
                "USERPROFILE": str(home_dir),
                "CACHESURGEON_DATA_DIR": str(data_dir),
                "PYTHONUNBUFFERED": "1",
                "PYTHONUTF8": "1",
            }
        )
        gw_proc = subprocess.Popen(
            [
                vcli,
                "start",
                "--host",
                "127.0.0.1",
                "--port",
                str(gw_port),
                "--data-dir",
                str(data_dir),
            ],
            cwd=str(scratch_dir),
            env=gw_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        try:
            health = _wait_for_health(
                f"http://127.0.0.1:{gw_port}",
                expected_version=args.expected_version,
            )
            assert health.get("status") == "ok"
            db_path = data_dir / "cachesurgeon.db"
            key_path = data_dir / "sentinel_node.key"
            assert db_path.is_file(), f"Missing ledger DB: {db_path}"
            assert key_path.is_file(), f"Missing Sentinel key: {key_path}"
            print(
                f"[wheel-gateway] health_status={health.get('status')} "
                f"version={health.get('version')} ledger={db_path} sentinel_key={key_path}"
            )
        finally:
            if gw_proc.poll() is None:
                if os.name == "nt":
                    subprocess.run(
                        ["taskkill", "/F", "/T", "/PID", str(gw_proc.pid)],
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                    )
                else:
                    gw_proc.terminate()
            try:
                stdout, stderr = gw_proc.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                gw_proc.kill()
                stdout, stderr = gw_proc.communicate(timeout=5)
        if os.name != "nt":
            assert "listening on" in f"{stdout}\n{stderr}".lower()

    print(f"[wheel-gateway] OK version={args.expected_version} wheel={wheel_path.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
