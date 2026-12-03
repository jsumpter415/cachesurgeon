import json
import sqlite3
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from cachesurgeon import cli
from cachesurgeon.config import CacheSurgeonSettings
from cachesurgeon.proxy.server import create_app


@pytest.mark.parametrize("old_label,client_label", [("shared", "shared"), ("DEFAULT", None)])
def test_upgrade_assigns_only_verified_spend(tmp_path, monkeypatch, capsys, old_label, client_label):
    keys = ["dummy-owner", "dummy-colleague"]
    monkeypatch.setenv("CACHESURGEON_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("CACHESURGEON_PROXY_API_KEYS", ",".join(keys))
    settings = CacheSurgeonSettings(openai_upstream="http://127.0.0.1:19001/v1")
    label = client_label or "default"
    with sqlite3.connect(settings.db_path) as db:
        db.executescript((Path(__file__).parent / "fixtures" / "legacy_requests.sql").read_text())
        db.executemany(
            """INSERT INTO requests
               (created_at, session_id, provider, original_model, target_model, route_reason, actual_cost_usd, is_demo)
               VALUES ('old', ?, 'openai', 'model', 'model', 'primary_upstream', ?, ?)""",
            [(old_label, 5.0, 0), (old_label, 0.25, 0), (old_label, 8.0, 1), (old_label, 0, 0)],
        )
    assert cli.main(["spend", "pending"]) == 0
    pending = json.loads(capsys.readouterr().out)
    assert [(row["id"], row["session_label"]) for row in pending] == [(1, label), (2, label)]

    def assign(key, *ids):
        monkeypatch.setenv("TEST_OWNER_KEY", key)
        return cli.main(["spend", "assign", "--session", label, "--owner-key-env", "TEST_OWNER_KEY",
                         "--request-id", *map(str, ids)])

    calls = []
    def upstream(req):
        assert req.url.host == "127.0.0.1"
        calls.append(req.url.path)
        return httpx.Response(200, json={"choices": [], "usage": {"prompt_tokens": 200, "completion_tokens": 1}})

    def turn(client, key, name, expected):
        before = len(calls)
        headers = {"x-cachesurgeon-key": key}
        if name is not None:
            headers["x-session-id"] = name
        response = client.post("/v1/chat/completions", headers=headers, json={
            "model": "gpt-4.1-mini", "messages": [{"role": "user", "content": "hello"}],
        })
        assert response.status_code == expected
        assert len(calls) - before == int(expected == 200)
        if expected == 409:
            assert response.json()["error"]["type"] == "legacy_spend_unassigned"
        if expected == 429:
            assert response.json()["error"]["session_spend_usd"] == 5.0

    for boot in range(2):
        app = create_app(settings)
        with TestClient(app) as client:
            app.state.runtime._client = httpx.AsyncClient(transport=httpx.MockTransport(upstream))
            if boot == 0:
                for key in reversed(keys):
                    turn(client, key, client_label, 409)
                turn(client, keys[0], "another-label", 200)
                assert assign("dummy-unconfigured", 1) == 1
                assert assign(keys[0], 1, 3) == 1
                assert len(app.state.runtime.ledger.pending_spend()) == 2
                assert assign(keys[0], 1) == 0
                assert assign(keys[0], 1) == 0
                assert assign(keys[1], 1) == 1
                turn(client, keys[1], client_label, 409)
                assert assign(keys[1], 2) == 0
            turn(client, keys[1], client_label, 200)
            turn(client, keys[0], client_label, 429)
    with sqlite3.connect(settings.db_path) as db:
        assert db.execute("SELECT session_id, actual_cost_usd, created_at FROM requests WHERE id = 1").fetchone() == (
            old_label, 5.0, "old"
        )
    assert app.state.runtime.ledger.pending_spend() == []
