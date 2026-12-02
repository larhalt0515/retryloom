"""Hermes adapter tests use only synthetic rows in temporary SQLite files."""
import hashlib
import json
import sqlite3
import subprocess

import pytest
from typer.testing import CliRunner

from retryloom.adapters.hermes import HermesAdapter, HermesParseError
from retryloom.main import app


SESSION_DDL = """
CREATE TABLE sessions (
    id TEXT PRIMARY KEY, source TEXT NOT NULL, model TEXT,
    started_at REAL NOT NULL, ended_at REAL, message_count INTEGER DEFAULT 0,
    tool_call_count INTEGER DEFAULT 0, input_tokens INTEGER DEFAULT 0,
    output_tokens INTEGER DEFAULT 0, cwd TEXT, git_branch TEXT, git_repo_root TEXT
);
"""
MESSAGE_DDL = """
CREATE TABLE messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL REFERENCES sessions(id),
    role TEXT NOT NULL, content TEXT, tool_call_id TEXT, tool_calls TEXT,
    tool_name TEXT, timestamp REAL NOT NULL, token_count INTEGER,
    active INTEGER NOT NULL DEFAULT 1
);
"""


def _state_db(path, repository):
    with sqlite3.connect(path) as connection:
        connection.executescript(SESSION_DDL + MESSAGE_DDL)
        connection.executemany(
            "INSERT INTO sessions (id, source, model, started_at, ended_at, message_count, tool_call_count, input_tokens, output_tokens, cwd, git_branch, git_repo_root) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                ("synthetic-a", "cli", "model-fixture", 100.0, 103.0, 4, 1, 15, 8, str(repository), "main", str(repository)),
                ("synthetic-b", "cli", "model-fixture", 200.0, None, 0, 0, 0, 0, str(repository), "main", str(repository)),
            ],
        )
        connection.executemany(
            "INSERT INTO messages (session_id, role, content, tool_call_id, tool_calls, tool_name, timestamp, token_count) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            [
                ("synthetic-a", "user", "synthetic task", None, None, None, 100.0, None),
                ("synthetic-a", "assistant", "synthetic progress", None,
                 json.dumps([{"id": "call-1", "function": {"name": "shell", "arguments": json.dumps({"command": "pytest -q"})}}]),
                 None, 99.0, None),
                ("synthetic-a", "tool", "synthetic output", "call-1", None, "shell", 102.0, None),
                ("synthetic-a", "assistant", "synthetic completion", None, None, None, 101.0, None),
            ],
        )
        connection.execute(
            "INSERT INTO messages (session_id, role, content, timestamp, active) VALUES (?, ?, ?, ?, 0)",
            ("synthetic-a", "user", "inactive synthetic row", 104.0),
        )
    return path


def test_parse_maps_synthetic_database_and_uses_read_only_immutable_uri(tmp_path, monkeypatch):
    database = _state_db(tmp_path / "state.db", tmp_path)
    before = database.read_bytes()
    calls = []
    connect = sqlite3.connect

    def observed_connect(database, *args, **kwargs):
        calls.append((database, kwargs.get("uri")))
        return connect(database, *args, **kwargs)

    monkeypatch.setattr("retryloom.adapters.hermes.sqlite3.connect", observed_connect)
    adapter = HermesAdapter(database)
    assert adapter.discover() == [database]
    sessions = adapter.parse_many(database)

    assert calls == [(database.resolve().as_uri() + "?mode=ro&immutable=1", True)]
    assert database.read_bytes() == before
    assert [session.id for session in sessions] == ["synthetic-a", "synthetic-b"]
    assert (sessions[1].token_input, sessions[1].token_output) == (None, None)
    session = sessions[0]
    assert session.agent == "hermes"
    assert all(event.content != "inactive synthetic row" for event in session.events)
    assert session.repository == str(tmp_path)
    assert session.base_commit is None
    assert (session.token_input, session.token_output, session.tool_call_count) == (15, 8, 1)
    assert session.task == "synthetic task"
    assert session.result == "synthetic completion"
    assert [event.type for event in session.events] == [
        "user_message", "agent_message", "tool_call", "tool_result", "agent_message",
    ]
    call, result = session.events[2:4]
    assert call.command == result.command == "pytest -q"
    assert call.metadata["tool_name"] == "shell"
    assert result.content == "synthetic output"
    assert result.exit_code is None

def test_malformed_tool_arguments_reject_only_the_session(tmp_path):
    database = _state_db(tmp_path / "state.db", tmp_path)
    with sqlite3.connect(database) as connection:
        connection.execute(
            "UPDATE messages SET tool_calls=? WHERE session_id=?",
            (json.dumps([{"id": "call-1", "function": {"name": "shell", "arguments": "not-json"}}]), "synthetic-a"),
        )

    with pytest.raises(HermesParseError) as failure:
        HermesAdapter(database).parse_many(database)
    assert failure.value.rejected_count == 1
    assert [session.id for session in failure.value.sessions] == ["synthetic-b"]

def test_wal_changes_are_not_read_or_modified(tmp_path):
    database = _state_db(tmp_path / "state.db", tmp_path)
    writer = sqlite3.connect(database)
    try:
        writer.execute("PRAGMA journal_mode=WAL")
        writer.execute("PRAGMA wal_autocheckpoint=0")
        writer.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        writer.execute(
            "INSERT INTO sessions (id, source, model, started_at, cwd, git_repo_root) VALUES (?, ?, ?, ?, ?, ?)",
            ("wal-only", "cli", "model-fixture", 300.0, str(tmp_path), str(tmp_path)),
        )
        writer.commit()
        wal = database.with_name(database.name + "-wal")
        shm = database.with_name(database.name + "-shm")
        wal_before = hashlib.sha256(wal.read_bytes()).digest()
        shm_before = hashlib.sha256(shm.read_bytes()).digest() if shm.exists() else None

        sessions = HermesAdapter(database).parse_many(database)

        assert [session.id for session in sessions] == ["synthetic-a", "synthetic-b"]
        assert hashlib.sha256(wal.read_bytes()).digest() == wal_before
        assert (hashlib.sha256(shm.read_bytes()).digest() if shm.exists() else None) == shm_before
    finally:
        writer.close()


def test_scan_rejects_only_malformed_session(tmp_path):
    repository = tmp_path / "repo"
    repository.mkdir()
    subprocess.run(["git", "init", "--template=", str(repository)], check=True, capture_output=True)
    runner = CliRunner()
    initialized = runner.invoke(app, ["init", "--repository", str(repository)])
    assert initialized.exit_code == 0, initialized.output
    database = _state_db(tmp_path / "state.db", repository)
    with sqlite3.connect(database) as connection:
        connection.execute(
            "UPDATE messages SET tool_calls=? WHERE session_id=?",
            (json.dumps([{"id": "call-1", "function": {"name": "shell", "arguments": "not-json"}}]), "synthetic-a"),
        )

    result = runner.invoke(app, [
        "scan", "--agent", "hermes", "--repository", str(repository), "--source-root", str(database),
    ])

    assert result.exit_code == 0, result.output
    assert "Imported: 1; skipped: 0; rejected: 1" in result.output


def test_scan_imports_each_database_session_and_leaves_source_unchanged(tmp_path):
    repository = tmp_path / "repo"
    repository.mkdir()
    subprocess.run(["git", "init", "--template=", str(repository)], check=True, capture_output=True)
    runner = CliRunner()
    initialized = runner.invoke(app, ["init", "--repository", str(repository)])
    assert initialized.exit_code == 0, initialized.output

    database = _state_db(tmp_path / "state.db", repository)
    before = database.read_bytes()
    args = ["scan", "--agent", "hermes", "--repository", str(repository), "--source-root", str(database)]
    first = runner.invoke(app, args)
    second = runner.invoke(app, args)

    assert first.exit_code == second.exit_code == 0, (first.output, second.output)
    assert "Imported: 2; skipped: 0; rejected: 0" in first.output
    assert "Imported: 0; skipped: 2; rejected: 0" in second.output
    assert database.read_bytes() == before
    assert not database.with_name(database.name + "-wal").exists()


def test_discover_ignores_missing_database(tmp_path):
    assert HermesAdapter(tmp_path / "missing.db").discover() == []
