"""OpenCode adapter tests use only synthetic rows in temporary SQLite files."""
import json
import sqlite3
import subprocess
from datetime import datetime, timezone

import pytest
from typer.testing import CliRunner

from retryloom.adapters.opencode import OpencodeAdapter, OpencodeParseError
from retryloom.main import app

SESSION_DDL = """
CREATE TABLE `session` (
    `id` text PRIMARY KEY,
    `project_id` text NOT NULL,
    `parent_id` text,
    `slug` text NOT NULL,
    `directory` text NOT NULL,
    `title` text NOT NULL,
    `version` text NOT NULL,
    `share_url` text,
    `summary_additions` integer,
    `summary_deletions` integer,
    `summary_files` integer,
    `summary_diffs` text,
    `revert` text,
    `permission` text,
    `time_created` integer NOT NULL,
    `time_updated` integer NOT NULL,
    `time_compacting` integer,
    `time_archived` integer,
    `workspace_id` text,
    `path` text,
    `agent` text,
    `model` text,
    `cost` real DEFAULT 0 NOT NULL,
    `tokens_input` integer DEFAULT 0 NOT NULL,
    `tokens_output` integer DEFAULT 0 NOT NULL,
    `tokens_reasoning` integer DEFAULT 0 NOT NULL,
    `tokens_cache_read` integer DEFAULT 0 NOT NULL,
    `tokens_cache_write` integer DEFAULT 0 NOT NULL,
    `metadata` text,
    CONSTRAINT `fk_session_project_id_project_id_fk`
      FOREIGN KEY (`project_id`) REFERENCES `project`(`id`) ON DELETE CASCADE
);
"""
MESSAGE_DDL = """
CREATE TABLE `message` (
    `id` text PRIMARY KEY,
    `session_id` text NOT NULL,
    `time_created` integer NOT NULL,
    `time_updated` integer NOT NULL,
    `data` text NOT NULL,
    CONSTRAINT `fk_message_session_id_session_id_fk`
      FOREIGN KEY (`session_id`) REFERENCES `session`(`id`) ON DELETE CASCADE
);
"""
PART_DDL = """
CREATE TABLE `part` (
    `id` text PRIMARY KEY,
    `message_id` text NOT NULL,
    `session_id` text NOT NULL,
    `time_created` integer NOT NULL,
    `time_updated` integer NOT NULL,
    `data` text NOT NULL,
    CONSTRAINT `fk_part_message_id_message_id_fk`
      FOREIGN KEY (`message_id`) REFERENCES `message`(`id`) ON DELETE CASCADE
);
"""


def _database(path, directory):
    start = 1_700_000_000_000
    with sqlite3.connect(path) as connection:
        connection.executescript(SESSION_DDL + MESSAGE_DDL + PART_DDL)
        connection.executemany(
            """INSERT INTO session (
                   id, project_id, slug, directory, title, version,
                   time_created, time_updated, model, tokens_input, tokens_output
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            [
                ("synthetic-a", "synthetic-project", "synthetic-a", str(directory),
                 "synthetic title", "synthetic-version", start, start + 5_000,
                 "synthetic-provider/synthetic-model", 44, 9),
                ("synthetic-b", "synthetic-project", "synthetic-b", str(directory),
                 "another synthetic title", "synthetic-version", start + 10_000,
                 start + 15_000, None, 999, 888),
            ],
        )
        connection.executemany(
            "INSERT INTO message VALUES (?, ?, ?, ?, ?)",
            [
                ("message-user", "synthetic-a", start + 1_000, start + 1_000,
                 json.dumps({"role": "user"})),
                ("message-progress", "synthetic-a", start + 2_000, start + 2_000,
                 json.dumps({"role": "assistant", "tokens": {"input": 10, "output": 3}})),
                ("message-final", "synthetic-a", start + 4_000, start + 4_000,
                 json.dumps({"role": "assistant", "tokens": {"input": 5, "output": 1}})),
                ("message-no-usage", "synthetic-b", start + 11_000, start + 11_000,
                 json.dumps({"role": "user"})),
            ],
        )
        connection.executemany(
            "INSERT INTO part VALUES (?, ?, ?, ?, ?, ?)",
            [
                ("part-user", "message-user", "synthetic-a", start + 1_000, start + 1_000,
                 json.dumps({"type": "text", "text": "synthetic task"})),
                ("part-progress", "message-progress", "synthetic-a", start + 2_000, start + 2_000,
                 json.dumps({"type": "text", "text": "synthetic progress"})),
                ("part-tool", "message-progress", "synthetic-a", start + 3_000, start + 3_000,
                 json.dumps({
                     "type": "tool", "callID": "call-1", "tool": "bash",
                     "state": {
                         "status": "completed", "input": {"command": "pytest -q"},
                         "metadata": {"exit": 0}, "output": "synthetic tool output",
                     },
                 })),
                ("part-final", "message-final", "synthetic-a", start + 4_000, start + 4_000,
                 json.dumps({"type": "text", "text": "synthetic completion"})),
                ("part-no-usage", "message-no-usage", "synthetic-b", start + 11_000, start + 11_000,
                 json.dumps({"type": "text", "text": "another synthetic task"})),
            ],
        )
    return path


def test_parse_many_maps_synthetic_records_and_uses_read_only_immutable_uri(tmp_path, monkeypatch):
    database = _database(tmp_path / "opencode.db", tmp_path / "repo")
    before = database.read_bytes()
    calls = []
    connect = sqlite3.connect

    def observed_connect(database_uri, *args, **kwargs):
        calls.append((database_uri, kwargs.get("uri")))
        return connect(database_uri, *args, **kwargs)

    monkeypatch.setattr("retryloom.adapters.opencode.sqlite3.connect", observed_connect)
    adapter = OpencodeAdapter(database)
    assert adapter.discover() == [database]
    sessions = adapter.parse_many(database)

    assert calls == [(database.resolve().as_uri() + "?mode=ro&immutable=1", True)]
    assert database.read_bytes() == before
    assert [session.id for session in sessions] == ["synthetic-a", "synthetic-b"]

    session = sessions[0]
    assert session.agent == "opencode"
    assert session.model == "synthetic-provider/synthetic-model"
    assert session.repository == str(tmp_path / "repo")
    assert session.base_commit is None
    assert session.started_at == datetime.fromtimestamp(1_700_000_000, timezone.utc)
    assert session.ended_at == datetime.fromtimestamp(1_700_000_005, timezone.utc)
    assert (session.token_input, session.token_output, session.tool_call_count) == (44, 9, 1)
    assert session.task == "synthetic task"
    assert session.result == "synthetic completion"
    assert [event.type for event in session.events] == [
        "user_message", "agent_message", "tool_call", "tool_result", "agent_message",
    ]
    call, result = session.events[2:4]
    assert call.command == result.command == "pytest -q"
    assert call.metadata["tool_name"] == "bash"
    assert call.metadata["tool_input"] == {"command": "pytest -q"}
    assert call.metadata["source_record"]["id"] == "part-tool"
    assert json.loads(call.metadata["source_record"]["data"])["callID"] == "call-1"
    assert result.content == "synthetic tool output"
    assert result.exit_code == 0

    without_usage = sessions[1]
    assert (without_usage.token_input, without_usage.token_output) == (None, None)
    assert without_usage.base_commit is None
    assert without_usage.model is None


def test_tool_state_status_controls_results_and_preserves_error(tmp_path):
    database = _database(tmp_path / "opencode.db", tmp_path)
    start = 1_700_000_000_000
    with sqlite3.connect(database) as connection:
        connection.executemany(
            "INSERT INTO part VALUES (?, ?, ?, ?, ?, ?)",
            [
                ("part-pending", "message-progress", "synthetic-a", start + 2_500, start + 2_500,
                 json.dumps({
                     "type": "tool", "callID": "pending-call", "tool": "bash",
                     "state": {"status": "pending", "input": {"command": "sleep 1"}},
                 })),
                ("part-error", "message-progress", "synthetic-a", start + 3_500, start + 3_500,
                 json.dumps({
                     "type": "tool", "callID": "error-call", "tool": "bash",
                     "state": {
                         "status": "error", "input": {"command": "pytest -q"},
                         "metadata": {"exit": 1}, "error": "synthetic tool error",
                     },
                 })),
                ("part-completed-no-exit", "message-progress", "synthetic-a",
                 start + 3_750, start + 3_750,
                 json.dumps({
                     "type": "tool", "callID": "completed-no-exit", "tool": "bash",
                     "state": {
                         "status": "completed", "input": {"command": "echo done"},
                         "output": "synthetic output without exit",
                     },
                 })),
            ],
        )

    session = OpencodeAdapter(database).parse_many(database)[0]
    pending = [event for event in session.events if event.metadata.get("tool_call_id") == "pending-call"]
    failed = [event for event in session.events if event.metadata.get("tool_call_id") == "error-call"]
    no_exit = [
        event for event in session.events
        if event.metadata.get("tool_call_id") == "completed-no-exit"
    ]

    assert [event.type for event in pending] == ["tool_call"]
    assert pending[0].metadata["tool_status"] == "pending"
    assert [event.type for event in failed] == ["tool_call", "tool_result"]
    assert failed[1].content == "synthetic tool error"
    assert failed[1].metadata["tool_status"] == "error"
    assert failed[1].metadata["tool_error"] == "synthetic tool error"
    assert failed[1].exit_code == 1
    assert [event.type for event in no_exit] == ["tool_call", "tool_result"]
    assert no_exit[1].exit_code is None



def test_malformed_session_is_rejected_with_valid_partial_sessions(tmp_path):
    database = _database(tmp_path / "opencode.db", tmp_path)
    with sqlite3.connect(database) as connection:
        connection.execute("UPDATE part SET data=? WHERE id=?", ("not-json", "part-progress"))

    with pytest.raises(OpencodeParseError) as failure:
        OpencodeAdapter(database).parse_many(database)

    assert failure.value.rejected_count == 1
    assert [session.id for session in failure.value.sessions] == ["synthetic-b"]


def test_iterator_yields_valid_session_before_later_parse_error(tmp_path):
    database = _database(tmp_path / "opencode.db", tmp_path)
    with sqlite3.connect(database) as connection:
        connection.execute("UPDATE message SET data=? WHERE id=?", ("not-json", "message-no-usage"))

    sessions = OpencodeAdapter(database).iter_sessions(database)
    assert next(sessions).id == "synthetic-a"
    with pytest.raises(OpencodeParseError) as failure:
        next(sessions)
    assert failure.value.rejected_count == 1
    assert failure.value.sessions == []


def test_active_rollback_journal_is_rejected_without_modification(tmp_path):
    database = _database(tmp_path / "opencode.db", tmp_path)
    journal = database.with_name(database.name + "-journal")
    journal.write_bytes(b"synthetic rollback journal")
    before = database.read_bytes()
    journal_before = journal.read_bytes()

    with pytest.raises(ValueError, match="active rollback journal"):
        list(OpencodeAdapter(database).iter_sessions(database))
    assert database.read_bytes() == before
    assert journal.read_bytes() == journal_before


def test_immutable_read_ignores_and_preserves_wal_sidecars(tmp_path):
    database = _database(tmp_path / "opencode.db", tmp_path)
    connection = sqlite3.connect(database)
    assert connection.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal"
    connection.close()
    sidecars = [
        database.with_name(database.name + "-wal"),
        database.with_name(database.name + "-shm"),
    ]
    for sidecar in sidecars:
        if not sidecar.exists():
            sidecar.write_bytes(b"synthetic sidecar")
    before = database.read_bytes()
    sidecar_before = [sidecar.read_bytes() for sidecar in sidecars]

    sessions = OpencodeAdapter(database).parse_many(database)

    assert len(sessions) == 2
    assert database.read_bytes() == before
    assert [sidecar.read_bytes() for sidecar in sidecars] == sidecar_before

def test_discover_ignores_missing_database(tmp_path):
    assert OpencodeAdapter(tmp_path / "missing.db").discover() == []


def test_discover_and_parse_reject_symlinks_and_parse_rejects_non_files(tmp_path):
    database = _database(tmp_path / "opencode.db", tmp_path)
    link = tmp_path / "opencode-link.db"
    link.symlink_to(database)

    with pytest.raises(ValueError, match="must not be a symlink"):
        OpencodeAdapter(link).discover()
    with pytest.raises(ValueError, match="regular file"):
        OpencodeAdapter(database).parse_many(link)
    with pytest.raises(ValueError, match="regular file"):
        OpencodeAdapter(database).parse_many(tmp_path)

def test_scan_imports_synthetic_database_without_modifying_source(tmp_path):
    repository = tmp_path / "repo"
    repository.mkdir()
    subprocess.run(["git", "init", "--template=", str(repository)], check=True, capture_output=True)
    initialized = CliRunner().invoke(app, ["init", "--repository", str(repository)])
    assert initialized.exit_code == 0, initialized.output

    database = _database(tmp_path / "opencode.db", repository)
    before = database.read_bytes()
    args = [
        "scan", "--agent", "opencode", "--repository", str(repository),
        "--source-root", str(database),
    ]
    runner = CliRunner()
    first = runner.invoke(app, args)
    second = runner.invoke(app, args)

    assert first.exit_code == second.exit_code == 0, (first.output, second.output)
    assert "Imported: 2; skipped: 0; rejected: 0" in first.output
    assert "Imported: 0; skipped: 2; rejected: 0" in second.output
    assert database.read_bytes() == before
    assert not database.with_name(database.name + "-wal").exists()
