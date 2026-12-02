"""Read Hermes sessions from state.db without writing or checkpointing it.

Hermes records git_branch and git_repo_root, but no HEAD commit. Therefore
base_commit is always None; callers must supply historical provenance for Replay.
"""
from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from retryloom.models import Session, SessionEvent


class HermesParseError(ValueError):
    """A database had malformed sessions; preserve the valid sessions and rejection count."""

    def __init__(self, sessions: list[Session], rejected_count: int):
        self.sessions = sessions
        self.rejected_count = rejected_count
        super().__init__(f"{rejected_count} Hermes session(s) could not be parsed")


class HermesAdapter:
    """Normalize Hermes SQLite sessions through a read-only immutable connection."""

    def __init__(self, state_db: Path | None = None):
        self.state_db = state_db or Path.home() / ".hermes" / "state.db"
        if self.state_db.is_dir():
            self.state_db = self.state_db / "state.db"

    def discover(self) -> list[Path]:
        if self.state_db.is_symlink():
            raise ValueError("Hermes database must not be a symlink")
        return [self.state_db] if self.state_db.is_file() else []

    def parse_many(self, path: Path) -> list[Session]:
        if path.is_symlink() or not path.is_file():
            raise ValueError("Hermes database must be a regular file")
        uri = path.resolve().as_uri() + "?mode=ro&immutable=1"
        try:
            with closing(sqlite3.connect(uri, uri=True)) as connection:
                connection.row_factory = sqlite3.Row
                rows = connection.execute(
                    """SELECT s.id, s.model, s.started_at, s.ended_at,
                              s.tool_call_count, s.input_tokens, s.output_tokens,
                              s.cwd, s.git_repo_root,
                              m.id AS message_id, m.role, m.content, m.tool_call_id,
                              m.tool_calls, m.tool_name, m.timestamp, m.token_count
                       FROM sessions AS s
                       LEFT JOIN messages AS m
                         ON m.session_id = s.id AND m.active = 1
                       ORDER BY s.started_at, s.id, m.id"""
                )
                grouped: dict[str, dict] = {}
                for row in rows:
                    group = grouped.setdefault(row["id"], {"session": row, "messages": []})
                    if row["message_id"] is not None:
                        group["messages"].append(dict(row))
        except sqlite3.Error as error:
            raise ValueError("Hermes database could not be read") from error

        sessions = []
        rejected_count = 0
        for identity, group in grouped.items():
            try:
                sessions.append(self._parse_session(identity, group["session"], group["messages"]))
            except (ValueError, OSError, OverflowError):
                rejected_count += 1
        if rejected_count:
            raise HermesParseError(sessions, rejected_count)
        return sessions

    @staticmethod
    def _parse_session(identity: str, source, messages: list[dict]) -> Session:
        events = []
        tool_commands: dict[str, str] = {}
        task = result = None
        for message in messages:
            timestamp = datetime.fromtimestamp(message["timestamp"], timezone.utc)
            role = message["role"]
            content = message["content"] if isinstance(message["content"], str) else None
            metadata = {"source_record": message}
            if role == "user":
                task = task or content
                events.append(SessionEvent(type="user_message", timestamp=timestamp, content=content, metadata=metadata))
            elif role == "assistant":
                if content:
                    result = content
                    events.append(SessionEvent(type="agent_message", timestamp=timestamp, content=content, metadata=metadata))
                calls = message["tool_calls"]
                if isinstance(calls, str):
                    try:
                        calls = json.loads(calls)
                    except json.JSONDecodeError as error:
                        raise ValueError(f"Hermes tool_calls for session {identity} are malformed JSON") from error
                if isinstance(calls, dict):
                    calls = [calls]
                if not isinstance(calls, list):
                    calls = []
                for call in calls:
                    if not isinstance(call, dict):
                        continue
                    function = call.get("function")
                    function = function if isinstance(function, dict) else call
                    arguments = function.get("arguments")
                    if isinstance(arguments, str):
                        try:
                            arguments = json.loads(arguments)
                        except json.JSONDecodeError as error:
                            raise ValueError(
                                f"Hermes tool call arguments for session {identity} are malformed JSON"
                            ) from error
                    if arguments is not None and not isinstance(arguments, dict):
                        raise ValueError(
                            f"Hermes tool call arguments for session {identity} must be an object"
                        )
                    arguments = arguments if isinstance(arguments, dict) else {}
                    command = arguments.get("command", arguments.get("cmd"))
                    command = command if isinstance(command, str) else None
                    call_id = call.get("id", call.get("tool_call_id"))
                    call_id = call_id if isinstance(call_id, str) else None
                    if call_id and command:
                        tool_commands[call_id] = command
                    events.append(SessionEvent(
                        type="tool_call", timestamp=timestamp, command=command,
                        metadata=dict(metadata, tool_name=function.get("name"), tool_call_id=call_id, tool_input=arguments),
                    ))
            elif role == "tool":
                call_id = message["tool_call_id"]
                events.append(SessionEvent(
                    type="tool_result", timestamp=timestamp,
                    command=tool_commands.get(call_id) if isinstance(call_id, str) else None,
                    content=content,
                    metadata=dict(metadata, tool_call_id=call_id, tool_name=message["tool_name"]),
                ))

        started_at = datetime.fromtimestamp(source["started_at"], timezone.utc)
        ended_at = datetime.fromtimestamp(source["ended_at"], timezone.utc) if source["ended_at"] is not None else None
        input_tokens, output_tokens = source["input_tokens"], source["output_tokens"]
        if not input_tokens and not output_tokens:
            input_tokens = output_tokens = None
        return Session(
            id=identity, agent="hermes", agent_version=None, model=source["model"],
            repository=source["git_repo_root"] or source["cwd"] or "", base_commit=None,
            started_at=started_at, ended_at=ended_at, task=task, result=result,
            token_input=input_tokens, token_output=output_tokens,
            tool_call_count=source["tool_call_count"] or 0, events=events,
        )
