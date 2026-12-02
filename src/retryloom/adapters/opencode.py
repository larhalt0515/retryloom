"""Read OpenCode SQLite sessions without writes; base_commit is always None."""
from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from retryloom.models import Session, SessionEvent


class OpencodeParseError(ValueError):
    """A database had malformed sessions; preserve valid sessions and the rejection count."""

    def __init__(self, sessions: list[Session], rejected_count: int):
        self.sessions = sessions
        self.rejected_count = rejected_count
        super().__init__(f"{rejected_count} OpenCode session(s) could not be parsed")


class OpencodeAdapter:
    """Normalize OpenCode SQLite sessions; base_commit is unavailable and always None."""

    def __init__(self, opencode_db: Path | None = None):
        self.opencode_db = opencode_db or Path.home() / ".local" / "share" / "opencode" / "opencode.db"

    def discover(self) -> list[Path]:
        if self.opencode_db.is_symlink():
            raise ValueError("OpenCode database must not be a symlink")
        return [self.opencode_db] if self.opencode_db.is_file() else []

    def parse_many(self, path: Path) -> list[Session]:
        sessions = []
        try:
            sessions.extend(self.iter_sessions(path))
        except OpencodeParseError as error:
            raise OpencodeParseError(sessions + error.sessions, error.rejected_count) from error
        return sessions

    def iter_sessions(self, path: Path) -> Iterator[Session]:
        if path.is_symlink() or not path.is_file():
            raise ValueError("OpenCode database must be a regular file")
        if path.with_name(path.name + "-journal").exists():
            raise ValueError("OpenCode database has an active rollback journal")
        uri = path.resolve().as_uri() + "?mode=ro&immutable=1"
        rejected_count = 0
        try:
            with closing(sqlite3.connect(uri, uri=True)) as connection:
                connection.row_factory = sqlite3.Row
                for row in connection.execute(
                    """SELECT id, directory, time_created, time_updated, model,
                              tokens_input, tokens_output
                       FROM session ORDER BY time_created, id"""
                ):
                    source = dict(row)
                    identity = source["id"]
                    messages = []
                    for message_row in connection.execute(
                        """SELECT id, session_id, time_created, data FROM message
                           WHERE session_id=? ORDER BY time_created, id""",
                        (identity,),
                    ):
                        message = dict(message_row)
                        parts = [
                            dict(part) for part in connection.execute(
                                """SELECT id, message_id, session_id, time_created, data
                                   FROM part WHERE session_id=? AND message_id=?
                                   ORDER BY time_created, id""",
                                (identity, message["id"]),
                            )
                        ]
                        messages.append((message, parts))
                    try:
                        session = self._parse_session(source, messages)
                    except (ValueError, OSError, OverflowError, TypeError):
                        rejected_count += 1
                    else:
                        yield session
        except sqlite3.Error as error:
            raise ValueError("OpenCode database could not be read") from error
        if rejected_count:
            raise OpencodeParseError([], rejected_count)

    @staticmethod
    def _parse_session(
        source: dict[str, Any],
        messages: list[tuple[dict[str, Any], list[dict[str, Any]]]],
    ) -> Session:
        identity = source["id"]

        events = []
        task = result = None
        has_assistant_usage = False
        tool_call_count = 0

        for message, message_parts in messages:
            message_data = _json_object(message["data"], "message")
            role = message_data.get("role")
            if not isinstance(role, str):
                raise ValueError(f"OpenCode message in session {identity} has no role")
            if role == "assistant" and _has_token_usage(message_data):
                has_assistant_usage = True

            source_message = dict(message)
            for part in message_parts:
                part_data = _json_object(part["data"], "part")
                part_type = part_data.get("type")
                timestamp = _timestamp(part["time_created"])
                if timestamp is None:
                    timestamp = _timestamp(message["time_created"])
                metadata = {"source_record": dict(part), "source_message": source_message}

                if part_type == "text":
                    content = part_data.get("text")
                    if not isinstance(content, str):
                        raise ValueError(f"OpenCode text part in session {identity} has no text")
                    if role == "user":
                        task = task or content or None
                        events.append(SessionEvent(
                            type="user_message", timestamp=timestamp, content=content, metadata=metadata,
                        ))
                    elif role == "assistant":
                        result = content or result
                        events.append(SessionEvent(
                            type="agent_message", timestamp=timestamp, content=content, metadata=metadata,
                        ))
                elif part_type == "tool":
                    tool_name = part_data.get("tool")
                    if not isinstance(tool_name, str):
                        raise ValueError(f"OpenCode tool part in session {identity} has no tool name")
                    call_id = part_data.get("callID")
                    if call_id is not None and not isinstance(call_id, str):
                        raise ValueError(f"OpenCode tool part in session {identity} has an invalid call ID")
                    state = part_data.get("state")
                    if state is None:
                        state = {}
                    elif not isinstance(state, dict):
                        raise ValueError(f"OpenCode tool state in session {identity} is malformed")
                    tool_input = state.get("input")
                    if tool_input is not None and not isinstance(tool_input, dict):
                        raise ValueError(f"OpenCode tool input in session {identity} is malformed")
                    tool_input_data = tool_input or {}
                    command = tool_input_data.get("command", tool_input_data.get("cmd"))
                    if command is not None and not isinstance(command, str):
                        raise ValueError(f"OpenCode tool command in session {identity} is malformed")
                    tool_status = state.get("status")
                    if tool_status is not None and not isinstance(tool_status, str):
                        raise ValueError(f"OpenCode tool status in session {identity} is malformed")
                    state_metadata = state.get("metadata")
                    exit_value = state_metadata.get("exit") if isinstance(state_metadata, dict) else None
                    exit_code = exit_value if type(exit_value) is int else None
                    tool_metadata = dict(
                        metadata, tool_name=tool_name, tool_call_id=call_id,
                        tool_input=tool_input, tool_status=tool_status,
                    )
                    events.append(SessionEvent(
                        type="tool_call", timestamp=timestamp, command=command, metadata=tool_metadata,
                    ))
                    if tool_status == "completed":
                        result_value = state.get("output")
                        result_metadata = dict(tool_metadata, tool_output=result_value)
                    elif tool_status == "error":
                        result_value = state.get("error")
                        result_metadata = dict(tool_metadata, tool_error=result_value)
                    else:
                        result_value = result_metadata = None
                    if result_metadata is not None:
                        if isinstance(result_value, str):
                            content = result_value
                        elif result_value is None:
                            content = None
                        else:
                            content = json.dumps(result_value, ensure_ascii=False, separators=(",", ":"))
                        events.append(SessionEvent(
                            type="tool_result", timestamp=timestamp, command=command, content=content,
                            exit_code=exit_code, metadata=result_metadata,
                        ))
                    tool_call_count += 1

        started_at = _timestamp(source["time_created"])
        if started_at is None:
            raise ValueError(f"OpenCode session {identity} has no creation time")
        ended_at = _timestamp(source["time_updated"])
        token_input = _token_count(source["tokens_input"]) if has_assistant_usage else None
        token_output = _token_count(source["tokens_output"]) if has_assistant_usage else None
        return Session(
            id=identity,
            agent="opencode",
            agent_version=None,
            model=source["model"],
            repository=source["directory"] or "",
            base_commit=None,
            started_at=started_at,
            ended_at=ended_at,
            task=task,
            result=result,
            token_input=token_input,
            token_output=token_output,
            tool_call_count=tool_call_count,
            events=events,
        )


def _json_object(value: Any, record_type: str) -> dict[str, Any]:
    try:
        decoded = json.loads(value) if isinstance(value, (str, bytes, bytearray)) else value
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise ValueError(f"OpenCode {record_type} data is malformed JSON") from error
    if not isinstance(decoded, dict):
        raise ValueError(f"OpenCode {record_type} data must be an object")
    return decoded


def _timestamp(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("OpenCode timestamp must be epoch milliseconds")
    return datetime.fromtimestamp(value / 1000, timezone.utc)


def _has_token_usage(message_data: dict[str, Any]) -> bool:
    tokens = message_data.get("tokens")
    if tokens is None:
        return False
    if not isinstance(tokens, dict):
        raise ValueError("OpenCode assistant token usage must be an object")
    found = False
    for key in ("input", "output"):
        if key in tokens and tokens[key] is not None:
            _token_count(tokens[key])
            found = True
    return found


def _token_count(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("OpenCode token counts must be integers")
    return value
