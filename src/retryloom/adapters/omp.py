"""Read-only normalization of omp (oh-my-pi) session JSONL transcripts.

omp stores one JSONL per session under ``~/.omp/agent/sessions/<encoded-cwd>/``
(flat main transcripts) plus derived per-session subdirectories (advisor runs,
bash logs) that also contain ``*.jsonl``. Only flat main transcripts are
discovered; subdirectory transcripts belong to separate subagent/advisor
sessions with their own session records and are out of scope for this adapter.

Mapping (source: USABILITY_DIAGNOSIS_20261201.md §6.2, verified against the
bundled @oh-my-pi type definitions):

- ``session`` record            -> Session metadata (id, cwd, started_at)
- user message                  -> task (first) + ``user_message`` event
- assistant text content        -> result (last) + ``agent_message`` event
- assistant ``toolCall`` block  -> ``tool_call`` event (command from arguments)
- ``toolResult`` message        -> ``tool_result`` event. ``details.exitCode`` is
                                   copied verbatim when present (observed only on
                                   failed bash results; successful runs and
                                   background launches record no exit code, so a
                                   missing exit code is never inferred to 0 from
                                   ``isError``). ``command`` is backfilled from the
                                   matching ``toolCall`` by ``toolCallId``.
- assistant ``usage``           -> token_input/token_output summed over assistant
                                   messages (omp usage is per-message, not
                                   cumulative; ``model_usage`` records are a
                                   parallel per-purpose ledger and are ignored)
- thinking blocks               -> preserved as events with the source record

Chain model: sessions are an id/parentId tree with a leaf pointer. This adapter
parses records in physical file order and does not resolve the chain; forked
branches (retries, side records) are all kept as events. On real transcripts,
fork points are dominated by non-chain ``model_usage``/``custom`` records and
regenerated message retries, so linear order matches the primary chain except
for regenerated retries, which remain visible as duplicate user/agent messages.

base_commit is always None: omp session records carry no git commit
(observed across all sampled session records). Replay therefore requires a
user-provided base_commit; learn-style analysis works without one.

Source records are preserved verbatim in ``event.metadata["source_record"]``.
"""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from retryloom.models import Session, SessionEvent


def _time(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _block_text(content: object) -> str | None:
    """Join text blocks; non-text content (thinking, toolCall, images) is skipped."""
    if isinstance(content, str):
        return content or None
    if isinstance(content, list):
        text = "\n".join(
            block["text"] for block in content
            if isinstance(block, dict) and block.get("type") == "text"
            and isinstance(block.get("text"), str)
        )
        return text or None
    return None


class OmpAdapter:
    """Parse omp agent session JSONL into the canonical Session model."""

    def __init__(self, sessions_root: Path | None = None):
        self.sessions_root = sessions_root or Path.home() / ".omp" / "agent" / "sessions"

    def discover(self) -> list[Path]:
        """Main transcripts only: top-level *.jsonl, not subdirectory derivatives."""
        if self.sessions_root.is_symlink():
            raise ValueError("omp discovery root must not be a symlink")
        return sorted(
            path for path in self.sessions_root.glob("*/*.jsonl")
            if path.is_file() and not path.is_symlink()
        )

    def parse(self, path: Path) -> Session:
        raw = path.read_bytes()
        records: list[dict] = []
        for index, line in enumerate(raw.decode("utf-8", errors="replace").split("\n")):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except ValueError:
                raise ValueError(f"omp session line {index + 1} is malformed JSON") from None
            if not isinstance(record, dict):
                raise ValueError(f"omp session line {index + 1} is not an object")
            records.append(record)
        if not records:
            raise ValueError("omp session must contain records")

        meta = next((record for record in records if record.get("type") == "session"), None)
        if meta is None or not isinstance(meta.get("cwd"), str) or not meta.get("cwd"):
            raise ValueError("omp session requires a session record with cwd")
        started_at = _time(meta.get("timestamp"))
        if started_at is None:
            raise ValueError("omp session requires a valid session timestamp")

        events: list[SessionEvent] = []
        task = result = model = version = None
        token_input = token_output = None
        tool_calls = 0
        tool_commands: dict[str, str] = {}
        timestamps: list[datetime] = []

        for index, record in enumerate(records):
            kind = record.get("type", "unknown")
            if not isinstance(kind, str):
                kind = "unknown"
            timestamp = _time(record.get("timestamp"))
            if timestamp is not None:
                timestamps.append(timestamp)
            metadata = {"source_record": record, "source_index": index}
            message = record.get("message")
            message = message if isinstance(message, dict) else {}

            if kind == "session":
                if isinstance(record.get("version"), int):
                    version = str(record["version"])
                continue

            if kind == "message":
                role = message.get("role")
                if role == "toolResult":
                    tool_call_id = message.get("toolCallId")
                    tool_call_id = tool_call_id if isinstance(tool_call_id, str) else None
                    name = message.get("toolName")
                    name = name if isinstance(name, str) else None
                    is_error = message.get("isError")
                    # details.exitCode is recorded verbatim when present. On real
                    # transcripts it appears only on failed bash results; a missing
                    # exit code is never inferred to 0 from isError.
                    details = message.get("details")
                    details = details if isinstance(details, dict) else {}
                    exit_code = details.get("exitCode")
                    exit_code = exit_code if isinstance(exit_code, int) and not isinstance(exit_code, bool) else None
                    command = tool_commands.get(tool_call_id) if tool_call_id else None
                    events.append(SessionEvent(
                        type="tool_result", timestamp=timestamp, exit_code=exit_code,
                        command=command, content=_block_text(message.get("content")),
                        metadata=dict(metadata, tool_call_id=tool_call_id, tool_name=name, is_error=is_error),
                    ))
                    continue

                blocks = message.get("content")
                blocks = blocks if isinstance(blocks, list) else []
                for block in blocks:
                    if not isinstance(block, dict):
                        continue
                    block_type = block.get("type")
                    if block_type == "toolCall":
                        tool_calls += 1
                        call_id = block.get("id")
                        call_id = call_id if isinstance(call_id, str) else None
                        name = block.get("name")
                        name = name if isinstance(name, str) else None
                        arguments = block.get("arguments")
                        arguments = arguments if isinstance(arguments, dict) else {}
                        command = arguments.get("command")
                        if call_id is not None and isinstance(command, str):
                            tool_commands[call_id] = command
                        events.append(SessionEvent(
                            type="tool_call", timestamp=timestamp,
                            command=command if isinstance(command, str) else None,
                            metadata=dict(metadata, tool_name=name, tool_call_id=call_id, tool_input=arguments, source_block=block),
                        ))
                    elif block_type == "text":
                        text = block.get("text")
                        text = text if isinstance(text, str) else None
                        if role == "user":
                            task = task or text
                            events.append(SessionEvent(type="user_message", timestamp=timestamp, content=text, metadata=metadata))
                        elif role == "assistant":
                            if text:
                                result = text
                                events.append(SessionEvent(type="agent_message", timestamp=timestamp, content=text, metadata=metadata))
                    else:
                        # thinking / image / unknown blocks: preserved with provenance.
                        events.append(SessionEvent(type=str(block_type) if isinstance(block_type, str) else "unknown_block", timestamp=timestamp, metadata=dict(metadata, source_block=block)))

                if role == "assistant":
                    model = message.get("model") or model
                    # omp usage is per-message (input resets across turns on real
                    # transcripts), so the session total is the sum over messages.
                    usage = message.get("usage")
                    if isinstance(usage, dict):
                        token_in = usage.get("input")
                        token_out = usage.get("output")
                        if isinstance(token_in, int) and not isinstance(token_in, bool) and token_in >= 0:
                            token_input = (token_input or 0) + token_in
                        if isinstance(token_out, int) and not isinstance(token_out, bool) and token_out >= 0:
                            token_output = (token_output or 0) + token_out
                continue

            # session / message 以外（title, model_change, compaction, custom 等）は
            # source_record 付きのイベントとして保持する。
            events.append(SessionEvent(type=kind, timestamp=timestamp, metadata=metadata))

        if not timestamps:
            raise ValueError("omp session requires at least one record timestamp")
        ended_at = timestamps[-1] if timestamps[-1] != started_at else None
        return Session(
            id=str(meta.get("id") or path.stem), agent="omp", agent_version=version,
            model=model, repository=meta["cwd"], base_commit=None,
            started_at=started_at, ended_at=ended_at, task=task, result=result,
            token_input=token_input, token_output=token_output,
            tool_call_count=tool_calls, events=events,
        )
