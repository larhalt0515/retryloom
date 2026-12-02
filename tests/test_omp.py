"""Synthetic-fixture tests for the omp adapter.

All session content below is fabricated. No real omp session transcript is
copied into this test suite.
"""
import json

import pytest

from retryloom.adapters.omp import OmpAdapter


def _records():
    return [
        {"type": "session", "version": 3, "id": "01a00000-0000-7000-8000-000000000001",
         "timestamp": "2026-01-01T00:00:00.000Z", "cwd": "/repo"},
        {"type": "title", "v": 2, "pad": None, "title": "synthetic", "updatedAt": 1767225600000},
        {"type": "model_change", "id": "m0", "parentId": None, "timestamp": "2026-01-01T00:00:01.000Z",
         "model": "fixture-model", "resolvedModelIsFallback": False},
        {"type": "message", "id": "m1", "parentId": None, "timestamp": "2026-01-01T00:00:02.000Z",
         "message": {"role": "user", "content": [{"type": "text", "text": "fix the failing test"}],
                     "timestamp": 1767225602000}},
        {"type": "message", "id": "m2", "parentId": "m1", "timestamp": "2026-01-01T00:00:03.000Z",
         "message": {"role": "assistant", "api": "anthropic-messages", "provider": "anthropic",
                     "model": "fixture-model", "stopReason": "toolUse",
                     "content": [
                         {"type": "thinking", "thinking": "synthetic reasoning"},
                         {"type": "toolCall", "id": "tc1", "name": "bash",
                          "arguments": {"command": "pytest -q"}},
                     ],
                     "usage": {"input": 100, "output": 20, "cacheRead": 5, "cacheWrite": 0,
                               "totalTokens": 125},
                     "timestamp": 1767225603000}},
        {"type": "custom", "customType": "tool_execution_start", "id": "c1", "parentId": "m2",
         "timestamp": "2026-01-01T00:00:04.000Z",
         "data": {"toolCallId": "tc1", "toolName": "bash", "startedAt": "2026-01-01T00:00:04.000Z",
                  "args": {"command": "pytest -q"}}},
        {"type": "message", "id": "m3", "parentId": "m2", "timestamp": "2026-01-01T00:00:05.000Z",
         "message": {"role": "toolResult", "toolCallId": "tc1", "toolName": "bash", "isError": True,
                     "details": {"exitCode": 1, "output": "truncated"},
                     "content": [{"type": "text", "text": "1 failed"}], "timestamp": 1767225605000}},
        {"type": "message", "id": "m4", "parentId": "m3", "timestamp": "2026-01-01T00:00:06.000Z",
         "message": {"role": "assistant", "api": "anthropic-messages", "provider": "anthropic",
                     "model": "fixture-model-2", "stopReason": "stop",
                     "content": [{"type": "text", "text": "the fix landed"}],
                     "usage": {"input": 150, "output": 30, "cacheRead": 0, "cacheWrite": 0,
                               "totalTokens": 180},
                     "timestamp": 1767225606000}},
        {"type": "custom", "customType": "session_exit", "id": "c2", "parentId": "m4",
         "timestamp": "2026-01-01T00:00:07.000Z",
         "data": {"reason": "exit", "kind": "normal", "recordedAt": "2026-01-01T00:00:07.000Z"}},
    ]


def _write(tmp_path, records, name="projsession.jsonl"):
    directory = tmp_path / "proj"
    directory.mkdir(exist_ok=True)
    path = directory / name
    path.write_text("\n".join(json.dumps(record) for record in records))
    return path


def test_full_mapping(tmp_path):
    records = _records()
    path = _write(tmp_path, records)
    adapter = OmpAdapter(tmp_path)
    session = adapter.parse(path)
    assert adapter.discover() == [path]
    assert session.agent == "omp"
    assert session.agent_version == "3"
    assert session.model == "fixture-model-2"
    assert session.task == "fix the failing test"
    assert session.result == "the fix landed"
    assert session.repository == "/repo"
    # omp records no git commit; base_commit is always None.
    assert session.base_commit is None
    assert session.started_at.utcoffset().total_seconds() == 0
    assert session.ended_at is not None
    if session.ended_at is not None:
        assert session.ended_at > session.started_at
    # Per-message usage is summed over assistant messages (100+150, 20+30).
    assert (session.token_input, session.token_output) == (250, 50)
    assert session.tool_call_count == 1
    types = [event.type for event in session.events]
    assert "user_message" in types and "agent_message" in types
    tool_call = next(event for event in session.events if event.type == "tool_call")
    assert tool_call.command == "pytest -q"
    assert tool_call.metadata["tool_name"] == "bash"
    assert tool_call.metadata["tool_call_id"] == "tc1"
    tool_result = next(event for event in session.events if event.type == "tool_result")
    # details.exitCode (observed only on failed bash results) is copied verbatim.
    assert tool_result.exit_code == 1
    # command is backfilled from the matching toolCall by toolCallId.
    assert tool_result.command == "pytest -q"
    assert tool_result.content == "1 failed"
    assert tool_result.metadata["is_error"] is True
    assert tool_result.metadata["tool_call_id"] == "tc1"
    # Unknown/auxiliary records are preserved with provenance.
    assert [event.metadata["source_record"] for event in session.events
            if event.type in {"title", "custom"}] == [records[1], records[5], records[8]]


def test_subdirectory_transcripts_are_not_discovered(tmp_path):
    _write(tmp_path, _records())
    # 派生記録は実構造どおり sessions/<cwd>/<session-dir>/ の3階層目に置かれる。
    sub = tmp_path / "proj" / "2026-01-01T00-00-00-000Z_session"
    sub.mkdir(parents=True)
    (sub / "__advisor.jsonl").write_text(json.dumps({"type": "session"}))
    assert OmpAdapter(tmp_path).discover() == [tmp_path / "proj" / "projsession.jsonl"]


def test_missing_session_record_rejected(tmp_path):
    path = tmp_path / "bad.jsonl"
    path.write_text(json.dumps({"type": "message", "id": "m1", "parentId": None,
                                "timestamp": "2026-01-01T00:00:00.000Z",
                                "message": {"role": "user", "content": []}}))
    with pytest.raises(ValueError, match="session record"):
        OmpAdapter().parse(path)


def test_missing_timestamp_rejected(tmp_path):
    records = [{"type": "session", "version": 3, "id": "x", "cwd": "/repo"}]
    path = _write(tmp_path, records)
    with pytest.raises(ValueError, match="timestamp"):
        OmpAdapter().parse(path)


def test_malformed_line_rejected(tmp_path):
    records = _records()[:1]
    path = tmp_path / "broken.jsonl"
    path.write_text(json.dumps(records[0]) + "\n{broken\n")
    with pytest.raises(ValueError, match="malformed"):
        OmpAdapter().parse(path)


def test_line_content_splitting_keeps_nel_records_intact(tmp_path):
    # omp tool outputs can embed a raw U+0085 (NEL) inside a JSON string.
    # splitlines() would split the physical line there; str.split("\n") does not.
    nel = "a\u0085b"
    # Premise: this data breaks str.splitlines(), so the test cannot pass vacuously.
    assert len(nel.splitlines()) != len(nel.split("\n"))
    record = {"type": "message", "id": "m1", "parentId": None,
              "timestamp": "2026-01-01T00:00:01.000Z",
              "message": {"role": "toolResult", "toolCallId": "tc1", "toolName": "bash",
                          "isError": False, "content": [{"type": "text", "text": nel}],
                          "timestamp": 1767225601000}}
    path = tmp_path / "proj" / "nel.jsonl"
    path.parent.mkdir()
    path.write_text(json.dumps(_records()[0]) + "\n"
                    + json.dumps(record, ensure_ascii=False) + "\n")
    session = OmpAdapter(tmp_path).parse(path)
    result = next(event for event in session.events if event.type == "tool_result")
    assert result.content == "a\u0085b"


def test_sparse_records_stay_nonfatal(tmp_path):
    records = [
        {"type": "session", "version": 3, "id": "s", "timestamp": "2026-01-01T00:00:00.000Z",
         "cwd": "/repo"},
        {"type": "future_record", "unknown": {"anything": 1}},
        {"type": "message", "id": "m1", "parentId": None, "timestamp": "2026-01-01T00:00:02.000Z",
         "message": {"role": "assistant", "content": [{"type": "toolCall", "id": 7, "name": 9,
                                                       "arguments": "not-a-dict"}],
                     "usage": {"input": -5, "output": None}}},
    ]
    session = OmpAdapter(tmp_path).parse(_write(tmp_path, records))
    assert session.task is None and session.result is None
    assert session.base_commit is None
    # Invalid usage values are ignored, never guessed.
    assert session.token_input is None and session.token_output is None
    assert session.tool_call_count == 1
    call = session.events[-1]
    assert call.command is None
    assert call.metadata["tool_name"] is None
    # arguments が dict でない場合は空 dict に正規化される（元の値は source_block に残る）。
    assert call.metadata["tool_input"] == {}
    assert call.metadata["source_block"] == records[-1]["message"]["content"][0]


def test_empty_text_blocks_do_not_create_events(tmp_path):
    records = [
        {"type": "session", "version": 3, "id": "s", "timestamp": "2026-01-01T00:00:00.000Z",
         "cwd": "/repo"},
        {"type": "message", "id": "m1", "parentId": None, "timestamp": "2026-01-01T00:00:01.000Z",
         "message": {"role": "assistant", "content": [], "usage": {"input": 1, "output": 1}}},
        {"type": "message", "id": "m2", "parentId": "m1", "timestamp": "2026-01-01T00:00:02.000Z",
         "message": {"role": "user", "content": [{"type": "image", "url": "x"}]}},
    ]
    session = OmpAdapter(tmp_path).parse(_write(tmp_path, records))
    assert session.task is None
    assert session.token_input == 1
    types = [event.type for event in session.events]
    assert "user_message" not in types and "agent_message" not in types
    assert "image" in types


def test_successful_tool_result_keeps_no_exit_code(tmp_path):
    # Success runs record no details.exitCode on real transcripts; isError=false
    # must never be promoted to exit_code 0.
    records = [
        {"type": "session", "version": 3, "id": "s", "timestamp": "2026-01-01T00:00:00.000Z",
         "cwd": "/repo"},
        {"type": "message", "id": "m1", "parentId": None, "timestamp": "2026-01-01T00:00:01.000Z",
         "message": {"role": "assistant", "content": [
             {"type": "toolCall", "id": "tc1", "name": "bash", "arguments": {"command": "pytest -q"}}],
             "usage": {"input": 1, "output": 1}}},
        {"type": "message", "id": "m2", "parentId": "m1", "timestamp": "2026-01-01T00:00:02.000Z",
         "message": {"role": "toolResult", "toolCallId": "tc1", "toolName": "bash",
                     "isError": False, "details": {},
                     "content": [{"type": "text", "text": "1 passed"}]}},
    ]
    session = OmpAdapter(tmp_path).parse(_write(tmp_path, records))
    result = next(event for event in session.events if event.type == "tool_result")
    assert result.exit_code is None
    assert result.command == "pytest -q"


def test_forked_branches_stay_in_physical_order(tmp_path):
    # omp sessions are an id/parentId tree; this adapter parses physical order and
    # keeps forked branches (regenerated retries) as duplicate events.
    records = [
        {"type": "session", "version": 3, "id": "s", "timestamp": "2026-01-01T00:00:00.000Z",
         "cwd": "/repo"},
        {"type": "message", "id": "m1", "parentId": None, "timestamp": "2026-01-01T00:00:01.000Z",
         "message": {"role": "user", "content": [{"type": "text", "text": "retry me"}]}},
        {"type": "message", "id": "m2a", "parentId": "m1", "timestamp": "2026-01-01T00:00:02.000Z",
         "message": {"role": "assistant", "content": [{"type": "text", "text": "first try"}]}},
        # regenerated retry: same parent m1, later in the file
        {"type": "message", "id": "m2b", "parentId": "m1", "timestamp": "2026-01-01T00:00:03.000Z",
         "message": {"role": "assistant", "content": [{"type": "text", "text": "second try"}]}},
    ]
    session = OmpAdapter(tmp_path).parse(_write(tmp_path, records))
    agent_texts = [event.content for event in session.events if event.type == "agent_message"]
    assert agent_texts == ["first try", "second try"]
    # result is the last physically parsed assistant text.
    assert session.result == "second try"


def test_storage_roundtrip(tmp_path):
    from retryloom.storage.database import connect
    from retryloom.storage.repository import save_session
    session = OmpAdapter(tmp_path).parse(_write(tmp_path, _records()))
    with connect(tmp_path / "retryloom.db") as db:
        save_session(db, session)
        save_session(db, session)
        row = db.execute("SELECT agent, base_commit FROM sessions WHERE id=?", (session.id,)).fetchone()
    assert tuple(row) == ("omp", None)
