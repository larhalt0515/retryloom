from __future__ import annotations

import builtins
import importlib.util
import json
from pathlib import Path
import subprocess

import pytest


SCRIPT = Path("/System/Volumes/Data/Users/hiroeharuto/試作品/reflex-candidate/candidate-20261209/research-tools/design2_collect.py")
SPEC = importlib.util.spec_from_file_location("design2_collect", SCRIPT)
collector = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(collector)


def tree_record(mode: str, kind: str, oid: str, path: str) -> bytes:
    return f"{mode} {kind} {oid}\t{path}".encode("utf-8") + b"\0"


def test_tree_parser_selects_frozen_payload_and_rejects_unsafe_modes() -> None:
    raw = (tree_record("100644", "blob", "a" * 40, "pyproject.toml") +
           tree_record("100755", "blob", "b" * 40, "src/retryloom/tool.py") +
           tree_record("100644", "blob", "c" * 40, "docs/readme.md"))
    assert collector.parse_tree(raw) == [
        ("100644", "a" * 40, "pyproject.toml"),
        ("100755", "b" * 40, "src/retryloom/tool.py"),
    ]
    with pytest.raises(ValueError, match="unsupported"):
        collector.parse_tree(tree_record("120000", "blob", "a" * 40, "src/retryloom/link"))
    for path in ("../escape", "/absolute", "src//empty", "src/./dot", "src/../up"):
        with pytest.raises(ValueError):
            collector.validate_git_path(path.encode())
    with pytest.raises(ValueError, match="NFC"):
        collector.validate_git_path("src/retryloom/e\u0301.py".encode())


def test_tree_parser_rejects_collision_cache_and_separate_manifest() -> None:
    duplicate = tree_record("100644", "blob", "a" * 40, "pyproject.toml") * 2
    with pytest.raises(ValueError, match="duplicate"):
        collector.parse_tree(duplicate)
    collision = (tree_record("100644", "blob", "a" * 40, "pyproject.toml") +
                 tree_record("100644", "blob", "b" * 40, "src/retryloom/A.py") +
                 tree_record("100644", "blob", "c" * 40, "src/retryloom/a.py"))
    with pytest.raises(ValueError, match="colliding"):
        collector.parse_tree(collision)
    for path, message in (("src/retryloom/__pycache__/x.pyc", "cache"),
                          ("src/retryloom/host_supervisor_manifest.json", "manifest")):
        raw = tree_record("100644", "blob", "a" * 40, "pyproject.toml") + tree_record("100644", "blob", "b" * 40, path)
        with pytest.raises(ValueError, match=message):
            collector.parse_tree(raw)


def test_source_collector_reads_only_fixed_git_objects_without_importing_candidate(monkeypatch: pytest.MonkeyPatch) -> None:
    paths = ["src/retryloom/replay/host_boundary.py", "src/retryloom/replay/host_policy.py",
             "src/retryloom/replay/host_protocol.py", "src/retryloom/replay/host_probe.py",
             "src/retryloom/replay/host_supervisor.py", "pyproject.toml"]
    content = {
        path: (b"import os\nPROBE_CHILD_PROGRAM_V1 = 'fixed'\n" if path.endswith("host_probe.py")
               else b"import sys\n" if path.endswith(".py") else b"[project]\nname='fixed'\n")
        for path in paths
    }
    oid_for = {path: f"{index:040x}" for index, path in enumerate(paths, 1)}
    tree = b"".join(tree_record("100644", "blob", oid_for[path], path) for path in paths)

    def fake_git(args: tuple[str, ...], **_: object) -> bytes:
        if args[0] == "rev-parse" and "^{commit}" in args[2]:
            return (collector.COMMIT + "\n").encode()
        if args[0] == "ls-tree":
            assert args[4] == collector.COMMIT
            return tree
        if args[0] == "cat-file" and args[1] == "-s":
            path = next(p for p, oid in oid_for.items() if oid == args[2])
            return str(len(content[path])).encode()
        if args[0] == "cat-file" and args[1] == "blob":
            path = next(p for p, oid in oid_for.items() if oid == args[2])
            return content[path]
        raise AssertionError(f"unexpected git request: {args!r}")

    monkeypatch.setattr(collector, "run_git", fake_git)
    original_import = builtins.__import__

    def guarded_import(name: str, *args: object, **kwargs: object) -> object:
        if name == "retryloom" or name.startswith("retryloom."):
            raise AssertionError("candidate package import attempted")
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", guarded_import)
    outputs = collector.collect_source()
    manifest = json.loads(outputs["program.json"])
    assert manifest["candidate_imported"] is False
    assert manifest["source_commit"] == collector.COMMIT
    assert b"pyproject.toml" in outputs["files.tsv"]
    assert b"untracked" not in outputs["files.tsv"]
    assert manifest["components"]["src/retryloom/replay/host_probe.py"]["fixed_literals"]["PROBE_CHILD_PROGRAM_V1"]["utf8_bytes"] == 5



def test_source_collector_rejects_missing_fixed_commit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(collector, "run_git", lambda *_args, **_kwargs: b"0" * 40)
    with pytest.raises(RuntimeError, match="OID mismatch"):
        collector.collect_source()


def test_u4_static_table_uses_pinned_p_and_c_s_source(monkeypatch: pytest.MonkeyPatch) -> None:
    sources = {
        "src/retryloom/replay/host_probe.py": b'''PROBE_CHILD_PROGRAM_V1 = \"\"\"if v==\"leader_exit\":os.close(1);os.close(2)\nwhile True:time.sleep(60)\nif v in(\"leader_exit\",\"pipe_hold\"):os._exit(0)\nwhile True:time.sleep(60)\"\"\"\n''',
        "src/retryloom/replay/host_supervisor.py": b"stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True, pass_fds=()\nprocess.stdout.fileno()\nos.read(pipe.fileno(), 65536)\n",
        "src/retryloom/replay/host_boundary.py": b"leader = snapshot_process_tree(pid)\n",
    }
    oid_by_path = {path: f"{index:040x}" for index, path in enumerate(sources, 1)}
    source_by_oid = {oid_by_path[path]: content for path, content in sources.items()}

    def fake_git(args: tuple[str, ...], **_: object) -> bytes:
        if args[0] == "rev-parse":
            path = args[-1].split(":", 1)[1]
            return (oid_by_path[path] + "\n").encode()
        if args[0] == "cat-file":
            return source_by_oid[args[-1]]
        raise AssertionError(args)

    monkeypatch.setattr(collector, "run_git", fake_git)
    outputs = collector.static_u4_materials()
    fd_rows = outputs["u4/fd-ownership.tsv"].decode().splitlines()
    assert "fork child closes fd 1 and 2" in fd_rows[1]
    assert "fork child retains fd 1 and 2" in fd_rows[2]
    assert fd_rows[1].split("\t")[3] != "unresolved"
    assert "os._exit(0)" in outputs["u4/causal-order.md"].decode()
    assert b"unresolved" not in outputs["u4/source-evidence.tsv"]

def test_host_probe_uses_only_allowlist_and_records_sdk_support_table(
        monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calls: list[tuple[tuple[str, ...], dict[str, object]]] = []
    sdk = tmp_path / "MacOSX.sdk"
    for header in collector.SDK_HEADERS:
        target = sdk / "usr/include" / header
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(f"fixture:{header}\n".encode())

    def fake_run(argv: tuple[str, ...], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        calls.append((argv, kwargs))
        if argv[0] == "/usr/bin/sw_vers":
            output = b"15.7.3\n" if argv[-1] == "--productVersion" else b"24G419\n"
        elif argv[0] == "/usr/bin/uname":
            output = b"Darwin\n" if argv[-1] == "-r" else b"arm64\n"
        elif argv[0] == "/usr/sbin/sysctl":
            output = b"Darwin Kernel Version fixed\n"
        elif argv[0] == "/usr/bin/id":
            if argv[-1] == "-u":
                output = b"501\n"
            elif argv[-1] == "-g":
                output = b"20\n"
            else:
                output = b"20 80\n"
        elif argv[-1] == "--show-sdk-path":
            output = f"{sdk}\n".encode()
        elif argv[-1] == "--show-sdk-version":
            output = b"SDK-X\n"
        elif argv[-1] == "--show-sdk-build-version":
            output = b"SDK-B\n"
        else:
            output = b"/tmp/clang\n"
        return subprocess.CompletedProcess(argv, 0, stdout=output, stderr=b"")

    monkeypatch.setattr(collector.subprocess, "run", fake_run)
    monkeypatch.setattr(collector, "_fixed_tool_evidence", lambda path: {"path": path, "sha256": "observed"})
    outputs, evidence = collector.host_results()
    report = json.loads(outputs["command-evidence.json"])
    support = outputs["os-source/support-table.tsv"].decode()
    assert len(calls) == len(collector.HOST_COMMANDS)
    assert [call[0] for call in calls] == [argv for _, argv in collector.HOST_COMMANDS]
    assert all(call[1]["timeout"] == 5 and call[1]["shell"] is False for call in calls)
    assert report["host_status"] == "match"
    assert report["sdk"]["version"] == "SDK-X"
    assert all("tool" in record and record["source_oid"] == collector.COMMIT for record in evidence)
    assert "public_definition\tSDK_ABI\trunning_host_support\tobserved_result" in support
    assert "unconfirmed\tnot_measured" in support
    assert outputs["os-source/headers/sys_acl.h"] == b"fixture:sys/acl.h\n"


def test_host_probe_stops_on_mismatch_output_limit_and_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(collector, "_fixed_tool_evidence", lambda path: {"path": path, "sha256": "observed"})
    mismatch_calls: list[tuple[str, ...]] = []

    def mismatch(argv: tuple[str, ...], **_: object) -> subprocess.CompletedProcess[bytes]:
        mismatch_calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, stdout=b"14.0\n" if argv[-1] == "--productVersion" else b"build\n", stderr=b"")

    monkeypatch.setattr(collector.subprocess, "run", mismatch)
    outputs, evidence = collector.host_results()
    assert len(mismatch_calls) == 2
    assert len(evidence) == 2
    assert json.loads(outputs["command-evidence.json"])["host_status"] == "mismatch_or_missing"
    assert b"unresolved" in outputs["os-source/sdk-headers.tsv"]

    def oversized(argv: tuple[str, ...], **_: object) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(argv, 0, stdout=b"x" * (collector.MAX_COMMAND_BYTES + 1), stderr=b"")

    monkeypatch.setattr(collector.subprocess, "run", oversized)
    outputs, evidence = collector.host_results()
    assert evidence[0]["status"] == "output_limit"
    assert len(outputs["product-version.txt"]) == collector.MAX_COMMAND_BYTES

    def timeout(argv: tuple[str, ...], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        raise subprocess.TimeoutExpired(argv, kwargs["timeout"], output=b"partial", stderr=b"timeout")

    monkeypatch.setattr(collector.subprocess, "run", timeout)
    outputs, evidence = collector.host_results()
    assert evidence[0]["status"] == "timeout"
    assert evidence[0]["tool"]["path"] == collector.HOST_COMMANDS[0][1][0]
    assert outputs["product-version.txt"] == b"partial"


def test_layout_planner_keeps_full_unknown_coverage_and_path_boundaries(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_git(args: tuple[str, ...], **_: object) -> bytes:
        if args[0] == "rev-parse":
            return ("a" * 40 + "\n").encode()
        if args[0] == "cat-file":
            return b"import os\n"
        raise AssertionError(args)

    monkeypatch.setattr(collector, "run_git", fake_git)
    outputs = collector.layout_plan()
    matrix = outputs["u1/matrix.tsv"].decode().splitlines()
    assert len(matrix) == 841
    assert all("unresolved" in row for row in matrix[1:])
    path_plan = json.loads(outputs["paths.json"])
    assert path_plan["paths"]["seed_repository"] == "/Volumes/RL/w/repository"
    assert path_plan["paths"]["seed_state_tmp"] == "/Volumes/RL/w/seed-state/tmp"
    proposed = outputs["proposed-paths.tsv"].decode()
    assert "seed_state_tmp\t28\t80\tdesign_fixed" in proposed
    assert "run_generated_name_budget" in proposed
    assert "control_root" in path_plan["paths"] and "canary_template" in path_plan["paths"]
    assert path_plan["paths"]["approval"].endswith("/control/approvals/candidate-20261209.json")
    assert path_plan["paths"]["run_uds_c_template"].endswith("/tmp/.retryloom-probe-<F>/c")
    assert "seed_tmp\t28\tfixed" in outputs["path-bytes.tsv"].decode()
    assert "T_config" in outputs["path-bytes.tsv"].decode()
    assert "planned_not_qualified" in outputs["separation.tsv"].decode()
    assert len(outputs["u2/resources.tsv"].decode().splitlines()) == 9
    assert all("unresolved" in row for row in outputs["u2/tools.tsv"].decode().splitlines()[1:])
    assert "public_definition" not in outputs["u2/imports.tsv"].decode()
    assert len(outputs["u2/tools.tsv"].decode().splitlines()) >= 7
    assert len(outputs["u3/budget.tsv"].decode().splitlines()) == 5
    assert outputs["u3/budget.tsv"].decode().count("\t128\tnot_enumerated") == 4
    boundaries = outputs["tmp-boundaries.tsv"].decode()
    assert "50\t102\tTrue" in boundaries
    assert "51\t103\tTrue" in boundaries
    assert "52\t104\tFalse" in boundaries
    assert b"224\t128 targets\tover_limit_not_used_as_recipe" in outputs["u1/budget.tsv"]
    assert b"not_zero-filled" in outputs["u2/budget.tsv"]
    assert b"contract_unsupported" in outputs["u4/causal-order.md"]


def test_output_reuses_verified_parent_for_multiple_files_and_rejects_symlink(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    output_root = tmp_path / "impl19-001"
    output_root.mkdir(mode=0o700)
    output_root.chmod(0o700)
    monkeypatch.setattr(collector, "E", output_root)
    target = output_root / "host"

    collector._safe_write(target, {
        "os-source/stderr/first.bin": b"first",
        "os-source/stderr/second.bin": b"second",
    })

    stderr_dir = target / "os-source/stderr"
    assert sorted(path.name for path in stderr_dir.iterdir()) == ["first.bin", "second.bin"]
    assert (stderr_dir / "first.bin").read_bytes() == b"first"
    assert (stderr_dir / "second.bin").read_bytes() == b"second"
    assert stderr_dir.stat().st_mode & 0o777 == 0o700

    unsafe_root = tmp_path / "unsafe-impl19-001"
    unsafe_root.mkdir(mode=0o700)
    unsafe_root.chmod(0o700)
    outside = tmp_path / "outside"
    outside.mkdir(mode=0o700)
    (unsafe_root / "host").mkdir(mode=0o700)
    (unsafe_root / "host" / "nested").symlink_to(outside, target_is_directory=True)
    monkeypatch.setattr(collector, "E", unsafe_root)
    with pytest.raises(OSError):
        collector._safe_write(unsafe_root / "host", {"nested/file.bin": b"blocked"})
    assert list(outside.iterdir()) == []


def test_output_is_exclusive_and_a3_baseline_is_fail_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    output_root = tmp_path / "impl17-001"
    output_root.mkdir(mode=0o700)
    output_root.chmod(0o700)
    monkeypatch.setattr(collector, "E", output_root)
    target = output_root / "source"
    collector._safe_write(target, {"one.bin": b"first"})
    with pytest.raises(FileExistsError):
        collector._safe_write(target, {"one.bin": b"replace"})
    host = output_root / "host"
    collector.output_names("host", host, {"product-version.txt": b"15.7.3\n",
                                          "os-source/support-table.tsv": b"unconfirmed\n"})
    assert (host / "product-version.txt").read_bytes() == b"15.7.3\n"
    assert (output_root / "os-source/support-table.tsv").read_bytes() == b"unconfirmed\n"
    assert (output_root / ".host.complete").read_bytes() == b"complete\n"
    with pytest.raises(FileExistsError):
        collector.output_names("host", host, {"product-version.txt": b"replace",
                                              "os-source/support-table.tsv": b"replace"})
    before = list(tmp_path.rglob("*"))
    assert collector.main(["a3-baseline", "--out", str(output_root / "u6-baseline")]) == 2
    assert "outside impl17 scope" in capsys.readouterr().err
    assert list(tmp_path.rglob("*")) == before
    partial_root = tmp_path / "partial-impl17"
    partial_root.mkdir(mode=0o700)
    partial_root.chmod(0o700)
    monkeypatch.setattr(collector, "E", partial_root)
    write_complete = collector._safe_write

    def fail_source_write(out: Path, files: dict[str, bytes]) -> None:
        if out.name == "os-source":
            raise OSError("simulated second output failure")
        write_complete(out, files)

    monkeypatch.setattr(collector, "_safe_write", fail_source_write)
    with pytest.raises(OSError, match="second output failure"):
        collector.output_names("host", partial_root / "host",
                               {"product-version.txt": b"15.7.3\n", "os-source/table.tsv": b"raw\n"})
    assert (partial_root / "host" / "product-version.txt").exists()
    assert not (partial_root / ".host.complete").exists()
