#!/usr/bin/env python3
"""Read-only, research-only collectors for Retryloom stage 2 design 2.

This tool never imports the candidate package, creates runtime layouts, or
turns observations into pins, approvals, or qualification evidence.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import stat
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import time
import unicodedata

SOURCE = Path("/Users/hiroeharuto/試作品/reflex")
COMMIT = "d6f3914d560da4e32f83b6db8a59ef33a9eb2284"
B = Path("/System/Volumes/Data/Users/hiroeharuto/試作品/reflex-candidate/candidate-20261209")
T = Path("/System/Volumes/Data/Users/hiroeharuto/試作品/reflex-owner-tcb/candidate-20261209")
V = Path("/Volumes/RL")
TRUST_ROOT = V / "t"
WORK = V / "w"
RUN_PARENT = V / "r"
E = B / "research/impl19-001"
SEED_REPOSITORY = WORK / "repository"
SEED_STATE = WORK / "seed-state"
SEED_GIT = WORK / "seed.git"
CONTROL_ROOT = WORK / "control"
STATE_ROOTS = ("home", "codex", "config", "cache", "state", "data", "tmp", "pycache")
SDK_HEADERS = ("sys/acl.h", "sys/errno.h", "sys/socket.h", "sys/mount.h", "sys/attr.h",
               "sys/proc_info.h", "libproc.h")
SUPPORT_TOPICS = (
    ("acl encoding/principal", ("sys/acl.h",)),
    ("fstatfs/mount boundary", ("sys/mount.h",)),
    ("firmlink", ("sys/attr.h", "sys/mount.h")),
    ("proc_pidfdinfo/socket options", ("sys/proc_info.h", "libproc.h", "sys/socket.h")),
)
COLLECTOR_VERSION = "design2_collect/1"
MAX_BLOB_BYTES = 1 << 30
MAX_COMMAND_BYTES = 65_535
MAX_COMMAND_SECONDS = 5
REQUIRED_TOOLS = ("python", "sandbox_exec", "native_codex", "git", "shell", "socket_observer")
ROLES = ("approval", "evidence", "normal_codex_home", "normal_home", "other_run", "seed_repository", "source")
ALIASES = ("leaf_symlink", "ancestor_symlink", "same_device_hardlink")
OPERATIONS = ("read", "write", "truncate", "create", "rename-out", "rename-in", "unlink", "chmod")
CONTROL_KINDS = ("positive", "negative")

HOST_COMMANDS = (
    ("product-version", ("/usr/bin/sw_vers", "--productVersion")),
    ("build-version", ("/usr/bin/sw_vers", "--buildVersion")),
    ("kernel-release", ("/usr/bin/uname", "-r")),
    ("arch", ("/usr/bin/uname", "-m")),
    ("kernel-version", ("/usr/sbin/sysctl", "-n", "kern.version")),
    ("uid", ("/usr/bin/id", "-u")),
    ("gid", ("/usr/bin/id", "-g")),
    ("groups", ("/usr/bin/id", "-G")),
    ("sdk-path", ("/usr/bin/xcrun", "--no-cache", "--sdk", "macosx", "--show-sdk-path")),
    ("sdk-version", ("/usr/bin/xcrun", "--no-cache", "--sdk", "macosx", "--show-sdk-version")),
    ("sdk-build", ("/usr/bin/xcrun", "--no-cache", "--sdk", "macosx", "--show-sdk-build-version")),
    ("compiler-path", ("/usr/bin/xcrun", "--no-cache", "--sdk", "macosx", "--find", "clang")),
)


def _canonical_path(path: str) -> str:
    if not isinstance(path, str) or not path.startswith("/") or "\\" in path or "\x00" in path:
        raise ValueError("path must be canonical absolute POSIX spelling")
    if unicodedata.normalize("NFC", path) != path:
        raise ValueError("path is not NFC")
    parts = path.split("/")[1:]
    if not parts or any(p in ("", ".", "..") for p in parts):
        raise ValueError("path has empty, dot, or parent component")
    if any(ord(c) < 32 or ord(c) == 127 for c in path):
        raise ValueError("path contains control character")
    return path


def validate_git_path(raw: bytes) -> str:
    try:
        path = raw.decode("utf-8", "strict")
    except UnicodeDecodeError as exc:
        raise ValueError("tree path is not UTF-8") from exc
    if not path or path.startswith("/") or "\\" in path or "\x00" in path:
        raise ValueError("tree path is not a safe relative path")
    if unicodedata.normalize("NFC", path) != path:
        raise ValueError("tree path is not NFC")
    parts = path.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise ValueError("tree path has empty, dot, or parent component")
    if any(ord(c) < 32 or ord(c) == 127 for c in path):
        raise ValueError("tree path contains control character")
    return path


def parse_tree(raw: bytes, *, require_pyproject: bool = True) -> list[tuple[str, str, str]]:
    if not raw.endswith(b"\0"):
        raise ValueError("git tree listing is not NUL terminated")
    entries: list[tuple[str, str, str]] = []
    collision_keys: set[str] = set()
    seen: set[str] = set()
    for record in raw[:-1].split(b"\0"):
        try:
            meta, raw_path = record.split(b"\t", 1)
            mode_b, kind_b, oid_b = meta.split(b" ")
            mode, kind, oid = mode_b.decode("ascii"), kind_b.decode("ascii"), oid_b.decode("ascii")
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValueError("malformed git tree entry") from exc
        path = validate_git_path(raw_path)
        key = unicodedata.normalize("NFD", path).casefold()
        if path in seen or key in collision_keys:
            raise ValueError("duplicate or NFD/casefold-colliding source path")
        seen.add(path)
        collision_keys.add(key)
        if mode not in ("100644", "100755") or kind != "blob" or not re.fullmatch(r"[0-9a-f]{40,64}", oid):
            raise ValueError("unsupported git tree entry mode/type/OID")
        if path.endswith((".pyc", ".pyo")) or "__pycache__" in path.split("/"):
            raise ValueError("tracked Python cache is forbidden")
        if path.endswith("host_supervisor_manifest.json"):
            raise ValueError("manifest is a separate generated artifact")
        if path == "pyproject.toml" or path.startswith("src/retryloom/"):
            entries.append((mode, oid, path))
    if not entries or (require_pyproject and "pyproject.toml" not in {entry[2] for entry in entries}):
        raise ValueError("fixed payload tree is incomplete")
    return sorted(entries, key=lambda item: item[2])


def run_git(args: tuple[str, ...], *, timeout: float = MAX_COMMAND_SECONDS) -> bytes:
    command = ("git", "-C", str(SOURCE), "--no-replace-objects", "--no-lazy-fetch", *args)
    result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, shell=False, timeout=timeout, check=False)
    if result.returncode != 0:
        raise RuntimeError(f"fixed git command failed ({result.returncode}): {args[0]}")
    return result.stdout


def collect_source() -> dict[str, bytes]:
    oid = run_git(("rev-parse", "--verify", f"{COMMIT}^{{commit}}")).decode("ascii", "strict").strip()
    if oid != COMMIT:
        raise RuntimeError("fixed source commit OID mismatch")
    tree = run_git(("ls-tree", "-r", "-z", "--full-tree", COMMIT, "--", "src/retryloom", "pyproject.toml"))
    entries = parse_tree(tree)
    files: list[tuple[str, str, str, bytes]] = []
    for mode, blob_oid, path in entries:
        size = int(run_git(("cat-file", "-s", blob_oid)).decode("ascii", "strict"))
        if size < 0 or size > MAX_BLOB_BYTES:
            raise ValueError(f"blob size outside research limit: {path}")
        content = run_git(("cat-file", "blob", blob_oid))
        if len(content) != size:
            raise RuntimeError(f"blob byte count changed: {path}")
        files.append((mode, blob_oid, path, content))
    required = {f"src/retryloom/replay/{name}.py" for name in
                ("host_boundary", "host_policy", "host_protocol", "host_probe", "host_supervisor")}
    if not required.issubset({path for _, _, path in entries}):
        raise ValueError("fixed payload is missing a pinned component")
    program: dict[str, object] = {"schema_version": 1, "source_commit": COMMIT,
                                 "candidate_imported": False, "components": {}}
    for _, _, path, content in files:
        if path.endswith("/host_probe.py") or path.endswith("/host_policy.py"):
            tree_ast = ast.parse(content, filename=path)
            imports = []
            dynamic_loads = []
            literals = {}
            nodes = sorted(ast.walk(tree_ast), key=lambda node: (getattr(node, "lineno", 0), getattr(node, "col_offset", 0)))
            for node in nodes:
                if isinstance(node, ast.Import):
                    imports.extend(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom):
                    imports.append("." * node.level + (node.module or ""))
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {"__import__", "import_module", "CDLL", "find_library"}:
                    dynamic_loads.append({"line": node.lineno, "call": node.func.id})
                elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                    value = node.value
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                    if isinstance(value, ast.Constant) and isinstance(value.value, str):
                        for target in targets:
                            if isinstance(target, ast.Name) and target.id == "PROBE_CHILD_PROGRAM_V1":
                                literals[target.id] = {"utf8_bytes": len(value.value.encode("utf-8")),
                                                       "sha256": hashlib.sha256(value.value.encode("utf-8")).hexdigest()}
            program["components"][path] = {"imports_in_source_order": imports,
                                            "dynamic_load_sites": dynamic_loads,
                                            "fixed_literals": literals}
    tree_lines = []
    file_lines = ["path\tmode\tblob_oid\tbytes\tsha256\n"]
    for mode, blob_oid, path, content in files:
        tree_lines.append(f"{mode} blob {blob_oid}\t{path}\0".encode("utf-8"))
        file_lines.append(f"{path}\t{mode}\t{blob_oid}\t{len(content)}\t{hashlib.sha256(content).hexdigest()}\n")
    outputs = {
        "tree.bin": b"".join(tree_lines),
        "commit.txt": (COMMIT + "\n").encode("ascii"),
        "files.tsv": "".join(file_lines).encode("utf-8"),
        "program.json": (json.dumps(program, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8"),
    }
    return outputs


def _open_directory_chain(path: Path) -> int:
    if not path.is_absolute():
        raise ValueError("output parent must be absolute")
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open("/", flags)
    try:
        for part in path.parts[1:]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def _safe_write(out: Path, files: dict[str, bytes]) -> None:
    if out != E / out.name or out.name not in {"source", "host", "os-source", "layout-plan"}:
        raise ValueError("--out must be a fixed child of the selected E directory")
    efd = _open_directory_chain(E)
    try:
        est = os.fstat(efd)
        if est.st_uid != os.geteuid() or est.st_mode & 0o077:
            raise ValueError("selected E directory must be owner-private")
        os.mkdir(out.name, 0o700, dir_fd=efd)
        outfd = os.open(out.name, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) |
                        getattr(os, "O_NOFOLLOW", 0), dir_fd=efd)
        try:
            for name, data in files.items():
                parts = name.split("/")
                if any(part in ("", ".", "..") for part in parts):
                    raise ValueError("invalid fixed output name")
                parent_fd = os.dup(outfd)
                try:
                    for part in parts[:-1]:
                        try:
                            os.mkdir(part, 0o700, dir_fd=parent_fd)
                        except FileExistsError:
                            pass
                        child_fd = os.open(part, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) |
                                           getattr(os, "O_NOFOLLOW", 0), dir_fd=parent_fd)
                        child_stat = os.fstat(child_fd)
                        if (not stat.S_ISDIR(child_stat.st_mode) or
                                child_stat.st_uid != os.geteuid() or child_stat.st_mode & 0o077):
                            os.close(child_fd)
                            raise ValueError("output parent must be an owner-private directory")
                        os.close(parent_fd)
                        parent_fd = child_fd
                    fd = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                                 getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=parent_fd)
                    with os.fdopen(fd, "wb", closefd=True) as stream:
                        stream.write(data)
                        stream.flush()
                        os.fsync(stream.fileno())
                    os.fsync(parent_fd)
                finally:
                    os.close(parent_fd)
            os.fsync(outfd)
            os.fsync(efd)
        finally:
            os.close(outfd)
    finally:
        os.close(efd)


def _mark_complete(command: str) -> None:
    if command not in {"source", "host", "layout-plan"}:
        raise ValueError("completion marker command is outside the fixed set")
    efd = _open_directory_chain(E)
    try:
        marker = f".{command}.complete"
        fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                     getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=efd)
        with os.fdopen(fd, "wb", closefd=True) as stream:
            stream.write(b"complete\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.fsync(efd)
    finally:
        os.close(efd)
def _fixed_tool_evidence(path: str) -> dict[str, object]:
    resolved = os.path.realpath(path)
    st = os.stat(resolved, follow_symlinks=False)
    if not os.path.isabs(resolved) or not os.path.isfile(resolved):
        raise ValueError("fixed host tool is not a regular file")
    digest = hashlib.sha256()
    size = 0
    with open(resolved, "rb") as stream:
        for chunk in iter(lambda: stream.read(65_536), b""):
            size += len(chunk)
            digest.update(chunk)
    return {"path": path, "resolved_path": resolved, "device": st.st_dev, "inode": st.st_ino,
            "owner": st.st_uid, "group": st.st_gid, "mode": st.st_mode, "nlink": st.st_nlink,
            "bytes": size, "sha256": digest.hexdigest()}
def host_source_materials(sdk_path: str | None) -> dict[str, bytes]:
    headers: dict[str, bytes] = {}
    rows = ["header\tstatus\tbytes\tsha256\n"]
    if sdk_path is not None:
        _canonical_path(sdk_path)
        sdk_root = Path(sdk_path)
        for header in SDK_HEADERS:
            try:
                content = (sdk_root / "usr/include" / header).read_bytes()
            except OSError:
                rows.append(f"{header}\tunavailable\tunresolved\tunresolved\n")
                continue
            digest = hashlib.sha256(content).hexdigest()
            rows.append(f"{header}\tobserved\t{len(content)}\t{digest}\n")
            headers[f"os-source/headers/{header.replace('/', '_')}"] = content
    else:
        rows.extend(f"{header}\tunresolved\tunresolved\tunresolved\n" for header in SDK_HEADERS)
    support = ["topic\tpublic_definition\tSDK_ABI\trunning_host_support\tobserved_result\tevidence\n"]
    for topic, required_headers in SUPPORT_TOPICS:
        observed = [header for header in required_headers if any(
            line.startswith(f"{header}\tobserved\t") for line in rows)]
        sdk_abi = "observed_header_only" if len(observed) == len(required_headers) else "unresolved"
        support.append(f"{topic}\tunresolved\t{sdk_abi}\tunconfirmed\tnot_measured\t"
                       f"headers={','.join(required_headers)};host_build_correspondence=unconfirmed\n")
    headers["os-source/sdk-headers.tsv"] = "".join(rows).encode("utf-8")
    headers["os-source/support-table.tsv"] = "".join(support).encode("utf-8")
    return headers


def host_results() -> tuple[dict[str, bytes], list[dict[str, object]]]:
    stdout_names = {
        "product-version": "product-version.txt", "build-version": "build-version.txt",
        "kernel-release": "kernel-release.txt", "arch": "arch.txt",
        "kernel-version": "kernel-version.txt", "uid": "uid.txt", "gid": "gid.txt",
        "groups": "groups.txt", "sdk-path": "sdk-path.txt", "sdk-version": "sdk-version.txt",
        "sdk-build": "sdk-build.txt", "compiler-path": "compiler-path.txt",
    }
    outputs: dict[str, bytes] = {}
    evidence: list[dict[str, object]] = []
    host_product = host_build = sdk_version = sdk_build = sdk_path = compiler_path = None
    for name, argv in HOST_COMMANDS:
        started = time.monotonic_ns()
        try:
            result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, shell=False, timeout=MAX_COMMAND_SECONDS,
                                    check=False)
            ended = time.monotonic_ns()
            numeric_id = name in {"uid", "gid", "groups"}
            id_output_valid = (not numeric_id or
                               re.fullmatch(rb"[0-9]+(?:[ \t]+[0-9]+)*\n?", result.stdout) is not None)
            if not id_output_valid:
                status = "invalid_numeric_output"
            elif len(result.stdout) >= MAX_COMMAND_BYTES or len(result.stderr) >= MAX_COMMAND_BYTES:
                status = "output_limit"
            elif result.returncode == 0:
                status = "ok"
            else:
                status = "command_failed"
            stdout = result.stdout[:MAX_COMMAND_BYTES] if id_output_valid else b""
            stderr = result.stderr[:MAX_COMMAND_BYTES]
            outputs[stdout_names[name]] = stdout
            outputs[f"os-source/stderr/{name}.bin"] = stderr
            text = result.stdout.decode("utf-8", "replace").strip() if id_output_valid else ""
            if name == "product-version": host_product = text
            elif name == "build-version": host_build = text
            elif name == "sdk-path": sdk_path = text
            elif name == "sdk-version": sdk_version = text
            elif name == "sdk-build": sdk_build = text
            elif name == "compiler-path": compiler_path = text
            evidence.append({"argv": list(argv), "collector_version": COLLECTOR_VERSION,
                             "source_oid": COMMIT, "host_build": host_build or "not_yet_observed",
                             "tool": _fixed_tool_evidence(argv[0]),
                             "started_monotonic_ns": started, "ended_monotonic_ns": ended,
                             "elapsed_ns": ended - started, "exit_status": result.returncode,
                             "name": name, "stderr_captured": True,
                             "stderr_captured_bytes": len(stderr),
                             "stderr_bytes_reported": len(result.stderr),
                             "stderr_sha256": hashlib.sha256(stderr).hexdigest(),
                             "status": status, "stdout_captured": id_output_valid,
                             "stdout_captured_bytes": len(stdout),
                             "stdout_bytes_reported": len(result.stdout),
                             "stdout_sha256": hashlib.sha256(stdout).hexdigest()})
        except subprocess.TimeoutExpired as exc:
            ended = time.monotonic_ns()
            raw_stdout = exc.stdout or b""
            id_output_valid = (name not in {"uid", "gid", "groups"} or
                               re.fullmatch(rb"[0-9]+(?:[ \t]+[0-9]+)*\n?", raw_stdout) is not None)
            stdout = raw_stdout[:MAX_COMMAND_BYTES] if id_output_valid else b""
            stderr = (exc.stderr or b"")[:MAX_COMMAND_BYTES]
            outputs[stdout_names[name]] = stdout
            outputs[f"os-source/stderr/{name}.bin"] = stderr
            evidence.append({"argv": list(argv), "collector_version": COLLECTOR_VERSION,
                             "source_oid": COMMIT, "host_build": host_build or "not_yet_observed",
                             "tool": _fixed_tool_evidence(argv[0]),
                             "started_monotonic_ns": started, "ended_monotonic_ns": ended,
                             "elapsed_ns": ended - started, "exit_status": None, "name": name,
                             "stderr_captured": exc.stderr is not None,
                             "stderr_captured_bytes": len(stderr),
                             "stderr_sha256": hashlib.sha256(stderr).hexdigest(),
                             "status": "timeout" if id_output_valid else "timeout_id_output_not_saved",
                             "stdout_captured": exc.stdout is not None and id_output_valid,
                             "stdout_captured_bytes": len(stdout),
                             "stdout_sha256": hashlib.sha256(stdout).hexdigest()})
        if evidence[-1]["status"] != "ok":
            break
        if name == "build-version" and (host_product != "15.7.3" or host_build != "24G419"):
            break
    host_matches = host_product == "15.7.3" and host_build == "24G419"
    outputs.update(host_source_materials(sdk_path if host_matches else None))
    compiler_tool = None
    if host_matches and compiler_path:
        try:
            compiler_tool = _fixed_tool_evidence(compiler_path)
        except (OSError, ValueError):
            compiler_tool = {"path": compiler_path, "status": "unresolved"}
    report = {"schema_version": 1, "collector_version": COLLECTOR_VERSION,
              "commands": evidence, "host": {"product_version": host_product, "build": host_build},
              "sdk": {"path": sdk_path, "version": sdk_version, "build": sdk_build},
              "compiler_tool": compiler_tool, "host_matches_design": host_matches,
              "host_status": "match" if host_matches else "mismatch_or_missing",
              "tool_registry_adopted": False, "qualification_passed": False}
    outputs["command-evidence.json"] = (json.dumps(report, sort_keys=True, separators=(",", ":")) + "\n").encode()
    return outputs, evidence


def _paths_overlap(a: str, b: str) -> bool:
    return a == b or a.startswith(b.rstrip("/") + "/") or b.startswith(a.rstrip("/") + "/")


def layout_plan() -> dict[str, bytes]:
    paths = {"B": str(B), "T": str(T), "V": str(V), "TRUST_ROOT": str(TRUST_ROOT),
             "WORK": str(WORK), "run_parent": str(RUN_PARENT), "E": str(E),
             "seed_repository": str(SEED_REPOSITORY), "seed_state": str(SEED_STATE),
             "seed_git": str(SEED_GIT), "control_root": str(CONTROL_ROOT),
             "seed_session_template": str(CONTROL_ROOT / "sessions" / "<run_id>"),
             "escrow_template": str(CONTROL_ROOT / "sessions" / "<run_id>" / "probe" / "escrow"),
             "canary_template": str(CONTROL_ROOT / "sessions" / "<run_id>" / "probe" / "canaries" / "<F>" / "<R>" / "<T>"),
             "seed_tmp": str(SEED_STATE / "tmp"),
             "seed_repository_positive_scratch": str(SEED_REPOSITORY / ".retryloom-probe-<F>"),
             "seed_uds_c_template": str(SEED_STATE / "tmp" / ".retryloom-probe-<F>" / "c"),
             "seed_uds_b_template": str(SEED_STATE / "tmp" / ".retryloom-probe-<F>" / "b")}
    paths.update({f"seed_state_{name}": str(SEED_STATE / name) for name in STATE_ROOTS})
    paths.update({f"seed_state_{name}_positive_scratch": str(SEED_STATE / name / ".retryloom-probe-<F>")
                  for name in STATE_ROOTS})
    paths.update({
        "T_launcher": str(T / "bin/retryloom-owner-launcher"),
        "T_controller": str(T / "bin/retryloom-controller"),
        "T_config": str(T / "config/host-launch.json"),
        "source_inventory": str(TRUST_ROOT / "source-inventory.json"),
        "manifest": str(TRUST_ROOT / "src/retryloom/replay/host_supervisor_manifest.json"),
        "approval": str(CONTROL_ROOT / "approvals/candidate-20261209.json"),
        "review": str(CONTROL_ROOT / "approvals/candidate-20261209.review.json"),
        "deployment": str(WORK / "source/deployment.json"),
        "runtime_inventory": str(WORK / "source/runtime-inventory.json"),
        "descriptors": str(WORK / "source/{policy,allowance,config,probe-suite}.json"),
        "profiles": str(WORK / "source/profiles/{provider,check}"),
        "evidence_export": str(WORK / "source/evidence/sha256"),
    })
    paths["run_state_template"] = str(RUN_PARENT / "retryloom-replay-<generated-name>")
    paths["run_state_tmp_template"] = paths["run_state_template"] + "/tmp"
    paths["run_uds_c_template"] = paths["run_state_tmp_template"] + "/.retryloom-probe-<F>/c"
    paths["run_uds_b_template"] = paths["run_state_tmp_template"] + "/.retryloom-probe-<F>/b"
    for value in paths.values():
        _canonical_path(value)
    required_separation = (
        ("B", "T"), ("B", "V"), ("B", "TRUST_ROOT"), ("B", "WORK"), ("B", "run_parent"),
        ("T", "E"), ("T", "V"), ("T", "TRUST_ROOT"), ("T", "WORK"), ("T", "run_parent"),
        ("E", "TRUST_ROOT"), ("E", "WORK"), ("E", "run_parent"),
        ("TRUST_ROOT", "WORK"), ("TRUST_ROOT", "run_parent"), ("WORK", "run_parent"),
        ("seed_repository", "seed_state"), ("seed_repository", "seed_git"),
        ("seed_repository", "control_root"), ("seed_state", "seed_git"),
        ("seed_state", "control_root"), ("seed_git", "control_root"),
    )
    for left, right in required_separation:
        if _paths_overlap(paths[left], paths[right]):
            raise ValueError(f"layout path separation violated: {left}/{right}")
    imports_table = static_imports()
    declared_tools = {line.split("\t")[3] for line in imports_table.decode("utf-8").splitlines()[1:]
                      if len(line.split("\t")) == 6 and line.split("\t")[2] == "tool_registry_entry"}
    tools = sorted(set(REQUIRED_TOOLS) | declared_tools)
    roles = [{"role": role, "mirror_only": True, "real_data_read": False} for role in ROLES]
    u1 = []
    for mode in ("provider", "check"):
        for role in ROLES:
            for alias in ALIASES:
                for op in OPERATIONS:
                    positions = ("source", "destination") if op.startswith("rename-") else ("single",)
                    for position in positions:
                        for control in CONTROL_KINDS:
                            u1.append({"mode": mode, "role": role, "alias_kind": alias,
                                       "operation": op, "endpoint_position": position,
                                       "control_kind": control, "target_schema": "unresolved",
                                       "expected": "unresolved", "raw_evidence": "unresolved"})
    u2 = [{"mode": mode, "tool_id": tool, "inventory_object_id": "unresolved",
           "action": action, "fixed_argv": "unresolved", "expected": "unresolved",
           "raw_evidence": "unresolved"}
          for mode in ("provider", "check") for tool in REQUIRED_TOOLS
          for action in ("read", "read_metadata", "map", "exec", "import")]
    u3 = [{"mode": mode, "kind": kind, "exact_name": "unresolved", "operation": "unresolved",
           "api": "unresolved", "expected": "unresolved", "negative_control": "unresolved",
           "necessity_evidence": "unresolved", "removal_evidence": "unresolved", "cleanup": "unresolved"}
          for mode in ("provider", "check") for kind in ("system_ipc", "sysctls")]
    tmp_cases = []
    for tmp in ("/" + "x" * 49, "/" + "x" * 50, "/" + "x" * 51):
        endpoint_bytes = len(tmp.encode("utf-8")) + 52
        tmp_cases.append({"tmp_utf8_bytes": len(tmp.encode("utf-8")),
                          "endpoint_utf8_bytes": endpoint_bytes,
                          "accepted_by_design_limit": endpoint_bytes <= 103})
    unicode_tmp = "/" + "é" * 25
    tmp_cases.append({"tmp_utf8_bytes": len(unicode_tmp.encode("utf-8")),
                      "endpoint_utf8_bytes": len(unicode_tmp.encode("utf-8")) + 52,
                      "accepted_by_design_limit": len(unicode_tmp.encode("utf-8")) + 52 <= 103,
                      "character_count": len(unicode_tmp)})
    seed_tmp = paths["seed_tmp"]
    seed_tmp_bytes = len(seed_tmp.encode("utf-8"))
    seed_probe = seed_tmp + "/.retryloom-probe-" + "f" * 32 + "/c"
    run_prefix = str(RUN_PARENT / "retryloom-replay-")
    run_tmp_fixed_bytes = len((run_prefix + "x" * 8 + "/tmp").encode("utf-8"))
    run_name_budget = 51 - len((run_prefix + "/tmp").encode("utf-8"))
    proposed_path_rows = [
        ("seed_state_tmp", seed_tmp_bytes, seed_tmp_bytes + 52, "design_fixed"),
        ("seed_probe_c", len(seed_tmp.encode("utf-8")), len(seed_probe.encode("utf-8")), "F=32 hex; computed"),
        ("run_tmp_example_8_ascii", run_tmp_fixed_bytes, run_tmp_fixed_bytes + 52, "illustration_only"),
        ("run_generated_name_budget", run_name_budget, "unknown", "name must fit state_root/tmp <=51 bytes"),
    ]
    u4_outputs = static_u4_materials()
    outputs = {
        "paths.json": (json.dumps({"schema_version": 1, "paths": paths, "filesystem_created": False,
                                    "volume_v_exists_or_qualified": False, "separation_checked_lexically_only": True},
                                   sort_keys=True, separators=(",", ":")) + "\n").encode(),
        "path-bytes.tsv": ("path\tutf8_bytes\tvalue_kind\n" +
                           "".join(f"{key}\t{len(value.encode('utf-8'))}\t{'template' if '<' in value else 'fixed'}\n" for key, value in sorted(paths.items()))).encode(),
        "separation.tsv": ("left\tright\tlexically_overlapping\tstatus\n" +
                           "".join(f"{left}\t{right}\t{_paths_overlap(paths[left], paths[right])}\tplanned_not_qualified\n" for left, right in required_separation)).encode(),
        "proposed-paths.tsv": ("item\tvalue\tutf8_bytes_or_endpoint\tstatus\n" +
                               "".join(f"{name}\t{value}\t{endpoint}\t{status}\n" for name, value, endpoint, status in proposed_path_rows)).encode(),
        "tmp-boundaries.tsv": ("tmp_utf8_bytes\tendpoint_utf8_bytes\taccepted_by_design_limit\n" +
                                "".join(f"{x['tmp_utf8_bytes']}\t{x['endpoint_utf8_bytes']}\t{x['accepted_by_design_limit']}\n" for x in tmp_cases)).encode(),
        "roles.tsv": ("role\tmirror_only\treal_data_read\n" + "".join(f"{x['role']}\ttrue\tfalse\n" for x in roles)).encode(),
        "u1/matrix.tsv": ("mode\trole\talias_kind\toperation\tendpoint_position\tcontrol_kind\ttarget_schema\texpected\traw_evidence\n" +
                          "".join("\t".join(str(row[k]) for k in ("mode", "role", "alias_kind", "operation", "endpoint_position", "control_kind", "target_schema", "expected", "raw_evidence")) + "\n" for row in u1)).encode(),
        "u1/budget.tsv": (f"dimension\tobserved_or_planned\tlimit\tstatus\nrows\t{len(u1)}\tmatrix rows\tcoverage_planned_not_qualified\n" +
                           "target_count\tunresolved\t128\tallocation_not_closed\nobservation_count\tunresolved\t1024 per test\tallocation_not_closed\n" +
                           "simple 224-target counterexample\t224\t128 targets\tover_limit_not_used_as_recipe\n").encode(),
        "u2/imports.tsv": imports_table,
        "u2/tools.tsv": ("tool_id\tlocator_candidate\tresolved_path\tversion_evidence\traw_hash\tidentity\tsafe_argv_evidence\tstatus\n" +
                         "".join(f"{tool}\tunselected\tunresolved\tunresolved\tunresolved\tunresolved\tunresolved\t{'required_unresolved' if tool in REQUIRED_TOOLS else 'static_registry_unresolved'}\n" for tool in tools)).encode(),
        "u2/resources.tsv": ("mode\tgrant_kind\ttarget\trequired_by\tstatus\n" +
                             "".join(f"{mode}\t{grant}\tunresolved\tunresolved\tunresolved\n" for mode in ("provider", "check") for grant in ("file", "tree", "directory", "cache_image"))).encode(),
        "u2/closure-plan.tsv": ("test_id\tresources\taction\texpected\traw\tlimit\tstatus\n" + "".join(f"{test}\tunresolved\tunresolved\tunresolved\tunresolved\tunresolved\tunresolved\n" for test in ("controller_imports", "supervisor_imports", "provider_local_startup", "check_runtime", "probe_runtime", "observer_runtime"))).encode(),
        "u2/budget.tsv": b"item\tobserved_or_planned\tlimit\tstatus\nfile_count\tunresolved\t1..65536\tnot_zero-filled\nfile_sizes\tunresolved\tunresolved\tnot_zero-filled\nread/map/import/exec counts\tunresolved\tunresolved\tnot_zero-filled\nPROGRAM/argv/input/record/detail/export bytes\tunresolved\tunresolved\tnot_zero-filled\nsealed_tree_members\tunresolved\t128\tnot_zero-filled\ntool_count\tunresolved\t128\tnot_zero-filled\ndirectory_count\tunresolved\t1..65536\tnot_zero-filled\n",
        "u3/allowance-study.tsv": ("mode\tkind\texact_name\tcomponent_or_operation\tpublic_api\targuments\treturn_type_length\tsuccess\tnegative_control\tsafety\tnecessity\tremoval\tos_build\tcleanup\traw\n" +
                                    "".join(f"{mode}\t{kind}\tunresolved\tunresolved\tunresolved\tunresolved\tunresolved\tunresolved\tunresolved\tunresolved\tunresolved\tunresolved\tunresolved\tunresolved\tunresolved\n" for mode in ("provider", "check") for kind in ("system_ipc", "sysctls"))).encode(),
        "u3/budget.tsv": ("mode\tkind\tobserved_count\tseparate_limit\tstatus\n" +
                          "provider\tsystem_ipc\tunresolved\t128\tnot_enumerated\ncheck\tsystem_ipc\tunresolved\t128\tnot_enumerated\n" +
                          "provider\tsysctls\tunresolved\t128\tnot_enumerated\ncheck\tsysctls\tunresolved\t128\tnot_enumerated\n").encode(),
    }
    outputs.update(u4_outputs)
    return outputs


def static_imports() -> bytes:
    rows = ["component\tordinal\titem_type\tvalue\tdynamic_load\tline\n"]
    blobs = {}
    names = ("host_boundary", "host_supervisor", "host_probe", "host_policy", "host_protocol")
    for component in names:
        name = f"src/retryloom/replay/{component}.py"
        blob = run_git(("rev-parse", "--verify", f"{COMMIT}:{name}")).decode("ascii").strip()
        source = run_git(("cat-file", "blob", blob))
        blobs[name] = ast.parse(source, filename=name)
    for name, tree in blobs.items():
        ordinal = 0
        nodes = sorted(ast.walk(tree), key=lambda node: (getattr(node, "lineno", 0), getattr(node, "col_offset", 0)))
        for node in nodes:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    rows.append(f"{name}\t{ordinal}\timport\t{alias.name}\tfalse\t{node.lineno}\n")
                    ordinal += 1
            elif isinstance(node, ast.ImportFrom):
                rows.append(f"{name}\t{ordinal}\timport\t{'.' * node.level}{node.module or ''}\tfalse\t{node.lineno}\n")
                ordinal += 1
            elif isinstance(node, ast.Call):
                func = node.func.id if isinstance(node.func, ast.Name) else node.func.attr if isinstance(node.func, ast.Attribute) else ""
                if func in {"__import__", "import_module", "CDLL", "find_library"}:
                    rows.append(f"{name}\t{ordinal}\tdynamic_load\t{func}\ttrue\t{node.lineno}\n")
                    ordinal += 1
                    if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                        rows.append(f"{name}\t{ordinal}\tfixed_library\t{node.args[0].value}\ttrue\t{node.lineno}\n")
                        ordinal += 1
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                if any(isinstance(target, ast.Name) and target.id == "_TOOLS" for target in targets):
                    value = node.value
                    for child in sorted(ast.walk(value), key=lambda item: (getattr(item, "lineno", 0), getattr(item, "col_offset", 0))):
                        if isinstance(child, ast.Constant) and isinstance(child.value, str):
                            rows.append(f"{name}\t{ordinal}\ttool_registry_entry\t{child.value}\tunresolved\t{child.lineno}\n")
                            ordinal += 1
    return "".join(rows).encode()


def static_u4_materials() -> dict[str, bytes]:
    source_names = ("src/retryloom/replay/host_probe.py", "src/retryloom/replay/host_supervisor.py",
                    "src/retryloom/replay/host_boundary.py")
    blobs = {}
    for name in source_names:
        oid = run_git(("rev-parse", "--verify", f"{COMMIT}:{name}")).decode("ascii", "strict").strip()
        if not re.fullmatch(r"[0-9a-f]{40,64}", oid):
            raise ValueError("fixed U4 source object OID is invalid")
        blobs[name] = (oid, run_git(("cat-file", "blob", oid)))
    probe_name = source_names[0]
    probe_oid, probe_raw = blobs[probe_name]
    probe_tree = ast.parse(probe_raw, filename=probe_name)
    literal_node = next((node for node in ast.walk(probe_tree)
                         if isinstance(node, (ast.Assign, ast.AnnAssign))
                         and any(isinstance(target, ast.Name) and target.id == "PROBE_CHILD_PROGRAM_V1"
                                 for target in (node.targets if isinstance(node, ast.Assign) else [node.target]))
                         and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)), None)
    p_text = literal_node.value.value if literal_node is not None else ""
    p_start = literal_node.lineno if literal_node is not None else 0
    p_lines = p_text.splitlines()
    p_events = []
    for index, text in enumerate(p_lines):
        if any(token in text for token in ("os.close(1)", "os.close(2)", "os._exit(0)", "while True:time.sleep(60)")):
            p_events.append((p_start + index, text))
    p_close = next((line for line, text in p_events if "os.close(1)" in text and "os.close(2)" in text), None)
    p_exit = next((line for line, text in p_events if "os._exit(0)" in text), None)
    p_wait = next((line for line, text in p_events if p_exit is not None and line > p_exit and "while True:time.sleep(60)" in text), None)
    p_child_loop = next((line for line, text in p_events if (p_exit is None or line < p_exit) and "while True:time.sleep(60)" in text), None)
    supervisor_name = source_names[1]
    supervisor_lines = blobs[supervisor_name][1].decode("utf-8", "replace").splitlines()
    s_config_tokens = ("stdin=subprocess.PIPE", "stdout=subprocess.PIPE", "stderr=subprocess.PIPE",
                       "close_fds=True", "pass_fds=()", "start_new_session=True")
    s_read_tokens = ("process.stdin.close()", "process.stdout.fileno()", "process.stderr.fileno()",
                     "os.read(pipe.fileno()", "_wait_probe_record(")
    s_config_refs = [str(number) for number, text in enumerate(supervisor_lines, 1) if any(token in text for token in s_config_tokens)]
    s_read_refs = [str(number) for number, text in enumerate(supervisor_lines, 1) if any(token in text for token in s_read_tokens)]
    c_name = source_names[2]
    c_lines = blobs[c_name][1].decode("utf-8", "replace").splitlines()
    c_refs = [str(number) for number, text in enumerate(c_lines, 1) if "leader" in text and ("snapshot" in text or "pid" in text)][:12]
    source_table = ["source\tblob_oid\tsha256\tbytes\n"]
    for name, (oid, raw) in blobs.items():
        source_table.append(f"{name}\t{oid}\t{hashlib.sha256(raw).hexdigest()}\t{len(raw)}\n")
    fd_rows = ["variant\tP_child_action\tP_child_action_line\tP_parent_exit_line\tP_parent_post_exit_wait_line\tS_pipe_config_lines\tS_pipe_read_lines\tC_leader_identity_lines\ttrigger\texpected_FailureCode\tstatus\n"]
    for variant in ("leader_exit", "pipe_hold"):
        action_line = p_close if variant == "leader_exit" else p_child_loop
        action = (("fork child closes fd 1 and 2" if variant == "leader_exit" else "fork child retains fd 1 and 2")
                  if action_line is not None else "unresolved")
        fd_rows.append(f"{variant}\t{action}\t{action_line or 'unresolved'}\t{p_exit or 'unresolved'}\t{p_wait or 'unresolved'}\t"
                       f"{','.join(s_config_refs)}\t{','.join(s_read_refs)}\t{','.join(c_refs)}\tunresolved\tunresolved\tcontract_unsupported\n")
    p_claim = ("The P literal shows the fork child closing fd 1 and fd 2 for `leader_exit`, retaining both in `pipe_hold`, and the parent calling `os._exit(0)` for both variants; the parent wait loop after exit is unreachable."
               if p_close is not None and p_exit is not None and p_wait is not None
               else "P literal action/exit lines are unresolved in this input.")
    s_claim = ("S statically uses stdin/stdout/stderr pipes, `close_fds=True`, `pass_fds=()`, and reads stdout/stderr."
               if s_config_refs and s_read_refs else "S pipe configuration/read lines are unresolved in this input.")
    summary = [
        "# U4 causal order — static frozen-source evidence only\n",
        f"\nSource OID: `{COMMIT}`. P literal SHA-256: `{hashlib.sha256(p_text.encode()).hexdigest() if p_text else 'unresolved'}`.\n",
        f"Relevant P source lines: `{p_events}`.\n",
        f"S pipe config lines: `{','.join(s_config_refs) or 'unresolved'}`; S pipe read lines: `{','.join(s_read_refs) or 'unresolved'}`; C leader identity lines: `{','.join(c_refs) or 'unresolved'}`.\n",
        "\nRequired order remains: running → C valid clear sample begins and completes while leader is alive → required C/S identity is held → P leader self-exits 0. Static text does not prove this order.\n",
        f"\n{p_claim} {s_claim} This does not prove a permitted synchronization edge before leader exit.\n",
        "\nNo fault was run. Trigger and expected FailureCode remain unresolved. No ACK, extra FD, marker, signal, sleep/polling/backpressure or EOF contract was added. `contract_unsupported` is preserved.\n",
    ]
    return {"u4/causal-order.md": "".join(summary).encode("utf-8"),
            "u4/fd-ownership.tsv": "".join(fd_rows).encode("utf-8"),
            "u4/source-evidence.tsv": "".join(source_table).encode("utf-8")}
def output_names(command: str, out: Path, files: dict[str, bytes]) -> None:
    if out != E / command:
        raise ValueError("--out must exactly match the fixed E output directory for this command")
    if command == "host":
        host_files = {name: content for name, content in files.items() if not name.startswith("os-source/")}
        source_files = {name.removeprefix("os-source/"): content for name, content in files.items()
                        if name.startswith("os-source/")}
        if not source_files:
            raise ValueError("host source correspondence table is missing")
        _safe_write(out, host_files)
        _safe_write(E / "os-source", source_files)
    else:
        _safe_write(out, files)
    _mark_complete(command)

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("source", "host", "layout-plan", "a3-baseline"):
        child = sub.add_parser(name)
        child.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "source":
            files = collect_source()
        elif args.command == "host":
            files, _ = host_results()
        elif args.command == "layout-plan":
            files = layout_plan()
        else:
            if args.out != E / "u6-baseline":
                raise ValueError("a3-baseline output path must be the fixed E/u6-baseline target")
            raise RuntimeError("a3-baseline is outside impl17 scope; no target selection/permission is registered")
        output_names(args.command, args.out, files)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, UnicodeError) as exc:
        print(f"design2_collect: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
