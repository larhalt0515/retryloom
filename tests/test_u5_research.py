"""Synthetic-only tests for the U5 research reader (design3 §10 U5-R1/R2).

No native libSystem call is made: every ACL/mount/attribute API is a fake.  The
walk runs against isolated pytest tmp directories only.  Nothing here is native
qualification evidence.
"""

from __future__ import annotations

import errno
import json
import os
import stat
import struct
import types
import unicodedata

import pytest

from retryloom.replay import u5_research as u5

def fake_acl_bytes(entries, flags):
    return struct.pack("<I", flags) + b"".join(
        struct.pack("<b", tag) + guid + struct.pack("<QI", permissions, entry_flags)
        for tag, guid, permissions, entry_flags in entries)


A0 = fake_acl_bytes((), 0)
A1 = fake_acl_bytes([(u5.ACL_EXTENDED_ALLOW, u5.GUID_OWNER,
                      u5.PERM_BITS["READ_ATTRIBUTES"], 0)], 0)
REFS = u5.AclReferences(a0=A0, a1=A1)
ALLOW, DENY = u5.ACL_EXTENDED_ALLOW, u5.ACL_EXTENDED_DENY
P = u5.PERM_BITS
OWNER, EVERYBODY = u5.GUID_OWNER, u5.GUID_EVERYBODY
DEFAULT_FSID = (0x1000013, 0x1A)
MNT_OK = 0x00001000 | 0x00008000 | 0x00800000  # LOCAL | DOVOLFS | JOURNALED


# --------------------------------------------------------------------------- fakes

class FakeAcl:
    def __init__(self, entries=(), flags=0, *, null_errno=None, size=None,
                 copy_return=None, flag_null=False, entry_fail_at=None,
                 qualifier_fail_at=None, enumeration_limit=None, enumeration_entries=None,
                 rebuild_failures=None, rebuild_exceptions=None, raw=None):
        self.entries, self.flags = list(entries), flags
        self.enumeration_entries = list(
            self.entries if enumeration_entries is None else enumeration_entries)
        self.enumeration_limit = enumeration_limit
        self.raw = fake_acl_bytes(self.entries, flags) if raw is None else raw
        self.null_errno, self.size, self.copy_return = null_errno, size, copy_return
        self.flag_null, self.entry_fail_at = flag_null, entry_fail_at
        self.qualifier_fail_at = qualifier_fail_at
        self.rebuild_failures = rebuild_failures or {}
        self.rebuild_exceptions = set(rebuild_exceptions or ())


class FakeWorkingAcl:
    def __init__(self):
        self.entries = []
        self.flags = 0


def pad(text: str, size: int) -> bytes:
    data = text.encode()
    return data + b"\0" * (size - len(data))


def statfs(fsid=DEFAULT_FSID, flags=MNT_OK, mnton="/", mntfrom="/dev/disk3s1s1",
           fstype="apfs", owner=0):
    return {"fsid": fsid, "owner": owner, "type": 26, "flags": flags, "fssubtype": 0,
            "fstypename": pad(fstype, 16), "mntonname": pad(mnton, 1024),
            "mntfromname": pad(mntfrom, 1024)}


OTHER_MOUNT = statfs(fsid=(0x1000014, 0x1A), mnton="/System/Volumes/Data",
                     mntfrom="/dev/disk3s5")


def pack_attr(*, fsid=DEFAULT_FSID, objtype=u5.VDIR, flags=0, fileid=1, parentid=2,
              path="/x", realdev=0x1000013, realfsid=DEFAULT_FSID,
              returned_common=u5.ATTR_CMN_RETURNED_ATTRS | u5.REQUIRED_COMMON,
              returned_fork=u5.REQUIRED_FORK, size=u5.ATTR_BUFFER_SIZE,
              length_delta=0, ref_offset_delta=0, path_bytes=None, ref_length=None):
    fixed = b""
    order = [(u5.ATTR_CMN_FSID, struct.pack("<ii", *fsid)),
             (u5.ATTR_CMN_OBJTYPE, struct.pack("<I", objtype)),
             (u5.ATTR_CMN_FLAGS, struct.pack("<I", flags)),
             (u5.ATTR_CMN_FILEID, struct.pack("<Q", fileid)),
             (u5.ATTR_CMN_PARENTID, struct.pack("<Q", parentid))]
    for bit, data in order:
        if returned_common & bit:
            fixed += data
    payload = path_bytes if path_bytes is not None else path.encode() + b"\0"
    ref_pos = None
    if returned_fork & u5.ATTR_CMNEXT_NOFIRMLINKPATH:
        ref_pos = u5.ATTR_HEADER_BYTES + len(fixed)
        fixed += b"REF!"  # placeholder
        fixed += b"LEN!"
    if returned_fork & u5.ATTR_CMNEXT_REALDEVID:
        fixed += struct.pack("<i", realdev)
    if returned_fork & u5.ATTR_CMNEXT_REALFSID:
        fixed += struct.pack("<ii", *realfsid)
    data_start = u5.ATTR_HEADER_BYTES + len(fixed)
    body = fixed + payload + b"\0" * ((-len(payload)) % 4)
    if ref_pos is not None:
        rel = ref_pos - u5.ATTR_HEADER_BYTES
        reference = struct.pack("<iI", data_start - ref_pos + ref_offset_delta,
                                len(payload) if ref_length is None else ref_length)
        body = body[:rel] + reference + body[rel + 8:]
    length = u5.ATTR_HEADER_BYTES + len(body)
    header = struct.pack("<I5I", length + length_delta, returned_common, 0, 0, 0, returned_fork)
    buffer = header + body
    return buffer + b"\0" * (size - len(buffer))


class FakeLibSystem:
    """Synthetic stand-in for LibSystemAdapter.  Per-object config keyed by st_ino."""

    def __init__(self):
        self.acl_default = FakeAcl()
        self.acl_by_ino: dict[int, FakeAcl] = {}
        self.statfs_default = statfs()
        self.statfs_by_ino: dict[int, dict] = {}
        self.statfs_after: dict[int, dict] = {}
        self.fstatfs_error = None
        self.table = [statfs(), OTHER_MOUNT]
        self.table_error = None
        self.attr_buffer = None
        self.attr_error = None
        self.attr_by_ino: dict[int, dict] = {}
        self.path_by_ino: dict[int, str] = {}
        self.parent_by_ino: dict[int, int] = {}
        self.on_attr = None
        self.acl_calls: list[int | None] = []
        self.calls: dict[int, int] = {}
        self.handles: dict[int, list] = {}
        self._next = 0x1000
        self.freed: list[int] = []
        self.rebuild_failures: dict = {}
        self.rebuild_exceptions: set = set()

    def _ino(self, fd):
        try:
            return os.fstat(fd).st_ino
        except OSError:
            return None

    def _new(self, kind, value):
        handle = self._next
        self._next += 16
        self.handles[handle] = [kind, value, -1]
        return handle

    # ACL ----------------------------------------------------------------
    def _failure(self, operation):
        return self.rebuild_failures.get(operation)

    def acl_get_fd_np(self, fd, acl_type):
        self.acl_calls.append(self._ino(fd))
        assert acl_type == u5.ACL_TYPE_EXTENDED
        spec = self.acl_by_ino.get(self._ino(fd), self.acl_default)
        self.rebuild_failures = spec.rebuild_failures
        self.rebuild_exceptions = spec.rebuild_exceptions
        if spec.null_errno is not None:
            return None, spec.null_errno
        return self._new("acl", spec), 0

    def acl_size(self, handle):
        value = self.handles[handle][1]
        if isinstance(value, FakeWorkingAcl):
            failure = self._failure("acl_size")
            return failure if failure is not None else (len(fake_acl_bytes(value.entries, value.flags)), 0)
        return (value.size if value.size is not None else len(value.raw)), 0

    def acl_copy_ext(self, handle, size):
        value = self.handles[handle][1]
        if isinstance(value, FakeWorkingAcl):
            failure = self._failure("acl_copy_ext")
            if failure is not None:
                return failure[0], failure[1], b""
            data = fake_acl_bytes(value.entries, value.flags)
            return size, 0, (data + b"\0" * size)[:size]
        copied = value.copy_return if value.copy_return is not None else size
        data = (value.raw + b"\0" * size)[:size]
        return copied, 0, data

    def acl_free_with_errno(self, obj):
        value = self.handles[obj][1]
        operation = "acl_free_rebuilt" if isinstance(value, FakeWorkingAcl) else "acl_free"
        if operation in self.rebuild_exceptions:
            raise OSError("synthetic acl_free exception")
        failure = self._failure(operation)
        if failure is not None:
            return failure
        self.freed.append(obj)
        return 0, 0

    def acl_free(self, obj):
        return self.acl_free_with_errno(obj)[0]

    def acl_get_entry(self, handle, entry_id):
        record = self.handles[handle]
        value = record[1]
        record[2] = 0 if entry_id == u5.ACL_FIRST_ENTRY else record[2] + 1
        index = record[2]
        if isinstance(value, FakeWorkingAcl):
            entries = value.entries
            limit = len(entries)
        else:
            entries = value.enumeration_entries
            limit = len(entries) if value.enumeration_limit is None else min(
                value.enumeration_limit, len(entries))
            if value.entry_fail_at == index:
                return -1, errno.EIO, None
        if index >= limit:
            return -1, errno.EINVAL, None
        return 0, 0, self._new("entry", (value, index))

    def _entry(self, value, index):
        return value.entries[index] if isinstance(value, FakeWorkingAcl) else \
            value.enumeration_entries[index]

    def acl_get_tag_type(self, entry):
        value, index = self.handles[entry][1]
        return 0, 0, self._entry(value, index)[0]

    def acl_get_flagset_mask(self, obj):
        kind, value, _ = self.handles[obj]
        if kind == "acl":
            if isinstance(value, FakeWorkingAcl):
                return 0, 0, True, value.flags
            if value.flag_null:
                return 0, 0, False, None
            return 0, 0, True, value.flags
        spec, index = value
        return 0, 0, True, self._entry(spec, index)[3]

    def acl_get_permset_mask(self, entry):
        spec, index = self.handles[entry][1]
        return 0, 0, self._entry(spec, index)[2]

    def acl_get_qualifier(self, entry):
        spec, index = self.handles[entry][1]
        if isinstance(spec, FakeAcl) and spec.qualifier_fail_at == index:
            return None, errno.ENOMEM, None, None
        failure = self._failure("acl_free_qualifier")
        if failure is not None:
            return self._entry(spec, index)[1], 0, failure[0], failure[1]
        return self._entry(spec, index)[1], 0, 0, 0

    def acl_init(self, count):
        failure = self._failure("acl_init")
        if failure is not None:
            return None, failure[1]
        return self._new("acl", FakeWorkingAcl()), 0

    def acl_create_entry_np(self, acl, entry_id):
        assert entry_id == u5.ACL_LAST_ENTRY
        if "acl_create_entry_np" in self.rebuild_exceptions:
            raise RuntimeError("synthetic rebuild exception")
        failure = self._failure("acl_create_entry_np")
        if failure is not None:
            return failure[0], failure[1], acl, None
        value = self.handles[acl][1]
        entry_value = [None, None, None, None]
        value.entries.append(entry_value)
        entry = self._new("entry", (value, len(value.entries) - 1))
        return 0, 0, acl, entry

    def acl_set_tag_type(self, entry, tag):
        failure = self._failure("acl_set_tag_type")
        if failure is not None:
            return failure[0], failure[1]
        value, index = self.handles[entry][1]
        self._entry(value, index)[0] = tag
        return 0, 0

    def acl_set_qualifier(self, entry, guid):
        failure = self._failure("acl_set_qualifier")
        if failure is not None:
            return failure[0], failure[1]
        value, index = self.handles[entry][1]
        self._entry(value, index)[1] = bytes(guid)
        return 0, 0

    def acl_set_permset_mask(self, entry, mask):
        failure = self._failure("acl_set_permset_mask_np")
        if failure is not None:
            return failure[0], failure[1], "acl_set_permset_mask_np", True
        value, index = self.handles[entry][1]
        self._entry(value, index)[2] = mask
        return 0, 0, "acl_set_permset_mask_np", True

    def acl_clear_acl_flags(self, acl):
        failure = self._failure("acl_get_flagset_np")
        if failure is not None:
            return failure[0], failure[1], "acl_get_flagset_np", False
        failure = self._failure("acl_clear_flags_np")
        if failure is not None:
            return failure[0], failure[1], "acl_clear_flags_np", True
        self.handles[acl][1].flags = 0
        return 0, 0, "acl_clear_flags_np", True

    def acl_add_acl_flag(self, acl, flag):
        failure = self._failure("acl_add_get_flagset_np")
        if failure is not None:
            return failure[0], failure[1], "acl_get_flagset_np", False
        failure = self._failure("acl_add_flag_np")
        if failure is not None:
            return failure[0], failure[1], "acl_add_flag_np", True
        failure = self._failure("acl_set_flagset_np")
        if failure is not None:
            return failure[0], failure[1], "acl_set_flagset_np", True
        self.handles[acl][1].flags |= flag
        return 0, 0, "acl_set_flagset_np", True

    def acl_set_entry_flags(self, entry, mask):
        failure = self._failure("acl_set_entry_get_flagset_np")
        if failure is not None:
            return failure[0], failure[1], "acl_get_flagset_np", False
        failure = self._failure("acl_set_entry_clear_flags_np")
        if failure is not None:
            return failure[0], failure[1], "acl_clear_flags_np", True
        if mask:
            failure = self._failure("acl_set_entry_add_flag_np")
            if failure is not None:
                return failure[0], failure[1], "acl_add_flag_np", True
        failure = self._failure("acl_set_flagset_np")
        if failure is not None:
            return failure[0], failure[1], "acl_set_flagset_np", True
        value, index = self.handles[entry][1]
        self._entry(value, index)[3] = mask & u5.ENTRY_FLAG_KNOWN_MASK
        return 0, 0, "acl_set_flagset_np", True
    # mount --------------------------------------------------------------
    def fstatfs(self, fd):
        if self.fstatfs_error is not None:
            return -1, self.fstatfs_error, None
        ino = self._ino(fd)
        count = self.calls.get(("fstatfs", ino), 0)
        self.calls[("fstatfs", ino)] = count + 1
        if count and ino in self.statfs_after:
            return 0, 0, self.statfs_after[ino]
        return 0, 0, self.statfs_by_ino.get(ino, self.statfs_default)

    def getmntinfo_r_np(self, flags):
        assert flags == 0
        if self.table_error is not None:
            return -1, self.table_error, None
        return len(self.table), 0, list(self.table)

    # attributes ---------------------------------------------------------
    def fgetattrlist(self, fd, common, fork, options, size):
        assert (common, fork, options, size) == (
            u5.REQUESTED_COMMON, u5.REQUESTED_FORK, u5.ATTR_OPTIONS, u5.ATTR_BUFFER_SIZE)
        if self.on_attr is not None:
            self.on_attr(fd)
        if self.attr_error is not None:
            return -1, self.attr_error, b"\0" * size
        if self.attr_buffer is not None:
            return 0, 0, self.attr_buffer
        st = os.fstat(fd)
        fields = dict(fsid=DEFAULT_FSID, objtype=u5.VDIR if stat.S_ISDIR(st.st_mode) else u5.VREG,
                      fileid=st.st_ino, parentid=self.parent_by_ino.get(st.st_ino, 2),
                      path=self.path_by_ino.get(st.st_ino, "/unknown"), realdev=st.st_dev,
                      realfsid=DEFAULT_FSID)
        fields.update(self.attr_by_ino.get(st.st_ino, {}))
        return 0, 0, pack_attr(**fields)


PROVENANCE = u5.Provenance(
    host_product="synthetic", host_build="synthetic", host_arch="arm64",
    host_kernel="synthetic", source_oid="d6f3914d560da4e32f83b6db8a59ef33a9eb2284",
    collector_identity="tests/test_u5_research.py", collector_sha256="0" * 64,
    recorded_at="2026-12-10T00:00:00Z")


def ace(tag=ALLOW, guid=EVERYBODY, perms=P["READ_DATA"], flags=0):
    return (tag, guid, perms, flags)


def read(spec: FakeAcl, *, owner_trusted=True):
    lib = FakeLibSystem()
    lib.acl_default = spec
    return u5.read_acl(lib, 987654, REFS, "raw/t/0/before/acl.bin", owner_trusted=owner_trusted)
def _cross_validate(out):
    return u5.cross_validate_artifacts(out, REFS, FakeLibSystem())


def decisions(findings):
    return u5._worst(item["decision"] for item in findings)


# --------------------------------------------------------------------------- binding

def test_bind_prototypes_fixes_every_symbol_without_calling_native():
    library = types.SimpleNamespace(**{name: types.SimpleNamespace() for name in u5.PROTOTYPES})
    u5.bind_prototypes(library)
    for name, (argtypes, restype) in u5.PROTOTYPES.items():
        assert getattr(library, name).argtypes == argtypes
        assert getattr(library, name).restype is restype
    assert u5.PROTOTYPES["acl_get_fd_np"][1] is u5.ctypes.c_void_p
    assert u5.PROTOTYPES["acl_size"][1] is u5.ctypes.c_ssize_t


# --------------------------------------------------------------------------- ACL

def test_non_null_a0_exact_match_is_eligible():
    obs, aces, raw, findings = read(FakeAcl())
    assert obs["status"] == "success" and obs["a0_match"] is True and obs["ace_count"] == 0
    assert obs["count_check"]["enumerated_count"] == obs["count_check"]["created_count"] == 0
    assert obs["count_check"]["terminal"] == {
        "entry_id": u5.ACL_FIRST_ENTRY, "return": -1, "errno": errno.EINVAL}
    assert obs["count_check"]["bytes_equal"] is True
    assert aces == [] and raw == A0 and findings == []
    assert obs["raw"]["sha256"] == u5._sha256(A0)


def test_null_with_enoent_is_unresolved_and_never_a0():
    obs, aces, raw, findings = read(FakeAcl(null_errno=errno.ENOENT))
    assert obs["status"] == "error" and obs["stage"] == "acl_get_fd_np"
    assert obs["errno"] == errno.ENOENT and obs["raw"] == {"present": False}
    assert "a0_match" not in obs and aces is None and raw is None
    assert decisions(findings) == u5.UNRESOLVED


@pytest.mark.parametrize("size", [0, 4097, -1])
def test_acl_size_out_of_bounds_is_unresolved(size):
    obs, aces, raw, findings = read(FakeAcl(size=size))
    assert obs["stage"] == "acl_size" and raw is None and aces is None
    assert decisions(findings) == u5.UNRESOLVED


@pytest.mark.parametrize("copied", [len(A0) - 1, -1, len(A0) + 1])
def test_short_negative_or_over_copy_is_unresolved(copied):
    obs, _, raw, findings = read(FakeAcl(copy_return=copied))
    assert obs["stage"] == "acl_copy_ext" and raw is None
    assert decisions(findings) == u5.UNRESOLVED


def test_a1_decoder_recognizes_fixture_only_by_bytes_and_opaque_decode():
    entries = [ace(ALLOW, OWNER, P["READ_ATTRIBUTES"], 0)]
    obs, aces, _, findings = read(FakeAcl(entries=entries))
    assert obs["a1_match"] is True and obs["a0_match"] is False
    assert aces[0]["principal_class"] == "OWNER"
    assert aces[0]["decision"] == u5.FIXTURE_RECOGNIZED
    assert [item["decision"] for item in findings] == [u5.UNRESOLVED]
    _, aces, _, findings = read(FakeAcl(entries=entries), owner_trusted=False)
    assert aces[0]["decision"] == u5.FIXTURE_RECOGNIZED
    assert decisions(findings) == u5.UNRESOLVED
    obs, aces, _, findings = read(FakeAcl(entries=[ace(ALLOW, OWNER, P["READ_DATA"])]))
    assert obs["a1_match"] is False and aces[0]["decision"] == u5.ELIGIBLE
    assert findings == []


def test_zero_ace_acl_not_byte_identical_to_a0_is_unresolved():
    obs, aces, raw, findings = read(FakeAcl(flags=u5.ACL_FLAG_NO_INHERIT))
    assert obs["status"] == "success" and obs["a0_match"] is False
    assert aces == [] and raw != A0 and decisions(findings) == u5.UNRESOLVED


def test_read_only_everybody_allow_is_eligible_and_mutate_is_ineligible():
    _, aces, _, findings = read(FakeAcl(entries=[
        ace(perms=P["READ_DATA"] | P["EXECUTE"] | P["SYNCHRONIZE"])]))
    assert aces[0]["rights_classes"] == ["READ_TRAVERSE", "SYNC"] and findings == []
    _, aces, _, findings = read(FakeAcl(entries=[ace(perms=P["WRITE_DATA"])]))
    assert aces[0]["decision"] == u5.INELIGIBLE and decisions(findings) == u5.INELIGIBLE


@pytest.mark.parametrize("entry, expected", [
    (ace(tag=3), "unknown ACE tag"),
    (ace(guid=bytes(range(16))), "OTHER principal"),
    (ace(guid=u5.GUID_GROUP), "GROUP principal"),
    (ace(guid=u5.GUID_NOBODY), "NOBODY principal"),
    (ace(perms=P["READ_DATA"] | 1 << 30), "unknown permission bits"),
    (ace(tag=DENY), "DENY ACE"),
])
def test_unknown_or_unclosed_ace_is_unresolved(entry, expected):
    _, aces, _, findings = read(FakeAcl(entries=[entry]))
    assert aces[0]["decision"] == u5.UNRESOLVED and expected in aces[0]["reason"]
    assert decisions(findings) == u5.UNRESOLVED


def test_unknown_entry_flags_are_kept_in_diagnostics_not_rounded_to_zero():
    spec = FakeAcl(entries=[ace(perms=P["READ_DATA"] | 1 << 30, flags=1 << 2)])
    obs, aces, raw, findings = read(spec)
    assert obs["stage"] == "rebuild_compare" and aces is None and raw == spec.raw
    observed = obs["rebuild_diagnostic"]["observed"]["value"]["aces"][0]
    assert observed["permission_mask"] == P["READ_DATA"] | 1 << 30
    assert observed["entry_flag_mask"] == 1 << 2
    assert decisions(findings) == u5.UNRESOLVED


@pytest.mark.parametrize("flags", [
    u5.ACL_FLAG_NO_INHERIT, u5.ACL_FLAG_DEFER_INHERIT, 1 << 0, 1 << 20])
def test_acl_level_flags_preserve_supported_bits_and_reject_others(flags):
    spec = FakeAcl(entries=[ace()], flags=flags)
    obs, aces, raw, findings = read(spec)
    if flags == u5.ACL_FLAG_NO_INHERIT:
        assert obs["status"] == "success" and obs["acl_flags"]["mask"] == flags
        assert aces is not None and findings == []
    else:
        assert obs["stage"] == "rebuild_compare" and aces is None and raw == spec.raw
        assert obs["rebuild_diagnostic"]["observed"]["value"]["acl_flags"] == flags
        assert decisions(findings) == u5.UNRESOLVED


def test_dangerous_allow_then_deny_is_ineligible():
    _, aces, _, findings = read(FakeAcl(entries=[
        ace(ALLOW, perms=P["WRITE_DATA"]), ace(DENY, perms=P["WRITE_DATA"])]))
    assert [a["decision"] for a in aces] == [u5.INELIGIBLE, u5.UNRESOLVED]
    assert decisions(findings) == u5.INELIGIBLE


def test_deny_before_dangerous_allow_does_not_cancel_it():
    _, _, _, findings = read(FakeAcl(entries=[
        ace(DENY, perms=P["WRITE_DATA"]), ace(ALLOW, perms=P["WRITE_DATA"])]))
    assert decisions(findings) == u5.INELIGIBLE


def test_deny_after_satisfied_allow_is_unresolved():
    _, _, _, findings = read(FakeAcl(entries=[
        ace(ALLOW, perms=P["READ_DATA"]), ace(DENY, perms=P["READ_DATA"])]))
    assert decisions(findings) == u5.UNRESOLVED


@pytest.mark.parametrize("flag", [u5.ENTRY_INHERITED, u5.ENTRY_FILE_INHERIT,
                                  u5.ENTRY_DIRECTORY_INHERIT, u5.ENTRY_LIMIT_INHERIT,
                                  u5.ENTRY_ONLY_INHERIT])
def test_each_inheritance_ace(flag):
    _, aces, _, _ = read(FakeAcl(entries=[ace(perms=P["READ_DATA"], flags=flag)]))
    assert aces[0]["decision"] == u5.UNRESOLVED and aces[0]["entry_flag_mask"] == flag
    _, aces, _, _ = read(FakeAcl(entries=[ace(perms=P["DELETE_CHILD"], flags=flag)]))
    assert aces[0]["decision"] == u5.INELIGIBLE
    _, aces, _, _ = read(FakeAcl(entries=[ace(guid=OWNER, perms=P["WRITE_DATA"], flags=flag)]))
    assert aces[0]["decision"] == u5.UNRESOLVED


def test_owner_allow_depends_on_owner_being_root_or_euid():
    spec = FakeAcl(entries=[ace(guid=OWNER, perms=P["WRITE_DATA"])])
    assert decisions(read(spec)[3]) == u5.ELIGIBLE
    assert decisions(read(spec, owner_trusted=False)[3]) == u5.INELIGIBLE


@pytest.mark.parametrize("limit", [0, 1])
def test_partial_enumeration_cannot_hide_source_entries(limit):
    spec = FakeAcl(entries=[ace(), ace(guid=OWNER, perms=P["READ_ATTRIBUTES"])],
                   enumeration_limit=limit)
    obs, aces, raw, findings = read(spec)
    assert obs["status"] == "error" and obs["stage"] == "rebuild_compare"
    assert obs["raw"]["present"] is True and raw == spec.raw and aces is None
    assert obs["rebuild_diagnostic"]["enumerated_count"]["value"] == limit
    assert decisions(findings) == u5.UNRESOLVED


def test_same_count_field_or_order_change_is_rejected():
    original = [ace(), ace(guid=OWNER, perms=P["READ_ATTRIBUTES"])]
    altered = [list(reversed(original)),
               [original[0], ace(guid=EVERYBODY, perms=P["READ_ATTRIBUTES"])]]
    for enumerated in altered:
        spec = FakeAcl(entries=original, enumeration_entries=enumerated)
        obs, aces, raw, findings = read(spec)
        assert "return" not in obs and "errno" not in obs
        assert obs["rebuild_diagnostic"]["operation"] == "compare"
        assert u5._validate_acl(obs, "acl", REFS) == "error"
        assert decisions(findings) == u5.UNRESOLVED


@pytest.mark.parametrize("count", [1, 128])
def test_acl_entry_boundaries_reach_explicit_terminal(count):
    obs, aces, raw, findings = read(FakeAcl(entries=[ace()] * count))
    assert obs["status"] == "success" and len(aces) == count and findings == []
    assert raw is not None
    assert obs["count_check"]["enumerated_count"] == count
    assert obs["count_check"]["created_count"] == count
    assert obs["count_check"]["terminal"] == {
        "entry_id": u5.ACL_NEXT_ENTRY, "return": -1, "errno": errno.EINVAL}



@pytest.mark.parametrize("lookup_result", [(-1, errno.EIO), (0, 0)])
def test_acl_flagset_lookup_failure_stops_before_clear(monkeypatch, lookup_result):
    adapter = object.__new__(u5.LibSystemAdapter)
    flags = u5.ctypes.c_uint32(0)
    calls = []

    def synthetic_call(name, acl, out):
        calls.append(name)
        if len(calls) == 1:
            u5.ctypes.cast(out, u5.ctypes.POINTER(u5.ctypes.c_void_p))[0] = \
                u5.ctypes.addressof(flags)
            return 0, 0
        return lookup_result

    monkeypatch.setattr(adapter, "_call", synthetic_call)
    assert adapter.acl_clear_acl_flags(0x1000) == (
        *lookup_result, "acl_get_flagset_np", False)
    assert calls == ["acl_get_flagset_np", "acl_get_flagset_np"]

@pytest.mark.parametrize("operation, stage, failed_entry", [
    ("acl_init", "rebuild_init", False),
    ("acl_get_flagset_np", "rebuild_flags", False),
    ("acl_clear_flags_np", "rebuild_flags", False),
    ("acl_create_entry_np", "rebuild_entry", True),
    ("acl_set_tag_type", "rebuild_fields", True),
    ("acl_size", "rebuild_export", False),
    ("acl_copy_ext", "rebuild_export", False),
    ("acl_free_rebuilt", "rebuild_free", False),
])
def test_rebuild_failures_keep_original_raw(operation, stage, failed_entry):
    spec = FakeAcl(entries=[ace()], rebuild_failures={operation: (-1, errno.EIO)})
    obs, aces, raw, findings = read(spec)
    assert obs["status"] == "error" and obs["stage"] == stage
    assert obs["raw"]["present"] is True and raw == spec.raw and aces is None
    assert obs["failed_entry"]["present"] is failed_entry
    assert "count_check" not in obs and "aces" not in obs
    if operation == "acl_get_flagset_np":
        assert u5._validate_acl(obs, "acl", REFS) == "error"
    assert decisions(findings) == u5.UNRESOLVED

@pytest.mark.parametrize("operation, expected", [
    ("acl_add_get_flagset_np", "acl_get_flagset_np"),
    ("acl_add_flag_np", "acl_add_flag_np"),
    ("acl_set_flagset_np", "acl_set_flagset_np"),
])
def test_acl_add_flag_failure_reports_actual_operation(operation, expected):
    spec = FakeAcl(entries=[ace()], flags=u5.ACL_FLAG_NO_INHERIT,
                   rebuild_failures={operation: (-1, errno.EIO)})
    obs, _, raw, _ = read(spec)
    assert obs["stage"] == "rebuild_flags" and raw == spec.raw
    assert obs["rebuild_diagnostic"]["operation"] == expected
    assert u5._validate_acl(obs, "acl", REFS) == "error"

@pytest.mark.parametrize("operation, expected, entry_flags", [
    ("acl_set_entry_get_flagset_np", "acl_get_flagset_np", 0),
    ("acl_set_entry_clear_flags_np", "acl_clear_flags_np", 0),
    ("acl_set_entry_add_flag_np", "acl_add_flag_np", u5.ENTRY_INHERITED),
    ("acl_set_flagset_np", "acl_set_flagset_np", 0),
])
def test_acl_entry_flag_failures_report_actual_operation(operation, expected, entry_flags):
    spec = FakeAcl(entries=[ace(flags=entry_flags)],
                   rebuild_failures={operation: (-1, errno.EIO)})
    obs, _, raw, _ = read(spec)
    assert obs["stage"] == "rebuild_fields" and raw == spec.raw
    assert obs["rebuild_diagnostic"]["operation"] == expected
    assert u5._validate_acl(obs, "acl", REFS) == "error"

def test_permset_set_failure_reports_actual_operation():
    spec = FakeAcl(entries=[ace()],
                   rebuild_failures={"acl_set_permset_mask_np": (-1, errno.EIO)})
    obs, _, raw, _ = read(spec)
    diagnostic = obs["rebuild_diagnostic"]
    assert obs["stage"] == "rebuild_fields" and raw == spec.raw
    assert diagnostic["operation"] == "acl_set_permset_mask_np"
    assert u5._validate_acl(obs, "acl", REFS) == "error"


def test_native_permset_set_uses_entry_and_mask_directly(monkeypatch):
    adapter = object.__new__(u5.LibSystemAdapter)
    calls = []

    def call(name, *args):
        calls.append((name, args))
        return 0, 0

    monkeypatch.setattr(adapter, "_call", call)
    assert adapter.acl_set_permset_mask(0x1000, 0x80) == (
        0, 0, "acl_set_permset_mask_np", True)
    assert calls == [("acl_set_permset_mask_np", (0x1000, 0x80))]


def test_acl_entry_flag_lookup_null_stops_before_clear(monkeypatch):
    adapter = object.__new__(u5.LibSystemAdapter)
    calls = []

    def call(name, *_args):
        calls.append(name)
        return 0, 0

    monkeypatch.setattr(adapter, "_call", call)
    assert adapter.acl_set_entry_flags(0x1000, 0) == (
        0, 0, "acl_get_flagset_np", False)
    assert calls == ["acl_get_flagset_np"]


@pytest.mark.parametrize("cleanup", ["acl_free_rebuilt", "acl_free"])
def test_primary_rebuild_error_keeps_cleanup_failure(cleanup):
    spec = FakeAcl(entries=[ace()], rebuild_failures={
        "acl_set_tag_type": (-1, errno.EIO),
        cleanup: (-1, errno.EBUSY),
    })
    obs, aces, raw, findings = read(spec)
    assert obs["stage"] == "rebuild_fields" and raw == spec.raw and aces is None
    detail = " | ".join(item["reason"] for item in findings)
    assert "acl_free failed" in detail and "errno=16" in detail
    assert "return=-1 errno=5" in detail

@pytest.mark.parametrize("cleanup", ["acl_free_rebuilt", "acl_free"])
def test_primary_rebuild_error_survives_cleanup_exception(cleanup):
    spec = FakeAcl(entries=[ace()], rebuild_failures={
        "acl_set_tag_type": (-1, errno.EIO),
    }, rebuild_exceptions={cleanup})
    obs, aces, raw, findings = read(spec)
    assert obs["stage"] == "rebuild_fields" and raw == spec.raw and aces is None
    detail = " | ".join(item["reason"] for item in findings)
    assert "return=-1 errno=5" in detail and "acl_free raised OSError" in detail

def test_rebuild_exception_survives_cleanup_exception():
    spec = FakeAcl(entries=[ace()], rebuild_exceptions={
        "acl_create_entry_np", "acl_free_rebuilt",
    })
    with pytest.raises(RuntimeError, match="synthetic rebuild exception") as raised:
        read(spec)
    assert isinstance(raised.value.__cause__, OSError)

@pytest.mark.parametrize("cleanup", ["acl_free_rebuilt", "acl_free"])
def test_rebuild_exception_survives_cleanup_return_failure(cleanup):
    spec = FakeAcl(entries=[ace()], rebuild_failures={
        cleanup: (-1, errno.EBUSY),
    }, rebuild_exceptions={"acl_create_entry_np"})
    with pytest.raises(RuntimeError, match="synthetic rebuild exception") as raised:
        read(spec)
    assert isinstance(raised.value.__cause__, OSError)
    assert "acl_free returned -1 errno=16" in str(raised.value.__cause__)

def test_libsystem_qualifier_free_errno_is_returned(monkeypatch):
    adapter = object.__new__(u5.LibSystemAdapter)
    qualifier = u5.ctypes.create_string_buffer(u5.GUID_BYTES)
    calls = []

    def call(name, *_args):
        calls.append(name)
        if name == "acl_get_qualifier":
            return u5.ctypes.addressof(qualifier), 0
        return -1, errno.EBUSY

    monkeypatch.setattr(adapter, "_call", call)
    assert adapter.acl_get_qualifier(0x1000) == (
        bytes(u5.GUID_BYTES), 0, -1, errno.EBUSY)
    assert calls == ["acl_get_qualifier", "acl_free"]


def test_qualifier_free_error_uses_cleanup_errno():
    spec = FakeAcl(entries=[ace()], rebuild_failures={
        "acl_free_qualifier": (-1, errno.EBUSY),
    })
    obs, aces, raw, findings = read(spec)
    assert obs["stage"] == "acl_free_qualifier"
    assert obs["return"] == -1 and obs["errno"] == errno.EBUSY
    assert raw == spec.raw and aces is None
    assert decisions(findings) == u5.UNRESOLVED
    assert u5._validate_acl(obs, "acl", REFS) == "error"


def test_secondary_cleanup_failure_does_not_replace_first_cause():
    spec = FakeAcl(
        entries=[ace()],
        rebuild_exceptions={"acl_create_entry_np", "acl_free_rebuilt"},
        rebuild_failures={"acl_free": (-1, errno.EBUSY)},
    )
    with pytest.raises(RuntimeError, match="synthetic rebuild exception") as raised:
        read(spec)
    assert isinstance(raised.value.__cause__, OSError)
    assert "synthetic acl_free exception" in str(raised.value.__cause__)
    assert any("acl_free returned -1 errno=16" in note
               for note in raised.value.__notes__)


def test_more_than_128_entries_is_rejected():
    obs, _, _, _ = read(FakeAcl(entries=[ace()] * 129))
    assert obs["stage"] == "entry_limit"
    assert obs["failed_entry"] == {"present": True, "value": 128}


@pytest.mark.parametrize("spec, stage", [
    (FakeAcl(entries=[ace(), ace()], qualifier_fail_at=1), "acl_get_qualifier"),
    (FakeAcl(entries=[ace(), ace()], entry_fail_at=1), "acl_get_entry"),
    (FakeAcl(entries=[ace()], flag_null=True), "acl_get_flagset_np"),
])
def test_decode_failures_keep_raw_and_never_become_mask_zero(spec, stage):
    obs, aces, raw, findings = read(spec)
    assert obs["status"] == "error" and obs["stage"] == stage and aces is None
    assert obs["raw"]["present"] is True and raw == spec.raw
    assert "acl_flags" not in obs and decisions(findings) == u5.UNRESOLVED


# --------------------------------------------------------------------------- mount

def mount(lib):
    return u5.read_mount(lib, 987654)


def test_known_mount_unique_full_match():
    obs, findings = mount(FakeLibSystem())
    assert obs["status"] == "success" and obs["match"] == {"kind": "unique", "index": 0}
    assert obs["fstatfs"]["mntonname"] == "/" and findings == []


def test_mount_table_zero_matches_is_unresolved():
    lib = FakeLibSystem()
    lib.table = [OTHER_MOUNT]
    obs, findings = mount(lib)
    assert obs["match"] == {"kind": "none"} and decisions(findings) == u5.UNRESOLVED


@pytest.mark.parametrize("table", [
    [statfs(), statfs()],                       # duplicate full matches
    [statfs(), statfs(mntfrom="/dev/other")],   # same fsid, different source
    [statfs(), statfs(fsid=(9, 9))],            # same mountpoint, different fsid
])
def test_mount_table_conflicts_are_unresolved(table):
    lib = FakeLibSystem()
    lib.table = table
    obs, findings = mount(lib)
    assert obs["match"]["kind"] == "conflict" and decisions(findings) == u5.UNRESOLVED


def test_mountpoint_or_fsid_partial_match_is_not_selected():
    lib = FakeLibSystem()
    lib.table = [statfs(fsid=(9, 9)), OTHER_MOUNT]
    obs, findings = mount(lib)
    assert obs["match"]["kind"] == "conflict" and decisions(findings) == u5.UNRESOLVED


def test_unknown_visible_flag_and_unknownpermissions():
    lib = FakeLibSystem()
    lib.statfs_default = statfs(flags=MNT_OK | 0x800)
    lib.table = [lib.statfs_default]
    assert decisions(mount(lib)[1]) == u5.UNRESOLVED
    lib.statfs_default = statfs(flags=MNT_OK | u5.MNT_UNKNOWNPERMISSIONS)
    lib.table = [lib.statfs_default]
    assert decisions(mount(lib)[1]) == u5.INELIGIBLE


def test_mount_call_errors_and_bad_strings_are_unresolved():
    lib = FakeLibSystem()
    lib.fstatfs_error = errno.EIO
    obs, findings = mount(lib)
    assert obs["stage"] == "fstatfs" and obs["mount_table"]["present"] is True
    assert obs["fstatfs"] == {"present": False} and decisions(findings) == u5.UNRESOLVED
    lib = FakeLibSystem()
    lib.statfs_default = dict(statfs(), mntonname=b"/" * 1024)
    obs, _ = mount(lib)
    assert obs["stage"] == "decode_fstatfs"
    lib = FakeLibSystem()
    lib.table_error = errno.ENOMEM
    obs, _ = mount(lib)
    assert obs["stage"] == "getmntinfo_r_np" and obs["fstatfs"]["present"] is True


# --------------------------------------------------------------------------- attributes

def attr(buffer=None, error=None):
    lib = FakeLibSystem()
    lib.attr_buffer, lib.attr_error = buffer, error
    return u5.read_attr(lib, 987654, "raw/t/0/before/attr.bin")


def test_all_required_attributes_decoded():
    obs, raw, findings = attr(pack_attr(path="/private/tmp/x", fileid=77, parentid=5))
    assert obs["status"] == "success" and findings == []
    assert obs["decoded"]["nofirmlinkpath"] == "/private/tmp/x"
    assert obs["decoded"]["fileid"] == 77 and obs["decoded"]["parentid"] == 5
    assert len(raw) == obs["buffer_length"] == obs["raw"]["length"]


@pytest.mark.parametrize("kwargs, stage", [
    (dict(length_delta=u5.ATTR_BUFFER_SIZE), "validate_length"),
    (dict(returned_fork=u5.ATTR_CMNEXT_NOFIRMLINKPATH | u5.ATTR_CMNEXT_REALDEVID),
     "validate_returned_masks"),
    (dict(returned_common=u5.REQUIRED_COMMON & ~u5.ATTR_CMN_PARENTID), "validate_returned_masks"),
    (dict(returned_common=u5.REQUIRED_COMMON | 0x1), "validate_returned_masks"),
    (dict(ref_offset_delta=4096), "decode_reference"),
    (dict(ref_offset_delta=2), "decode_reference"),
    (dict(ref_offset_delta=-64), "decode_reference"),
    (dict(path_bytes=b"/" + b"a" * 1100 + b"\0"), "decode_reference"),
    (dict(path_bytes=b"/abc"), "decode_reference"),
    (dict(path_bytes=b"/a\0b\0"), "decode_reference"),
    (dict(path_bytes=b"/\xff\xfe\0"), "decode_reference"),
    (dict(path_bytes=b"rel\0"), "decode_reference"),
])
def test_attribute_buffer_contract_failures_are_unresolved(kwargs, stage):
    obs, _, findings = attr(pack_attr(**kwargs))
    assert obs["status"] == "error" and obs["stage"] == stage
    assert "decoded" not in obs and decisions(findings) == u5.UNRESOLVED


def test_missing_required_bit_is_listed():
    obs, raw, _ = attr(pack_attr(returned_fork=u5.ATTR_CMNEXT_NOFIRMLINKPATH |
                                 u5.ATTR_CMNEXT_REALDEVID))
    assert obs["buffer_checks"]["value"]["missing_fork"] == u5.ATTR_CMNEXT_REALFSID
    assert obs["raw"]["present"] is True and raw is not None


@pytest.mark.parametrize("code", [errno.EINVAL, errno.ENOTSUP])
def test_unsupported_attribute_call_is_not_absence(code):
    obs, raw, findings = attr(error=code)
    assert obs["stage"] == "fgetattrlist" and obs["errno"] == code and raw is None
    assert obs["raw"] == {"present": False} and decisions(findings) == u5.UNRESOLVED


# --------------------------------------------------------------------------- walk

FS_BASE = "u5-synthetic-fs"


def build_tree(tmp_path, leaf="regular"):
    """Synthetic filesystem: tmp/<FS_BASE> plays "/", the trusted root is /srv/root."""
    base = tmp_path.resolve() / FS_BASE
    root = base / "srv" / "root"
    (root / "a" / "b").mkdir(parents=True)
    for path in (base, base / "srv", root, root / "a", root / "a" / "b"):
        os.chmod(path, 0o755)
    if leaf == "regular":
        (root / "a" / "b" / "leaf.txt").write_bytes(b"x")
        os.chmod(root / "a" / "b" / "leaf.txt", 0o644)
        registered = str(root / "a" / "b" / "leaf.txt")
    else:
        registered = str(root / "a" / "b")
    return str(root), registered


def base_of(path):
    marker = "/" + FS_BASE
    return path[:path.index(marker) + len(marker)]


def virtual(base, path):
    """Real tmp path -> path as seen from the synthetic "/" (others pass unchanged)."""
    if path == base:
        return "/"
    return path[len(base):] if path.startswith(base + "/") else path


class DarwinStat:
    """``os.stat_result`` with the BSD ``st_flags`` field supplied elsewhere.

    The reader records the BSD file flags as part of node identity, so ``st_flags``
    is required on every stat result.  Linux has no such field.  These fixtures
    create fresh entries and never run ``chflags``, so the Darwin value is 0;
    supplying 0 keeps the identity comparison identical on both hosts.
    """

    __slots__ = ("_value", "st_flags")

    def __init__(self, value):
        self._value = value
        self.st_flags = getattr(value, "st_flags", 0)

    def __getattr__(self, name):
        return getattr(self._value, name)


class TmpRootOps(u5.PosixWalkOps):
    """PosixWalkOps whose "/" is the synthetic base; every other step is openat."""

    def __init__(self, base):
        self.open_at_calls = 0
        self.base = base

    def open_fs_root(self):
        return os.open(self.base, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)

    def open_at(self, dir_fd, name, flags):
        self.open_at_calls += 1
        return super().open_at(dir_fd, name, flags)

    def lstat_fs_root(self):
        return DarwinStat(os.lstat(self.base))

    def lstat_at(self, dir_fd, name):
        return DarwinStat(super().lstat_at(dir_fd, name))

    def fstat(self, fd):
        return DarwinStat(super().fstat(fd))


def configure(lib, root, registered):
    base = base_of(root)
    current = base
    parts = registered[len(base) + 1:].split("/")
    paths = [base] + [current := current + "/" + part for part in parts]
    previous = None
    for path in paths:
        if not os.path.lexists(path):
            break
        ino = os.lstat(path).st_ino
        lib.path_by_ino[ino] = virtual(base, path)
        if previous is not None:
            lib.parent_by_ino[ino] = previous
        previous = ino
    return lib


def collect(root, registered, lib=None, leaf="regular", ops=None):
    base = base_of(root)
    lib = lib or configure(FakeLibSystem(), root, registered)
    spec = u5.TargetSpec("tgt", virtual(base, root), virtual(base, registered), "config", leaf)
    return u5.collect_target(spec, PROVENANCE, lib, REFS, walk_ops=ops or TmpRootOps(base))


def reasons(bundle):
    return " | ".join(bundle.observation["result"]["stop_reasons"])


def test_full_walk_identity_match_is_synthetic_research_eligible(tmp_path):
    root, registered = build_tree(tmp_path)
    bundle = collect(root, registered)
    obs = bundle.observation
    assert obs["result"]["decision"] == u5.ELIGIBLE, reasons(bundle)
    assert obs["result"]["observation_state"] == u5.STATE_COMPLETE
    assert obs["evidence_class"] == "synthetic" and obs["native_qualified"] is False
    assert [n["component_index"] for n in obs["nodes"]] == [0, 1, 2, 3, 4, 5]
    assert [n["logical_path"] for n in obs["nodes"]] == [
        "/", "/srv", "/srv/root", "/srv/root/a", "/srv/root/a/b", "/srv/root/a/b/leaf.txt"]
    assert [n["role"] for n in obs["nodes"]] == [u5.ROLE_SYSTEM_ANCESTOR] * 3 + [
        u5.ROLE_REGISTERED] * 3
    out = tmp_path / "E" / "u5"
    u5.write_research_artifacts(out, bundle)
    assert _cross_validate(out) == obs
    assert len(list((out / "raw").rglob("*.bin"))) == 24


def test_directory_leaf_walk(tmp_path):
    root, registered = build_tree(tmp_path, leaf="directory")
    bundle = collect(root, registered, leaf="directory")
    assert bundle.observation["result"]["decision"] == u5.ELIGIBLE, reasons(bundle)


def test_symlink_component_is_ineligible_and_not_followed(tmp_path):
    root, _ = build_tree(tmp_path)
    os.symlink(root + "/a/b", root + "/link")
    bundle = collect(root, root + "/link/leaf.txt")
    obs = bundle.observation
    assert obs["result"]["decision"] == u5.INELIGIBLE and "symlink" in reasons(bundle)
    last = obs["nodes"][-1]
    assert last["walk"]["open"]["status"] == "not_called"
    assert last["moments"]["before"]["acl"]["status"] == "not_called"


def test_hardlinked_regular_file_is_ineligible(tmp_path):
    root, registered = build_tree(tmp_path)
    os.link(registered, root + "/a/other")
    bundle = collect(root, registered)
    assert bundle.observation["result"]["decision"] == u5.INELIGIBLE
    assert "hardlinks" in reasons(bundle)


def test_special_file_is_ineligible(tmp_path):
    root, _ = build_tree(tmp_path)
    os.mkfifo(root + "/a/b/fifo")
    bundle = collect(root, root + "/a/b/fifo")
    assert "special file" in reasons(bundle)
    assert bundle.observation["result"]["decision"] == u5.INELIGIBLE


class CaseInsensitiveOps(TmpRootOps):
    def lstat_at(self, dir_fd, name):
        for entry in os.listdir(dir_fd):
            if entry.casefold() == name.casefold():
                return super().lstat_at(dir_fd, entry)
        return super().lstat_at(dir_fd, name)


def test_case_alias_is_rejected(tmp_path):
    root, _ = build_tree(tmp_path)
    bundle = collect(root, root + "/A/b/leaf.txt", ops=CaseInsensitiveOps(base_of(root)))
    assert bundle.observation["result"]["decision"] == u5.INELIGIBLE
    assert "alias" in reasons(bundle)


@pytest.mark.parametrize("suffix", [
    "/a/../a/b", "/a//b", "/a/b/", "/./a", "/~/a", "/$HOME/a",
    "/" + unicodedata.normalize("NFD", "é")])
def test_path_spelling_needing_repair_is_rejected(tmp_path, suffix):
    root, _ = build_tree(tmp_path)
    with pytest.raises(ValueError):
        collect(root, root + suffix, leaf="directory")


def test_target_can_be_the_trusted_volume_root(tmp_path):
    root, _ = build_tree(tmp_path)
    base = base_of(root)
    logical_root = virtual(base, root)
    lib = configure(FakeLibSystem(), root, root)
    volume_mount = statfs(fsid=(0x1000015, 0x1A), mnton=logical_root,
                          mntfrom="/dev/volume-root")
    lib.statfs_by_ino[os.lstat(root).st_ino] = volume_mount
    lib.table.append(volume_mount)
    lib.attr_by_ino[os.lstat(root).st_ino] = {
        "fsid": volume_mount["fsid"], "realfsid": volume_mount["fsid"]}
    spec = u5.TargetSpec("volume-root", logical_root, logical_root, "V", "directory")
    bundle = u5.collect_target(spec, PROVENANCE, lib, REFS, walk_ops=TmpRootOps(base))
    observation = bundle.observation
    assert observation["root_path"] == observation["registered_path"] == logical_root
    assert observation["expected_role"] == "V"
    assert observation["nodes"][-1]["logical_path"] == logical_root
    assert observation["nodes"][-1]["role"] == u5.ROLE_REGISTERED
    assert observation["result"]["observation_state"] == u5.STATE_TRANSITION
    assert observation["result"]["decision"] == u5.UNRESOLVED
    assert "unregistered transition" in reasons(bundle)
    assert len(observation["nodes"]) == 3





def test_relative_and_outside_paths_rejected(tmp_path):
    root, _ = build_tree(tmp_path)
    for registered in ("a/b", "/elsewhere/a"):
        with pytest.raises(ValueError):
            collect(root, registered, leaf="directory")


@pytest.mark.parametrize("missing", ["/a/b/absent.txt", "/a/gone/leaf.txt"])
def test_missing_layout_is_recorded_without_creating_it(tmp_path, missing):
    root, _ = build_tree(tmp_path)
    bundle = collect(root, root + missing)
    obs = bundle.observation
    assert obs["result"]["observation_state"] == u5.STATE_MISSING
    assert obs["result"]["decision"] == u5.UNRESOLVED
    assert obs["nodes"][-1]["walk"]["lstat"]["errno"] == errno.ENOENT
    assert not os.path.lexists(root + missing)
    assert not os.path.lexists(os.path.dirname(root + missing)) or missing.startswith("/a/b")


def test_group_writable_ancestor_is_ineligible(tmp_path):
    root, registered = build_tree(tmp_path)
    os.chmod(root + "/a", 0o775)
    bundle = collect(root, registered)
    assert bundle.observation["result"]["decision"] == u5.INELIGIBLE
    assert "group or other write" in reasons(bundle)


def test_identity_change_between_before_and_after_is_unresolved(tmp_path):
    root, registered = build_tree(tmp_path)
    lib = configure(FakeLibSystem(), root, registered)
    target = os.lstat(root + "/a").st_ino
    seen = []

    def on_attr(fd):
        if os.fstat(fd).st_ino == target:
            seen.append(fd)
            if len(seen) == 1:
                os.chmod(root + "/a", 0o700)

    lib.on_attr = on_attr
    bundle = collect(root, registered, lib=lib)
    assert bundle.observation["result"]["decision"] == u5.UNRESOLVED
    assert "metadata changed" in reasons(bundle)


def test_held_dirfd_matches_but_absolute_path_replaced_is_unresolved(tmp_path):
    root, registered = build_tree(tmp_path)
    # Prepared sibling with the same shape so the swap keeps every held parent's
    # identity fields (including nlink) unchanged.
    os.mkdir(root + "/a/b2", 0o755)
    with open(root + "/a/b2/leaf.txt", "wb") as handle:
        handle.write(b"y")
    os.chmod(root + "/a/b2/leaf.txt", 0o644)
    lib = configure(FakeLibSystem(), root, registered)
    leaf_ino = os.lstat(registered).st_ino
    done = []

    def on_attr(fd):
        if os.fstat(fd).st_ino == leaf_ino and not done:
            done.append(True)
            os.rename(root + "/a/b", root + "/a/b-old")
            os.rename(root + "/a/b2", root + "/a/b")

    lib.on_attr = on_attr
    bundle = collect(root, registered, lib=lib)
    obs = bundle.observation
    assert obs["result"]["decision"] == u5.UNRESOLVED
    assert "re-walk reaches a different object" in reasons(bundle)
    # Held FDs themselves stayed consistent; only the absolute path changed.
    assert "metadata changed" not in reasons(bundle)


def test_mount_identity_transition_between_components(tmp_path):
    root, registered = build_tree(tmp_path)
    lib = configure(FakeLibSystem(), root, registered)
    other = statfs(fsid=(5, 6), mnton=root + "/a", mntfrom="/dev/disk9")
    lib.statfs_by_ino[os.lstat(root + "/a").st_ino] = other
    lib.table.append(other)
    bundle = collect(root, registered, lib=lib)
    obs = bundle.observation
    assert obs["result"]["observation_state"] == u5.STATE_TRANSITION
    assert obs["result"]["decision"] == u5.UNRESOLVED


def test_mount_change_before_after_is_unresolved(tmp_path):
    root, registered = build_tree(tmp_path)
    lib = configure(FakeLibSystem(), root, registered)
    lib.statfs_after[os.lstat(registered).st_ino] = statfs(mntfrom="/dev/replaced")
    bundle = collect(root, registered, lib=lib)
    assert bundle.observation["result"]["decision"] == u5.UNRESOLVED
    assert "mount record changed" in reasons(bundle)


def test_acl_change_before_after_is_unresolved(tmp_path):
    root, registered = build_tree(tmp_path)
    lib = configure(FakeLibSystem(), root, registered)
    ino = os.lstat(registered).st_ino
    first = FakeAcl()
    lib.acl_by_ino[ino] = first

    def on_attr(fd):
        if os.fstat(fd).st_ino == ino:
            lib.acl_by_ino[ino] = FakeAcl(entries=[ace()])

    lib.on_attr = on_attr
    bundle = collect(root, registered, lib=lib)
    assert "ACL raw digest" in reasons(bundle)


@pytest.mark.parametrize("override, text", [
    (lambda path, st: {"path": path + "-physical"}, "NOFIRMLINKPATH"),
    (lambda path, st: {"realdev": st.st_dev + 1}, "REALDEVID"),
    (lambda path, st: {"realfsid": (1, 2)}, "REALFSID"),
    (lambda path, st: {"fileid": st.st_ino + 1}, "FILEID"),
    (lambda path, st: {"parentid": 3}, "PARENTID"),
])
def test_attribute_identity_mismatches_are_unresolved(tmp_path, override, text):
    root, registered = build_tree(tmp_path)
    lib = configure(FakeLibSystem(), root, registered)
    st = os.lstat(root + "/a")
    lib.attr_by_ino[st.st_ino] = override(root + "/a", st)
    bundle = collect(root, registered, lib=lib)
    obs = bundle.observation
    assert obs["result"]["decision"] == u5.UNRESOLVED and text in reasons(bundle)
    if text == "NOFIRMLINKPATH":
        assert obs["result"]["observation_state"] == u5.STATE_TRANSITION


def test_acl_null_on_ancestor_stops_target(tmp_path):
    root, registered = build_tree(tmp_path)
    lib = configure(FakeLibSystem(), root, registered)
    lib.acl_by_ino[os.lstat(root + "/a").st_ino] = FakeAcl(null_errno=errno.ENOENT)
    bundle = collect(root, registered, lib=lib)
    assert bundle.observation["result"]["decision"] == u5.UNRESOLVED
    node = bundle.observation["nodes"][3]["moments"]["before"]
    assert node["acl"]["status"] == "error" and "aces" not in node
    assert len(bundle.observation["nodes"]) == 4

def test_component_zero_null_enoent_stops_before_child_calls(tmp_path):
    root, registered = build_tree(tmp_path)
    lib = configure(FakeLibSystem(), root, registered)
    lib.acl_default = FakeAcl(null_errno=errno.ENOENT)
    ops = TmpRootOps(base_of(root))

    bundle = collect(root, registered, lib=lib, ops=ops)
    observation = bundle.observation
    node = observation["nodes"][0]

    assert observation["result"]["decision"] == u5.UNRESOLVED
    assert len(observation["nodes"]) == 1
    assert ops.open_at_calls == 0
    assert lib.acl_calls == [os.lstat(base_of(root)).st_ino] * 2
    assert "REALDEVID" not in reasons(bundle)
    assert "aces" not in node["moments"]["before"]
    assert "aces" not in node["moments"]["after"]
    for moment in u5.MOMENTS:
        acl = node["moments"][moment]["acl"]
        assert acl["status"] == "error" and acl["errno"] == errno.ENOENT
        assert acl["raw"] == {"present": False}
        assert acl.get("a0_match") is not True


def test_realdevid_cross_view_difference_is_unqualified_and_revalidates(tmp_path):
    root, registered = build_tree(tmp_path)
    lib = configure(FakeLibSystem(), root, registered)
    root_stat = os.lstat(base_of(root))
    lib.attr_by_ino[root_stat.st_ino] = {"realdev": root_stat.st_dev + 1}

    bundle = collect(root, registered, lib=lib)
    observation = bundle.observation
    diagnostic = "REALDEVID differs from ordinary-view fstat st_dev; " \
                 "logical/physical correspondence is unqualified"

    assert observation["result"]["decision"] == u5.UNRESOLVED
    assert len(observation["nodes"]) == 1
    assert diagnostic in reasons(bundle)
    assert "REALFSID differs from fstatfs" not in reasons(bundle)
    assert "correspondence is qualified" not in reasons(bundle)
    out = tmp_path / "E" / "u5"
    u5.write_research_artifacts(out, bundle)
    assert _cross_validate(out) == observation


def test_component_zero_keeps_null_acl_and_identity_reasons_after_revalidation(tmp_path):
    root, registered = build_tree(tmp_path)
    lib = configure(FakeLibSystem(), root, registered)
    root_stat = os.lstat(base_of(root))
    lib.acl_default = FakeAcl(null_errno=errno.ENOENT)
    lib.attr_by_ino[root_stat.st_ino] = {"realdev": root_stat.st_dev + 1}
    ops = TmpRootOps(base_of(root))

    bundle = collect(root, registered, lib=lib, ops=ops)
    observation = bundle.observation

    assert observation["result"]["decision"] == u5.UNRESOLVED
    assert len(observation["nodes"]) == 1
    assert ops.open_at_calls == 0
    assert lib.acl_calls == [root_stat.st_ino] * 2
    assert "acl_get_fd_np NULL errno=2" in reasons(bundle)
    assert "REALDEVID differs from ordinary-view fstat st_dev" in reasons(bundle)
    assert "unqualified" in reasons(bundle)
    assert not any(path.endswith("/acl.bin") for path in bundle.files)
    out = tmp_path / "E" / "u5"
    u5.write_research_artifacts(out, bundle)
    assert _cross_validate(out) == observation


@pytest.mark.parametrize("acl_errno", [42, errno.EIO])
def test_component_zero_keeps_non_enoent_acl_errors_and_no_raw(tmp_path, acl_errno):
    root, registered = build_tree(tmp_path)
    lib = configure(FakeLibSystem(), root, registered)
    lib.acl_default = FakeAcl(null_errno=acl_errno)
    ops = TmpRootOps(base_of(root))

    bundle = collect(root, registered, lib=lib, ops=ops)
    observation = bundle.observation

    assert observation["result"]["decision"] == u5.UNRESOLVED
    assert len(observation["nodes"]) == 1
    assert ops.open_at_calls == 0
    for moment in u5.MOMENTS:
        acl = observation["nodes"][0]["moments"][moment]["acl"]
        assert acl["status"] == "error" and acl["errno"] == acl_errno
        assert acl["raw"] == {"present": False}
        assert "aces" not in observation["nodes"][0]["moments"][moment]


def test_component_zero_preserves_acl_errno_change_between_moments(tmp_path):
    root, registered = build_tree(tmp_path)
    lib = configure(FakeLibSystem(), root, registered)
    root_ino = os.lstat(base_of(root)).st_ino
    lib.acl_default = FakeAcl(null_errno=errno.EIO)
    attr_calls = 0

    def change_acl_after_before(fd):
        nonlocal attr_calls
        if os.fstat(fd).st_ino == root_ino:
            attr_calls += 1
            if attr_calls == 1:
                lib.acl_default = FakeAcl(null_errno=42)

    lib.on_attr = change_acl_after_before
    bundle = collect(root, registered, lib=lib)
    node = bundle.observation["nodes"][0]

    assert node["moments"]["before"]["acl"]["errno"] == errno.EIO
    assert node["moments"]["after"]["acl"]["errno"] == 42
    assert node["moments"]["before"]["acl"]["raw"] == {"present": False}
    assert node["moments"]["after"]["acl"]["raw"] == {"present": False}
    assert "ACL raw digest or status changed between before and after" in reasons(bundle)


def test_component_zero_keeps_required_attribute_missing_with_acl_error(tmp_path):
    root, registered = build_tree(tmp_path)
    lib = configure(FakeLibSystem(), root, registered)
    lib.acl_default = FakeAcl(null_errno=42)
    lib.attr_buffer = pack_attr(returned_common=(
        u5.REQUIRED_COMMON & ~u5.ATTR_CMN_FILEID))

    bundle = collect(root, registered, lib=lib)
    observation = bundle.observation
    node = observation["nodes"][0]

    assert observation["result"]["decision"] == u5.UNRESOLVED
    assert len(observation["nodes"]) == 1
    assert node["moments"]["before"]["acl"]["errno"] == 42
    assert node["moments"]["before"]["attr"]["status"] == "error"
    assert "required" in reasons(bundle)


def test_trusted_root_equal_to_target_does_not_bypass_acl_failure(tmp_path):
    root, _ = build_tree(tmp_path, leaf="directory")
    base = base_of(root)
    logical_root = virtual(base, root)
    lib = configure(FakeLibSystem(), root, root)
    lib.acl_by_ino[os.lstat(root).st_ino] = FakeAcl(null_errno=42)
    spec = u5.TargetSpec("volume-root", logical_root, logical_root, "V", "directory")

    bundle = u5.collect_target(spec, PROVENANCE, lib, REFS, walk_ops=TmpRootOps(base))
    observation = bundle.observation
    target_node = observation["nodes"][-1]

    assert observation["root_path"] == observation["registered_path"]
    assert observation["expected_role"] == "V"
    assert target_node["role"] == u5.ROLE_REGISTERED
    for moment in u5.MOMENTS:
        acl = target_node["moments"][moment]["acl"]
        assert acl["status"] == "error" and acl["errno"] == 42
        assert acl["raw"] == {"present": False}
    assert observation["result"]["decision"] == u5.UNRESOLVED


def test_a1_fixture_on_full_walk_is_never_eligible(tmp_path):
    root, registered = build_tree(tmp_path)
    lib = configure(FakeLibSystem(), root, registered)
    lib.acl_by_ino[os.lstat(registered).st_ino] = FakeAcl(
        raw=A1, entries=[ace(ALLOW, OWNER, P["READ_ATTRIBUTES"], 0)])
    bundle = collect(root, registered, lib=lib)
    obs = bundle.observation
    assert obs["result"]["decision"] == u5.UNRESOLVED
    assert obs["result"]["observation_state"] == u5.STATE_COMPLETE
    leaf = obs["nodes"][-1]
    for moment in u5.MOMENTS:
        assert leaf["moments"][moment]["acl"]["a1_match"] is True
        assert leaf["moments"][moment]["aces"][0]["decision"] == u5.FIXTURE_RECOGNIZED
    assert leaf["node_result"]["decision"] == u5.UNRESOLVED
    assert "fixture-recognized" in reasons(bundle)
    out = tmp_path / "E" / "u5"
    u5.write_research_artifacts(out, bundle)
    assert _cross_validate(out) == obs

    def promote(o):  # forge the fixture into eligibility
        for node in o["nodes"]:
            node["node_result"] = {"decision": "eligible", "reasons": []}
        o["result"].update(decision="eligible", stop_reasons=[])

    with pytest.raises(u5.U5RecordError, match="A1"):
        u5.parse_observation_json(mutate_json(out, promote), REFS)

    def relabel(o):
        for moment in u5.MOMENTS:
            o["nodes"][-1]["moments"][moment]["aces"][0].update(
                decision="eligible", reason="OWNER ALLOW for owner 0/euid")

    with pytest.raises(u5.U5RecordError):
        u5.parse_observation_json(mutate_json(out, relabel), REFS)



def test_record_validation_binds_a0_match_to_trusted_reference_bytes(tmp_path):
    root, registered = build_tree(tmp_path)
    bundle = collect(root, registered)
    forged = json.loads(json.dumps(bundle.observation))
    forged["nodes"][-1]["moments"]["before"]["acl"]["raw"]["sha256"] = \
        u5._sha256(b"NOT-" + A0)
    with pytest.raises(u5.U5RecordError, match="a0_match"):
        u5.validate_observation(forged, REFS)


def test_record_validation_binds_a1_match_to_trusted_fixture_bytes(tmp_path):
    root, registered = build_tree(tmp_path)
    lib = configure(FakeLibSystem(), root, registered)
    lib.acl_by_ino[os.lstat(registered).st_ino] = FakeAcl(
        raw=A1, entries=[ace(ALLOW, OWNER, P["READ_ATTRIBUTES"], 0)])
    bundle = collect(root, registered, lib=lib)
    forged = json.loads(json.dumps(bundle.observation))
    forged["nodes"][-1]["moments"]["before"]["acl"]["raw"]["sha256"] = \
        u5._sha256(b"NOT-" + A1)
    with pytest.raises(u5.U5RecordError, match="a1_match"):
        u5.validate_observation(forged, REFS)

def test_symlink_ancestor_above_trusted_root_is_ineligible(tmp_path):
    root, _ = build_tree(tmp_path)
    base = base_of(root)
    os.symlink(base + "/srv", base + "/alias")
    alias_root = base + "/alias/root"
    # O_NOFOLLOW guards only the last component: opening the root spelling as one
    # absolute path silently traverses the ancestor symlink (the closed bypass).
    os.close(os.open(alias_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW))
    bundle = collect(alias_root, alias_root + "/a/b/leaf.txt")
    obs = bundle.observation
    assert obs["result"]["decision"] == u5.INELIGIBLE and "symlink" in reasons(bundle)
    assert [n["logical_path"] for n in obs["nodes"]] == ["/", "/alias"]
    assert obs["nodes"][1]["role"] == u5.ROLE_SYSTEM_ANCESTOR
    assert obs["nodes"][1]["walk"]["open"]["status"] == "not_called"


def test_writable_ancestor_above_trusted_root_is_ineligible(tmp_path):
    root, registered = build_tree(tmp_path)
    os.chmod(base_of(root) + "/srv", 0o777)
    bundle = collect(root, registered)
    assert bundle.observation["result"]["decision"] == u5.INELIGIBLE
    assert "component 1: ineligible: system-ancestor: group or other write" in reasons(bundle)


def test_ancestor_above_trusted_root_replaced_is_caught_by_rewalk(tmp_path):
    root, registered = build_tree(tmp_path)
    base = base_of(root)
    os.mkdir(base + "/srv2", 0o755)
    os.chmod(base + "/srv2", 0o755)
    lib = configure(FakeLibSystem(), root, registered)
    leaf_ino = os.lstat(registered).st_ino
    done = []

    def on_attr(fd):
        if os.fstat(fd).st_ino == leaf_ino and not done:
            done.append(True)
            os.rename(base + "/srv", base + "/srv-old")
            os.rename(base + "/srv2", base + "/srv")

    lib.on_attr = on_attr
    bundle = collect(root, registered, lib=lib)
    assert bundle.observation["result"]["decision"] == u5.UNRESOLVED
    assert "component 1: unresolved: absolute path re-walk reaches a different object" in \
        reasons(bundle)
    assert "metadata changed" not in reasons(bundle)


@pytest.mark.parametrize("change", [{"mnton": "/srv/root/a"}, {"mntfrom": "/dev/disk9"}])
def test_same_fsid_mount_identity_change_is_transition(tmp_path, change):
    root, registered = build_tree(tmp_path)
    lib = configure(FakeLibSystem(), root, registered)
    lib.statfs_by_ino[os.lstat(root + "/a").st_ino] = statfs(**change)
    bundle = collect(root, registered, lib=lib)
    obs = bundle.observation
    node = obs["nodes"][3]
    assert node["logical_path"] == "/srv/root/a"
    assert node["moments"]["before"]["mount"]["fstatfs"]["fsid"] == \
        obs["nodes"][2]["moments"]["before"]["mount"]["fstatfs"]["fsid"]
    assert obs["result"]["observation_state"] == u5.STATE_TRANSITION
    assert obs["result"]["decision"] == u5.UNRESOLVED
    assert "component 3: unresolved: mount identity changes" in reasons(bundle)


# --------------------------------------------------------------------------- serialization

@pytest.fixture
def written(tmp_path):
    root, registered = build_tree(tmp_path)
    lib = configure(FakeLibSystem(), root, registered)
    lib.acl_by_ino[os.lstat(root + "/a").st_ino] = FakeAcl(entries=[ace()])
    bundle = collect(root, registered, lib=lib)
    out = tmp_path / "E" / "u5"
    u5.write_research_artifacts(out, bundle)
    return out, bundle


def test_acl_meaning_tsv_projection(written):
    out, bundle = written
    lines = (out / "acl-meaning.tsv").read_text().splitlines()
    assert lines[0].split("\t") == list(u5.ACL_TSV_HEADER)
    assert len(lines) == 3  # one ACE, before and after
    assert lines[1].split("\t")[11] == "EVERYBODY"


def test_writer_refuses_existing_non_empty_directory(written):
    out, bundle = written
    with pytest.raises(FileExistsError):
        u5.write_research_artifacts(out, bundle)


def mutate_json(out, change):
    obs = json.loads((out / "observation.json").read_text())
    change(obs)
    return json.dumps(obs).encode()


@pytest.mark.parametrize("change", [
    lambda o: o.update(schema_version=1),
    lambda o: o.update(native_qualified=True),
    lambda o: o.update(extra=1),
    lambda o: o.pop("collector"),
    lambda o: o["nodes"][0]["moments"]["before"]["acl"].update(ace_count=True),
    lambda o: o["nodes"][0]["moments"]["before"]["acl"]["count_check"].update(created_count=1),
    lambda o: o["nodes"][0]["moments"]["before"]["acl"]["count_check"]["terminal"].update(
        errno=errno.EIO),
    lambda o: o["nodes"][0]["moments"]["before"]["acl"]["count_check"].update(bytes_equal=False),
    lambda o: o["nodes"][0]["moments"]["before"]["acl"].update(a0_match=1),
    lambda o: o["nodes"][0]["moments"]["before"]["acl"].pop("raw"),
    lambda o: o["nodes"][3]["moments"]["before"]["aces"][0].update(decision="eligible",
                                                                   permission_mask=4),
    lambda o: o["nodes"][3]["moments"]["before"]["aces"][0].update(
        decision="fixture-recognized"),
    lambda o: o["nodes"][3].update(role="system-ancestor"),
    lambda o: o["nodes"][0]["parent_identity"].update(kind="trusted-root-holder"),
    lambda o: o["nodes"][1].update(component_index=0),
    lambda o: o["nodes"][1]["parent_identity"].update(ino=1),
    lambda o: o["result"].update(observation_state="missing-layout"),
    lambda o: o["result"]["raw_artifacts"].pop(),
    lambda o: o["nodes"][2]["moments"]["before"]["mount"]["match"].update(index=1),
    lambda o: o["nodes"][2]["moments"]["before"]["attr"]["decoded"].update(extra=1),
    lambda o: o["nodes"][2]["moments"]["after"]["attr"]["raw"].update(
        path="raw/tgt/1/after/attr.bin"),
    lambda o: o.update(evidence_class="native"),
])
def test_strict_schema_rejects_invalid_records(written, change):
    out, _ = written
    with pytest.raises(u5.U5RecordError):
        u5.parse_observation_json(mutate_json(out, change), REFS)



def test_error_variant_rejects_success_only_fields(written):
    out, _ = written

    def change(o):
        moment = o["nodes"][0]["moments"]["before"]
        moment["acl"] = {"status": "error", "stage": "acl_get_fd_np", "return": "null",
                         "errno": errno.ENOENT, "requested": {"type": 256},
                         "calls": {"acl_get_fd_np": {"return": "null", "errno": 2}},
                         "raw": {"present": False}, "failed_entry": {"present": False},
                         "a0_match": True}

    with pytest.raises(u5.U5RecordError):
        u5.parse_observation_json(mutate_json(out, change), REFS)


def test_duplicate_keys_and_floats_are_rejected(written):
    out, _ = written
    text = (out / "observation.json").read_text()
    version_key = f'"schema_version": {u5.SCHEMA_VERSION}'
    with pytest.raises(u5.U5RecordError):
        u5.parse_observation_json(text.replace(
            version_key, f'{version_key}, "schema_version": {u5.SCHEMA_VERSION}', 1).encode(), REFS)
    with pytest.raises(u5.U5RecordError):
        u5.parse_observation_json(text.replace(
            version_key, f'"schema_version": {u5.SCHEMA_VERSION}.0', 1).encode(), REFS)


def _tamper(path, transform):
    data = path.read_bytes()
    os.chmod(path, 0o600)
    path.write_bytes(transform(data))


def _flip_digest(data: bytes, marker: bytes) -> bytes:
    position = data.index(marker) + len(marker)
    flipped = b"1" if data[position:position + 1] == b"0" else b"0"
    return data[:position] + flipped + data[position + 1:]


@pytest.mark.parametrize("name, transform", [
    ("nodes.tsv", lambda d: d.replace(b"\tineligible", b"\teligible")
     if b"\tineligible" in d else d[:-1] + b"x\n"),
    ("acl-meaning.tsv", lambda d: d.replace(b"EVERYBODY", b"OWNER")),
    ("observation.json", lambda d: _flip_digest(d, b'"nodes_tsv": "')),
])
def test_cross_validation_rejects_projection_tampering(written, name, transform):
    out, _ = written
    _tamper(out / name, transform)
    with pytest.raises(u5.U5RecordError):
        _cross_validate(out)


def test_cross_validation_rejects_raw_tampering_missing_and_extra(written, tmp_path):
    out, bundle = written
    raws = sorted((out / "raw").rglob("*.bin"))
    _tamper(raws[0], lambda d: d + b"!")
    with pytest.raises(u5.U5RecordError):
        _cross_validate(out)
    _tamper(raws[0], lambda d: d[:-1])
    _cross_validate(out)
    extra = out / "raw" / "tgt" / "9" / "before"
    extra.mkdir(parents=True)
    (extra / "acl.bin").write_bytes(b"x")
    with pytest.raises(u5.U5RecordError):
        _cross_validate(out)
    (extra / "acl.bin").unlink()
    raws[1].unlink()
    with pytest.raises(u5.U5RecordError):
        _cross_validate(out)


def test_cross_validation_rejects_json_and_tsv_field_mutation(written):
    out, bundle = written
    observation = json.loads((out / "observation.json").read_text())
    moment = observation["nodes"][3]["moments"]["before"]
    ace_record = moment["aces"][0]
    ace_record.update(u5.classify_ace(
        ace_record["index"], ace_record["tag"], bytes.fromhex(ace_record["guid_hex"]),
        ace_record["permission_mask"] | P["READ_ATTRIBUTES"],
        ace_record["entry_flag_mask"], owner_trusted=True))
    acl_tsv = u5.project_acl_meaning_tsv(observation)
    observation["result"]["tsv_digests"]["acl_meaning_tsv"] = u5._sha256(acl_tsv)
    (out / "acl-meaning.tsv").write_bytes(acl_tsv)
    raw_path = moment["acl"]["raw"]["path"]
    saved_raw = (out / raw_path).read_bytes()
    assert saved_raw == bundle.files[raw_path]
    (out / "observation.json").write_text(json.dumps(observation))
    u5.parse_observation_json((out / "observation.json").read_bytes(), REFS)
    with pytest.raises(u5.U5RecordError):
        _cross_validate(out)


def test_synthetic_adapter_never_yields_host_readonly(tmp_path):
    root, registered = build_tree(tmp_path)
    bundle = collect(root, registered)
    assert bundle.observation["evidence_class"] == "synthetic"
    assert u5._evidence_class(FakeLibSystem(), u5.PosixWalkOps()) == "synthetic"
