"""Retryloom U5 research-only native metadata reader (design3 §3-§10, U5-R1/R2).

Research scope only.  Nothing here is wired into ``host_probe``,
``NativeMetadataRecord``, the qualification graph, registration, approvals,
pins, manifests or any production gate.  The reader never sets ACLs, never
creates layout, never deletes or overwrites; artifact writing refuses to reuse
an existing file.  A record is ``host-readonly`` evidence only when the real
libSystem binding and the real POSIX walk were both used; every other record is
``synthetic`` and ``native_qualified`` is always ``False``.

ACL external bytes are never parsed by a hand-rolled decoder.  The source is
enumerated through the opaque Darwin ACL API, rebuilt from its fields, and
accepted only when the rebuilt export matches the saved raw bytes exactly.
"""

from __future__ import annotations

import ctypes
import errno as errno_codes
import hashlib
import json
import os
import re
import stat as stat_mod
import struct
import sys
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import NoReturn

SCHEMA_VERSION = 2
CONTRACT_ID = "retryloom.u5.research-observation.v2"
RECORD_KIND = "research-only"
LIBSYSTEM_PATH = "/usr/lib/libSystem.B.dylib"

ELIGIBLE = "eligible"
INELIGIBLE = "ineligible"
UNRESOLVED = "unresolved"
DECISIONS = (ELIGIBLE, INELIGIBLE, UNRESOLVED)
# ACE-level only: A1 is a synthetic fixture marker, never a node/result decision.
FIXTURE_RECOGNIZED = "fixture-recognized"
ACE_DECISIONS = DECISIONS + (FIXTURE_RECOGNIZED,)
A1_FIXTURE_REASON = "A1 positive fixture: fixture-recognized, synthetic only, never eligible"
ROLE_SYSTEM_ANCESTOR = "system-ancestor"
ROLE_REGISTERED = "registered"
STATE_COMPLETE = "complete"
STATE_MISSING = "missing-layout"
STATE_TRANSITION = "transition-observed"
STATES = (STATE_COMPLETE, STATE_MISSING, STATE_TRANSITION)
EVIDENCE_CLASSES = ("synthetic", "host-readonly")
MOMENTS = ("before", "after")

# --- sys/acl.h (MacOSX 26.2 SDK) and XNU kauth ------------------------------
ACL_TYPE_EXTENDED = 0x00000100
ACL_FIRST_ENTRY = 0
ACL_NEXT_ENTRY = -1
ACL_LAST_ENTRY = -2
ACL_EXTENDED_ALLOW = 1
ACL_EXTENDED_DENY = 2
MIN_ACL_BYTES = 1
MAX_ACL_BYTES = 4096
MAX_ACL_ENTRIES = 128
GUID_BYTES = 16

PERM_BITS = {
    "READ_DATA": 1 << 1,
    "WRITE_DATA": 1 << 2,
    "EXECUTE": 1 << 3,
    "DELETE": 1 << 4,
    "APPEND_DATA": 1 << 5,
    "DELETE_CHILD": 1 << 6,
    "READ_ATTRIBUTES": 1 << 7,
    "WRITE_ATTRIBUTES": 1 << 8,
    "READ_EXTATTRIBUTES": 1 << 9,
    "WRITE_EXTATTRIBUTES": 1 << 10,
    "READ_SECURITY": 1 << 11,
    "WRITE_SECURITY": 1 << 12,
    "CHANGE_OWNER": 1 << 13,
    "SYNCHRONIZE": 1 << 20,
}
PERM_KNOWN_MASK = sum(PERM_BITS.values())
MUTATE_MASK = sum(PERM_BITS[name] for name in (
    "WRITE_DATA", "APPEND_DATA", "DELETE", "DELETE_CHILD", "WRITE_ATTRIBUTES",
    "WRITE_EXTATTRIBUTES", "WRITE_SECURITY", "CHANGE_OWNER"))
READ_TRAVERSE_MASK = sum(PERM_BITS[name] for name in (
    "READ_DATA", "EXECUTE", "READ_ATTRIBUTES", "READ_EXTATTRIBUTES", "READ_SECURITY"))
SYNC_MASK = PERM_BITS["SYNCHRONIZE"]

ENTRY_INHERITED = 1 << 4
ENTRY_FILE_INHERIT = 1 << 5
ENTRY_DIRECTORY_INHERIT = 1 << 6
ENTRY_LIMIT_INHERIT = 1 << 7
ENTRY_ONLY_INHERIT = 1 << 8
ENTRY_FLAG_KNOWN_MASK = (ENTRY_INHERITED | ENTRY_FILE_INHERIT | ENTRY_DIRECTORY_INHERIT |
                         ENTRY_LIMIT_INHERIT | ENTRY_ONLY_INHERIT)
# XNU KAUTH_ACL_DEFER_INHERIT / KAUTH_ACL_NO_INHERIT; low 16 bits are fs private.
ACL_FLAG_DEFER_INHERIT = 1 << 16
ACL_FLAG_NO_INHERIT = 1 << 17
ACL_FLAG_PRIVATE_MASK = 0xFFFF
ACL_FLAG_RECORDED_MASK = ACL_FLAG_DEFER_INHERIT | ACL_FLAG_NO_INHERIT | ACL_FLAG_PRIVATE_MASK

GUID_OWNER = bytes.fromhex("abcdefabcdefabcdefabcdef0000000a")
GUID_EVERYBODY = bytes.fromhex("abcdefabcdefabcdefabcdef0000000c")
GUID_GROUP = bytes.fromhex("abcdefabcdefabcdefabcdef00000010")
GUID_NOBODY = bytes.fromhex("abcdefabcdefabcdefabcdeffffffffe")
PRINCIPALS = {GUID_OWNER: "OWNER", GUID_EVERYBODY: "EVERYBODY", GUID_GROUP: "GROUP",
              GUID_NOBODY: "NOBODY"}
PRINCIPAL_CLASSES = ("OWNER", "EVERYBODY", "GROUP", "NOBODY", "OTHER")
RIGHTS_CLASSES = ("MUTATE", "READ_TRAVERSE", "SYNC", "UNKNOWN")

# --- sys/mount.h -------------------------------------------------------------
MFSTYPENAMELEN = 16
MAXPATHLEN = 1024
PATH_MAX = 1024
MNT_UNKNOWNPERMISSIONS = 0x00200000
MNT_VISFLAGMASK = (
    0x00000001 | 0x00000002 | 0x00000004 | 0x00000008 | 0x00000010 | 0x00000020 |
    0x00000040 | 0x00000100 | 0x00000400 | 0x00001000 | 0x00002000 | 0x00000200 |
    0x00004000 | 0x00008000 | 0x00100000 | 0x00200000 | 0x00400000 | 0x00800000 |
    0x01000000 | 0x02000000 | 0x04000000 | 0x08000000 | 0x10000000 | 0x80000000 |
    0x40000000 | 0x00000080)
MOUNT_TABLE_FLAGS = 0

# --- sys/attr.h --------------------------------------------------------------
ATTR_BIT_MAP_COUNT = 5
FSOPT_ATTR_CMN_EXTENDED = 0x00000020
FSOPT_RETURN_REALDEV = 0x00000200
ATTR_CMN_FSID = 0x00000004
ATTR_CMN_OBJTYPE = 0x00000008
ATTR_CMN_FLAGS = 0x00040000
ATTR_CMN_FILEID = 0x02000000
ATTR_CMN_PARENTID = 0x04000000
ATTR_CMN_RETURNED_ATTRS = 0x80000000
ATTR_CMNEXT_NOFIRMLINKPATH = 0x00000020
ATTR_CMNEXT_REALDEVID = 0x00000040
ATTR_CMNEXT_REALFSID = 0x00000080
ATTR_OPTIONS = FSOPT_ATTR_CMN_EXTENDED
REQUIRED_COMMON = (ATTR_CMN_FSID | ATTR_CMN_OBJTYPE | ATTR_CMN_FLAGS | ATTR_CMN_FILEID |
                   ATTR_CMN_PARENTID)
REQUESTED_COMMON = ATTR_CMN_RETURNED_ATTRS | REQUIRED_COMMON
REQUIRED_FORK = ATTR_CMNEXT_NOFIRMLINKPATH | ATTR_CMNEXT_REALDEVID | ATTR_CMNEXT_REALFSID
REQUESTED_FORK = REQUIRED_FORK
ATTR_BUFFER_SIZE = 8192
ATTR_HEADER_BYTES = 4 + 4 * ATTR_BIT_MAP_COUNT
# (bit, kind) in kernel packing order: common ascending, then fork (cmnext) ascending.
_COMMON_LAYOUT = ((ATTR_CMN_FSID, "fsid"), (ATTR_CMN_OBJTYPE, "u32"), (ATTR_CMN_FLAGS, "u32"),
                  (ATTR_CMN_FILEID, "u64"), (ATTR_CMN_PARENTID, "u64"))
_COMMON_NAMES = {ATTR_CMN_FSID: "fsid", ATTR_CMN_OBJTYPE: "objtype", ATTR_CMN_FLAGS: "flags",
                 ATTR_CMN_FILEID: "fileid", ATTR_CMN_PARENTID: "parentid"}
_FORK_LAYOUT = ((ATTR_CMNEXT_NOFIRMLINKPATH, "ref"), (ATTR_CMNEXT_REALDEVID, "i32"),
                (ATTR_CMNEXT_REALFSID, "fsid"))
_FORK_NAMES = {ATTR_CMNEXT_NOFIRMLINKPATH: "nofirmlinkpath", ATTR_CMNEXT_REALDEVID: "realdevid",
               ATTR_CMNEXT_REALFSID: "realfsid"}
_FIXED_SIZE = {"fsid": 8, "u32": 4, "i32": 4, "u64": 8, "ref": 8}
VREG = 1
VDIR = 2
VLNK = 5
_OBJTYPE_FOR = {"regular": VREG, "directory": VDIR, "symlink": VLNK}

_TARGET_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_HEX40 = re.compile(r"[0-9a-f]{40}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_HEX32 = re.compile(r"[0-9a-f]{32}")
_RAW_PATH = re.compile(
    r"raw/(?P<target>[A-Za-z0-9][A-Za-z0-9._-]{0,63})/(?P<index>0|[1-9][0-9]*)/"
    r"(?P<moment>before|after)/(?P<kind>acl|attr)\.bin")


class U5RecordError(ValueError):
    """A research record, projection or raw artifact violates the closed contract."""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _worst(decisions) -> str:
    decisions = tuple(decisions)
    if INELIGIBLE in decisions:
        return INELIGIBLE
    if UNRESOLVED in decisions:
        return UNRESOLVED
    return ELIGIBLE


def _finding(decision: str, reason: str) -> dict:
    return {"decision": decision, "reason": reason}


# =============================================================================
# libSystem binding (fixed prototypes).  Thin marshalling only; all checks
# live in the reader functions so synthetic adapters exercise the same logic.
# =============================================================================

class _Statfs(ctypes.Structure):
    _fields_ = [
        ("f_bsize", ctypes.c_uint32), ("f_iosize", ctypes.c_int32),
        ("f_blocks", ctypes.c_uint64), ("f_bfree", ctypes.c_uint64),
        ("f_bavail", ctypes.c_uint64), ("f_files", ctypes.c_uint64),
        ("f_ffree", ctypes.c_uint64), ("f_fsid", ctypes.c_int32 * 2),
        ("f_owner", ctypes.c_uint32), ("f_type", ctypes.c_uint32),
        ("f_flags", ctypes.c_uint32), ("f_fssubtype", ctypes.c_uint32),
        ("f_fstypename", ctypes.c_ubyte * MFSTYPENAMELEN),
        ("f_mntonname", ctypes.c_ubyte * MAXPATHLEN),
        ("f_mntfromname", ctypes.c_ubyte * MAXPATHLEN),
        ("f_flags_ext", ctypes.c_uint32), ("f_reserved", ctypes.c_uint32 * 7),
    ]


class _Attrlist(ctypes.Structure):
    _fields_ = [
        ("bitmapcount", ctypes.c_ushort), ("reserved", ctypes.c_uint16),
        ("commonattr", ctypes.c_uint32), ("volattr", ctypes.c_uint32),
        ("dirattr", ctypes.c_uint32), ("fileattr", ctypes.c_uint32),
        ("forkattr", ctypes.c_uint32),
    ]


_VOID_P = ctypes.c_void_p
PROTOTYPES = {
    "acl_get_fd_np": ([ctypes.c_int, ctypes.c_int], _VOID_P),
    "acl_size": ([_VOID_P], ctypes.c_ssize_t),
    "acl_copy_ext": ([_VOID_P, _VOID_P, ctypes.c_ssize_t], ctypes.c_ssize_t),
    "acl_free": ([_VOID_P], ctypes.c_int),
    "acl_get_entry": ([_VOID_P, ctypes.c_int, ctypes.POINTER(_VOID_P)], ctypes.c_int),
    "acl_get_tag_type": ([_VOID_P, ctypes.POINTER(ctypes.c_int)], ctypes.c_int),
    "acl_get_flagset_np": ([_VOID_P, ctypes.POINTER(_VOID_P)], ctypes.c_int),
    "acl_get_permset_mask_np": ([_VOID_P, ctypes.POINTER(ctypes.c_uint64)], ctypes.c_int),
    "acl_get_qualifier": ([_VOID_P], _VOID_P),
    "acl_init": ([ctypes.c_int], _VOID_P),
    "acl_create_entry_np": ([ctypes.POINTER(_VOID_P), ctypes.POINTER(_VOID_P), ctypes.c_int],
                            ctypes.c_int),
    "acl_set_tag_type": ([_VOID_P, ctypes.c_int], ctypes.c_int),
    "acl_set_qualifier": ([_VOID_P, _VOID_P], ctypes.c_int),
    "acl_set_permset_mask_np": ([_VOID_P, ctypes.c_uint64], ctypes.c_int),
    "acl_clear_flags_np": ([_VOID_P], ctypes.c_int),
    "acl_add_flag_np": ([_VOID_P, ctypes.c_int], ctypes.c_int),
    "acl_set_flagset_np": ([_VOID_P, _VOID_P], ctypes.c_int),
    "fstatfs": ([ctypes.c_int, ctypes.POINTER(_Statfs)], ctypes.c_int),
    "getmntinfo_r_np": ([ctypes.POINTER(ctypes.POINTER(_Statfs)), ctypes.c_int], ctypes.c_int),
    "free": ([_VOID_P], None),
    "fgetattrlist": ([ctypes.c_int, ctypes.POINTER(_Attrlist), _VOID_P, ctypes.c_size_t,
                      ctypes.c_uint], ctypes.c_int),
}


def bind_prototypes(library):
    """Fix argtypes/restype for every libSystem symbol the reader uses."""
    if (ctypes.sizeof(ctypes.c_void_p) != 8 or ctypes.sizeof(ctypes.c_ssize_t) != 8 or
            ctypes.sizeof(_Statfs) != 2168 or ctypes.sizeof(_Attrlist) != 24):
        raise OSError("u5 research reader requires the Darwin LP64 ABI")
    for name, (argtypes, restype) in PROTOTYPES.items():
        function = getattr(library, name)
        function.argtypes = argtypes
        function.restype = restype
    return library


def _statfs_raw(value: _Statfs) -> dict:
    return {
        "fsid": (int(value.f_fsid[0]), int(value.f_fsid[1])),
        "owner": int(value.f_owner), "type": int(value.f_type),
        "flags": int(value.f_flags), "fssubtype": int(value.f_fssubtype),
        "fstypename": bytes(value.f_fstypename), "mntonname": bytes(value.f_mntonname),
        "mntfromname": bytes(value.f_mntfromname),
    }


class LibSystemAdapter:
    """ctypes marshalling for the fixed Darwin prototypes.  Returns raw values."""

    def __init__(self, library):
        self.library = bind_prototypes(library)

    def _call(self, name, *arguments):
        ctypes.set_errno(0)
        result = getattr(self.library, name)(*arguments)
        return result, ctypes.get_errno()

    def acl_get_fd_np(self, fd: int, acl_type: int):
        handle, err = self._call("acl_get_fd_np", fd, acl_type)
        return handle or None, err

    def acl_size(self, acl):
        return self._call("acl_size", acl)

    def acl_copy_ext(self, acl, size: int):
        buffer = ctypes.create_string_buffer(size)
        copied, err = self._call("acl_copy_ext", ctypes.cast(buffer, _VOID_P), acl, size)
        return copied, err, bytes(buffer.raw)

    def acl_copy_int(self, raw: bytes):
        buffer = ctypes.create_string_buffer(raw, len(raw))
        handle, err = self._call("acl_copy_int", ctypes.cast(buffer, _VOID_P))
        return handle or None, err

    def acl_free(self, obj):
        result, _ = self._call("acl_free", obj)
        return result

    def acl_free_with_errno(self, obj):
        return self._call("acl_free", obj)

    def acl_get_entry(self, acl, entry_id: int):
        entry = _VOID_P()
        result, err = self._call("acl_get_entry", acl, entry_id, ctypes.byref(entry))
        return result, err, entry.value

    def acl_init(self, count: int):
        return self._call("acl_init", count)

    def acl_create_entry_np(self, acl, entry_id: int):
        acl_ptr, entry = _VOID_P(acl), _VOID_P()
        result, err = self._call("acl_create_entry_np", ctypes.byref(acl_ptr),
                                 ctypes.byref(entry), entry_id)
        return result, err, acl_ptr.value, entry.value

    def acl_set_tag_type(self, entry, tag: int):
        return self._call("acl_set_tag_type", entry, tag)

    def acl_set_qualifier(self, entry, guid: bytes):
        buffer = ctypes.create_string_buffer(guid, len(guid))
        return self._call("acl_set_qualifier", entry, ctypes.cast(buffer, _VOID_P))

    def acl_set_permset_mask(self, entry, mask: int):
        result, err = self._call("acl_set_permset_mask_np", entry, mask)
        return result, err, "acl_set_permset_mask_np", True

    def acl_clear_acl_flags(self, acl):
        result, err, present, _ = self.acl_get_flagset_mask(acl)
        if result != 0 or not present:
            return result, err, "acl_get_flagset_np", present
        flagset = _VOID_P()
        result, err = self._call("acl_get_flagset_np", acl, ctypes.byref(flagset))
        if result != 0 or not flagset.value:
            return result, err, "acl_get_flagset_np", bool(flagset.value)
        result, err = self._call("acl_clear_flags_np", flagset)
        return result, err, "acl_clear_flags_np", True

    def acl_add_acl_flag(self, acl, flag: int):
        flagset = _VOID_P()
        result, err = self._call("acl_get_flagset_np", acl, ctypes.byref(flagset))
        if result != 0 or not flagset.value:
            return result, err, "acl_get_flagset_np", bool(flagset.value)
        result, err = self._call("acl_add_flag_np", flagset, flag)
        if result != 0:
            return result, err, "acl_add_flag_np", True
        result, err = self._call("acl_set_flagset_np", acl, flagset)
        return result, err, "acl_set_flagset_np", True
    def acl_set_entry_flags(self, entry, mask: int):
        flagset = _VOID_P()
        result, err = self._call("acl_get_flagset_np", entry, ctypes.byref(flagset))
        if result != 0 or not flagset.value:
            return result, err, "acl_get_flagset_np", bool(flagset.value)
        result, err = self._call("acl_clear_flags_np", flagset)
        if result != 0:
            return result, err, "acl_clear_flags_np", True
        for bit in (ENTRY_INHERITED, ENTRY_FILE_INHERIT, ENTRY_DIRECTORY_INHERIT,
                    ENTRY_LIMIT_INHERIT, ENTRY_ONLY_INHERIT):
            if mask & bit:
                result, err = self._call("acl_add_flag_np", flagset, bit)
                if result != 0:
                    return result, err, "acl_add_flag_np", True
        result, err = self._call("acl_set_flagset_np", entry, flagset)
        return result, err, "acl_set_flagset_np", True

    def acl_get_tag_type(self, entry):
        tag = ctypes.c_int()
        result, err = self._call("acl_get_tag_type", entry, ctypes.byref(tag))
        return result, err, tag.value

    def acl_get_flagset_mask(self, obj):
        """acl_get_flagset_np; the borrowed acl_flagset_t points at u_int32_t af_flags."""
        flagset = _VOID_P()
        result, err = self._call("acl_get_flagset_np", obj, ctypes.byref(flagset))
        if result != 0 or not flagset.value:
            return result, err, bool(flagset.value), None
        return result, err, True, ctypes.c_uint32.from_address(flagset.value).value

    def acl_get_permset_mask(self, entry):
        mask = ctypes.c_uint64()
        result, err = self._call("acl_get_permset_mask_np", entry, ctypes.byref(mask))
        return result, err, mask.value

    def acl_get_qualifier(self, entry):
        qualifier, err = self._call("acl_get_qualifier", entry)
        if not qualifier:
            return None, err, None, None
        guid = ctypes.string_at(qualifier, GUID_BYTES)
        freed, free_err = self.acl_free_with_errno(qualifier)
        return guid, err, freed, free_err

    def fstatfs(self, fd: int):
        value = _Statfs()
        result, err = self._call("fstatfs", fd, ctypes.byref(value))
        return result, err, _statfs_raw(value) if result == 0 else None

    def getmntinfo_r_np(self, flags: int):
        array = ctypes.POINTER(_Statfs)()
        count, err = self._call("getmntinfo_r_np", ctypes.byref(array), flags)
        try:
            if count <= 0 or not array:
                return count, err, None
            return count, err, [_statfs_raw(array[index]) for index in range(count)]
        finally:
            if array:
                self.library.free(ctypes.cast(array, _VOID_P))

    def fgetattrlist(self, fd: int, common: int, fork: int, options: int, size: int):
        request = _Attrlist(ATTR_BIT_MAP_COUNT, 0, common, 0, 0, 0, fork)
        buffer = ctypes.create_string_buffer(size)
        result, err = self._call("fgetattrlist", fd, ctypes.byref(request),
                                 ctypes.cast(buffer, _VOID_P), size, options)
        return result, err, bytes(buffer.raw)


def load_libsystem() -> LibSystemAdapter:
    """Bind the host libSystem.  Loading is not observation and not qualification."""
    return LibSystemAdapter(ctypes.CDLL(LIBSYSTEM_PATH, use_errno=True))


# =============================================================================
# ACL reader (§3, §4)
# =============================================================================

@dataclass(frozen=True)
class AclReferences:
    """A3-fixed external bytes for A0 (0 ACE) and the A1 positive fixture."""

    a0: bytes
    a1: bytes

    def __post_init__(self):
        for value in (self.a0, self.a1):
            if type(value) is not bytes or not MIN_ACL_BYTES <= len(value) <= MAX_ACL_BYTES:
                raise ValueError("ACL reference bytes must be 1..4096 bytes")
        if self.a0 == self.a1:
            raise ValueError("A0 and A1 references must differ")


def _rights_classes(mask: int) -> list[str]:
    classes = []
    if mask & MUTATE_MASK:
        classes.append("MUTATE")
    if mask & READ_TRAVERSE_MASK:
        classes.append("READ_TRAVERSE")
    if mask & SYNC_MASK:
        classes.append("SYNC")
    if mask & ~PERM_KNOWN_MASK:
        classes.append("UNKNOWN")
    return classes


def classify_ace(index: int, tag: int, guid: bytes, permission_mask: int,
                 entry_flag_mask: int, *, owner_trusted: bool) -> dict:
    """Decide one ACE by design3 §4.  DENY never cancels another ACE."""
    unknown_permission = permission_mask & ~PERM_KNOWN_MASK
    unknown_flag = entry_flag_mask & ~ENTRY_FLAG_KNOWN_MASK
    principal = PRINCIPALS.get(guid, "OTHER")
    mutate = bool(permission_mask & MUTATE_MASK)
    inherit = entry_flag_mask & ENTRY_FLAG_KNOWN_MASK
    if tag == ACL_EXTENDED_ALLOW and principal == "EVERYBODY" and mutate:
        decision, reason = INELIGIBLE, "EVERYBODY ALLOW grants MUTATE rights"
        if inherit:
            reason += " (with inheritance flags)"
    elif tag not in (ACL_EXTENDED_ALLOW, ACL_EXTENDED_DENY):
        decision, reason = UNRESOLVED, f"unknown ACE tag {tag}"
    elif unknown_permission:
        decision, reason = UNRESOLVED, f"unknown permission bits 0x{unknown_permission:x}"
    elif unknown_flag:
        decision, reason = UNRESOLVED, f"unknown entry flag bits 0x{unknown_flag:x}"
    elif tag == ACL_EXTENDED_DENY:
        decision, reason = UNRESOLVED, "DENY ACE has no closed ordered-evaluation rule"
    elif principal in ("GROUP", "NOBODY", "OTHER"):
        decision, reason = UNRESOLVED, f"{principal} principal is not in the closed set"
    elif entry_flag_mask & ENTRY_ONLY_INHERIT:
        decision, reason = UNRESOLVED, "ONLY_INHERIT ALLOW affects future descendants"
    elif inherit:
        decision, reason = UNRESOLVED, "inheritance flags cannot be closed from this node"
    elif principal == "OWNER" and not owner_trusted:
        decision = INELIGIBLE if mutate else ELIGIBLE
        reason = ("OWNER ALLOW MUTATE for an owner that is not 0/euid" if mutate
                  else "OWNER ALLOW without MUTATE")
    elif principal == "OWNER":
        decision, reason = ELIGIBLE, "OWNER ALLOW for owner 0/euid"
    else:
        decision, reason = ELIGIBLE, "EVERYBODY ALLOW limited to READ_TRAVERSE/SYNC"
    return {
        "index": index, "tag": tag, "guid_hex": guid.hex(),
        "permission_mask": permission_mask, "entry_flag_mask": entry_flag_mask,
        "unknown_bits": {"permission": unknown_permission, "entry_flag": unknown_flag},
        "principal_class": principal, "rights_classes": _rights_classes(permission_mask),
        "decision": decision, "reason": reason,
    }


def acl_flags_record(mask: int) -> dict:
    return {
        "mask": mask,
        "no_inherit": bool(mask & ACL_FLAG_NO_INHERIT),
        "defer_inherit": bool(mask & ACL_FLAG_DEFER_INHERIT),
        "private_bits": mask & ACL_FLAG_PRIVATE_MASK,
        "unknown_bits": mask & ~ACL_FLAG_RECORDED_MASK,
    }


class _AclStop(Exception):
    def __init__(self, stage, result, err, entry=None, diagnostic=None):
        super().__init__(stage)
        self.stage, self.result, self.err, self.entry = stage, result, err, entry
        self.diagnostic = diagnostic
        self.cleanup_error = None

def _preserve_cleanup_exception(primary, cleanup_error, detail):
    if primary.__cause__ is None:
        raise primary from cleanup_error
    primary.add_note(f"Additional cleanup failure: {detail}")


def _pointer_return(value) -> str:
    return "non-null" if value else "null"


def _walk_entries(adapter, acl):
    """Enumerate fields and retain the EINVAL terminal-call observation."""
    entries = []
    entry_id = ACL_FIRST_ENTRY
    while True:
        index = len(entries)
        result, err, entry = adapter.acl_get_entry(acl, entry_id)
        if result == -1 and err == errno_codes.EINVAL:
            return entries, {"entry_id": entry_id, "return": result, "errno": err}
        if result != 0 or not entry:
            raise _AclStop("acl_get_entry", result, err, index)
        if index >= MAX_ACL_ENTRIES:
            raise _AclStop("entry_limit", result, err, index)
        result, err, tag = adapter.acl_get_tag_type(entry)
        if result != 0:
            raise _AclStop("acl_get_tag_type", result, err, index)
        result, err, present, flags = adapter.acl_get_flagset_mask(entry)
        if result != 0 or not present or type(flags) is not int:
            raise _AclStop("acl_get_entry_flagset_np", result, err, index)
        result, err, permissions = adapter.acl_get_permset_mask(entry)
        if result != 0 or type(permissions) is not int:
            raise _AclStop("acl_get_permset_mask_np", result, err, index)
        guid, err, freed, free_err = adapter.acl_get_qualifier(entry)
        if type(guid) is not bytes or len(guid) != GUID_BYTES:
            raise _AclStop("acl_get_qualifier", _pointer_return(guid), err, index)
        if freed != 0:
            raise _AclStop("acl_free_qualifier", freed, free_err, index)
        entries.append((tag, guid, permissions, flags))
        entry_id = ACL_NEXT_ENTRY


def _acl_flag_mask(adapter, acl, stage: str) -> int:
    result, err, present, mask = adapter.acl_get_flagset_mask(acl)
    # A 0 return with a NULL borrowed pointer is unresolved, never mask 0.
    if result != 0 or not present or type(mask) is not int:
        raise _AclStop(stage, result, err)
    return mask


def _opaque_entry_records(entries):
    return [{"tag": tag, "guid_hex": guid.hex(), "permission_mask": permissions,
             "entry_flag_mask": flags}
            for tag, guid, permissions, flags in entries]


def _rebuild_stop(stage, operation, result, err, enumerated_count, created_count,
                  entry=None, observed=None, rebuilt_raw=None):
    diagnostic = {
        "operation": operation,
        "enumerated_count": {"present": True, "value": enumerated_count},
        "created_count": {"present": True, "value": created_count},
        "observed": {
            "present": True,
            "value": ({"return": result, "errno": err} if observed is None else observed),
        },
        "rebuilt_raw": ({"present": True, "value": rebuilt_raw}
                        if rebuilt_raw is not None else {"present": False}),
    }
    return _AclStop(stage, result, err, entry, diagnostic)


def _rebuild_acl(adapter, entries, flags, terminal, original_raw):
    """Build a fresh ACL from enumerated fields; never import the saved raw bytes."""
    enumerated_count = len(entries)
    created_count = 0
    working = None
    primary = None
    result_value = None
    rebuilt_ref = None
    try:
        working, err = adapter.acl_init(enumerated_count)
        if not working:
            raise _rebuild_stop("rebuild_init", "acl_init", "null", err,
                                enumerated_count, created_count)
        result, err, operation, flagset_present = adapter.acl_clear_acl_flags(working)
        if result != 0 or not flagset_present:
            observed = {"return": result, "errno": err}
            if operation == "acl_get_flagset_np":
                observed["out_pointer"] = "non-null" if flagset_present else "null"
            raise _rebuild_stop("rebuild_flags", operation, result, err,
                                enumerated_count, created_count, observed=observed)
        if flags & ACL_FLAG_NO_INHERIT:
            result, err, operation, flagset_present = adapter.acl_add_acl_flag(
                working, ACL_FLAG_NO_INHERIT)
            if result != 0 or not flagset_present:
                observed = {"return": result, "errno": err}
                if operation == "acl_get_flagset_np":
                    observed["out_pointer"] = "non-null" if flagset_present else "null"
                raise _rebuild_stop("rebuild_flags", operation, result, err,
                                    enumerated_count, created_count, observed=observed)
        for index, (tag, guid, permissions, entry_flags) in enumerate(entries):
            result, err, working, entry = adapter.acl_create_entry_np(
                working, ACL_LAST_ENTRY)
            if result != 0 or not entry:
                raise _rebuild_stop("rebuild_entry", "acl_create_entry_np", result, err,
                                    enumerated_count, created_count, index)
            created_count += 1
            for operation, call in (
                    ("acl_set_tag_type", lambda: adapter.acl_set_tag_type(entry, tag)),
                    ("acl_set_qualifier", lambda: adapter.acl_set_qualifier(entry, guid))):
                result, err = call()
                if result != 0:
                    raise _rebuild_stop("rebuild_fields", operation, result, err,
                                        enumerated_count, created_count, index)
            result, err, operation, permset_present = adapter.acl_set_permset_mask(
                entry, permissions)
            if result != 0 or not permset_present:
                raise _rebuild_stop("rebuild_fields", operation, result, err,
                                    enumerated_count, created_count, index)
            result, err, operation, flagset_present = adapter.acl_set_entry_flags(
                entry, entry_flags)
            if result != 0 or not flagset_present:
                observed = {"return": result, "errno": err}
                if operation == "acl_get_flagset_np":
                    observed["out_pointer"] = "non-null" if flagset_present else "null"
                raise _rebuild_stop("rebuild_fields", operation, result, err,
                                    enumerated_count, created_count, index,
                                    observed=observed)
        size, err = adapter.acl_size(working)
        if type(size) is not int or not MIN_ACL_BYTES <= size <= MAX_ACL_BYTES:
            raise _rebuild_stop("rebuild_export", "acl_size", size, err,
                                enumerated_count, created_count)
        copied, err, buffer = adapter.acl_copy_ext(working, size)
        if type(copied) is not int or copied != size or len(buffer) < size:
            raise _rebuild_stop("rebuild_export", "acl_copy_ext", copied, err,
                                enumerated_count, created_count)
        rebuilt_raw = bytes(buffer[:size])
        rebuilt_ref = {"length": size, "sha256": _sha256(rebuilt_raw)}
        observed = {"acl_flags": flags, "aces": _opaque_entry_records(entries)}
        if (created_count != enumerated_count or len(entries) != enumerated_count or
                terminal["return"] != -1 or terminal["errno"] != errno_codes.EINVAL or
                rebuilt_raw != original_raw):
            raise _rebuild_stop("rebuild_compare", "compare", None, None,
                                enumerated_count, created_count, observed=observed,
                                rebuilt_raw=rebuilt_ref)
        result_value = {
            "raw": rebuilt_raw,
            "count_check": {
                "method": "opaque-rebuild-exact-v1",
                "enumerated_count": enumerated_count,
                "created_count": created_count,
                "ace_count": len(entries),
                "terminal": terminal,
                "rebuilt_raw": rebuilt_ref,
                "bytes_equal": True,
            },
        }
    except _AclStop as stop:
        primary = stop
    finally:
        if working:
            active_exception = sys.exc_info()[1]
            try:
                freed, free_err = adapter.acl_free_with_errno(working)
            except Exception as cleanup_error:
                if primary is not None:
                    primary.cleanup_error = {
                        "operation": "acl_free",
                        "exception": type(cleanup_error).__name__,
                    }
                elif active_exception is not None:
                    _preserve_cleanup_exception(
                        active_exception, cleanup_error,
                        f"acl_free raised {type(cleanup_error).__name__}")
                else:
                    raise
            else:
                if freed != 0:
                    if primary is not None:
                        primary.cleanup_error = {
                            "operation": "acl_free", "return": freed, "errno": free_err}
                    elif active_exception is not None:
                        cleanup_error = OSError(
                            f"acl_free returned {freed} errno={free_err}")
                        _preserve_cleanup_exception(
                            active_exception, cleanup_error, str(cleanup_error))
                    else:
                        primary = _rebuild_stop("rebuild_free", "acl_free", freed, free_err,
                                                enumerated_count, created_count,
                                                rebuilt_raw=rebuilt_ref)
    if primary is not None:
        raise primary
    return result_value



def _is_a1_shape(entries, flags: int) -> bool:
    return (flags == 0 and len(entries) == 1 and
            entries[0] == (ACL_EXTENDED_ALLOW, GUID_OWNER, PERM_BITS["READ_ATTRIBUTES"], 0))


def read_acl(adapter, fd: int, references: AclReferences, raw_path: str, *,
             owner_trusted: bool):
    """Return ``(observation, aces | None, raw | None, findings)`` for one held FD."""
    requested = {"type": ACL_TYPE_EXTENDED}
    calls: dict = {}
    handle, err = adapter.acl_get_fd_np(fd, ACL_TYPE_EXTENDED)
    calls["acl_get_fd_np"] = {"return": _pointer_return(handle), "errno": err}
    if not handle:
        observation = {
            "status": "error", "stage": "acl_get_fd_np", "return": "null", "errno": err,
            "requested": requested, "calls": calls, "raw": {"present": False},
            "failed_entry": {"present": False},
        }
        return observation, None, None, [_finding(
            UNRESOLVED, f"acl_get_fd_np NULL errno={err}; never treated as A0 or no-ACL")]
    raw = None
    raw_ref = None
    findings: list[dict] = []
    error_observation = None
    error_findings = None
    free_result, free_err = 0, 0
    free_exception = None
    try:
        try:
            size, err = adapter.acl_size(handle)
            calls["acl_size"] = {"return": size, "errno": err}
            if type(size) is not int or not MIN_ACL_BYTES <= size <= MAX_ACL_BYTES:
                raise _AclStop("acl_size", size, err)
            copied, err, buffer = adapter.acl_copy_ext(handle, size)
            calls["acl_copy_ext"] = {"return": copied, "errno": err}
            if type(copied) is not int or copied != size or len(buffer) < size:
                raise _AclStop("acl_copy_ext", copied, err)
            raw = bytes(buffer[:size])
            raw_ref = {"path": raw_path, "sha256": _sha256(raw), "length": size}
            flags = _acl_flag_mask(adapter, handle, "acl_get_flagset_np")
            entries, terminal = _walk_entries(adapter, handle)
            rebuilt = _rebuild_acl(adapter, entries, flags, terminal, raw)
            count_check = rebuilt["count_check"]
        except _AclStop as stop:
            error_observation = {
                "status": "error", "stage": stop.stage, "requested": requested,
                "calls": calls,
                "raw": {"present": True, "value": raw_ref} if raw_ref else {"present": False},
                "failed_entry": ({"present": True, "value": stop.entry}
                                 if stop.entry is not None else {"present": False}),
            }
            if stop.stage != "rebuild_compare":
                error_observation.update({"return": stop.result, "errno": stop.err})
            if stop.diagnostic is not None:
                error_observation["rebuild_diagnostic"] = stop.diagnostic
            reason = f"ACL {stop.stage} failed"
            if stop.stage != "rebuild_compare":
                reason += f" (return={stop.result} errno={stop.err})"
            if stop.cleanup_error is not None:
                if "exception" in stop.cleanup_error:
                    reason += (f"; cleanup {stop.cleanup_error['operation']} raised "
                               f"{stop.cleanup_error['exception']}")
                else:
                    reason += (f"; cleanup {stop.cleanup_error['operation']} failed "
                               f"(return={stop.cleanup_error['return']} "
                               f"errno={stop.cleanup_error['errno']})")
            error_findings = [_finding(UNRESOLVED, reason)]
    finally:
        active_exception = sys.exc_info()[1]
        try:
            free_result, free_err = adapter.acl_free_with_errno(handle)
        except Exception as cleanup_error:
            if error_observation is not None:
                free_exception = type(cleanup_error).__name__
            elif active_exception is not None:
                _preserve_cleanup_exception(active_exception, cleanup_error,
                                            f"acl_free raised {type(cleanup_error).__name__}")
            else:
                raise
        else:
            if (free_result != 0 and error_observation is None and
                    active_exception is not None):
                cleanup_error = OSError(
                    f"acl_free returned {free_result} errno={free_err}")
                _preserve_cleanup_exception(active_exception, cleanup_error,
                                            str(cleanup_error))
    if error_observation is not None:
        if free_exception is not None:
            error_findings.append(_finding(
                UNRESOLVED, f"ACL acl_free raised {free_exception} "
                f"after {error_observation['stage']}"))
        elif free_result != 0:
            error_findings.append(_finding(
                UNRESOLVED, f"ACL acl_free failed after {error_observation['stage']} "
                f"(return={free_result} errno={free_err})"))
        return error_observation, None, raw, error_findings
    if free_result != 0:
        observation = {
            "status": "error", "stage": "acl_free", "return": free_result, "errno": free_err,
            "requested": requested, "calls": calls,
            "raw": {"present": True, "value": raw_ref},
            "failed_entry": {"present": False},
        }
        return observation, None, raw, [_finding(UNRESOLVED, "acl_free of observed ACL failed")]
    aces = [classify_ace(index, *entry, owner_trusted=owner_trusted)
            for index, entry in enumerate(entries)]
    a0_match = not entries and flags == 0 and raw == references.a0
    a1_match = raw == references.a1 and _is_a1_shape(entries, flags)
    if raw == references.a1 and not a1_match:
        findings.append(_finding(UNRESOLVED, "raw equals A1 reference but opaque decode differs"))
    if a1_match:
        aces[0] = {**aces[0], "decision": FIXTURE_RECOGNIZED, "reason": A1_FIXTURE_REASON}
        findings.append(_finding(UNRESOLVED, A1_FIXTURE_REASON))
    if not entries and not a0_match:
        findings.append(_finding(UNRESOLVED, "0-ACE ACL is not byte-identical to A3 A0"))
    flag_record = acl_flags_record(flags)
    if flag_record["unknown_bits"]:
        findings.append(_finding(UNRESOLVED, f"unknown ACL flag bits 0x{flag_record['unknown_bits']:x}"))
    if flag_record["private_bits"]:
        findings.append(_finding(UNRESOLVED, f"filesystem-private ACL flag bits 0x{flag_record['private_bits']:x}"))
    if flag_record["defer_inherit"]:
        findings.append(_finding(UNRESOLVED, "ACL DEFER_INHERIT schedule is not interpreted"))
    findings.extend(_finding(ace["decision"], f"ACE {ace['index']}: {ace['reason']}")
                    for ace in aces if ace["decision"] in (INELIGIBLE, UNRESOLVED))
    observation = {
        "status": "success", "stage": "complete", "calls": calls, "requested": requested,
        "raw": raw_ref, "acl_flags": flag_record, "ace_count": len(aces),
        "count_check": count_check, "a0_match": a0_match, "a1_match": a1_match,
    }
    return observation, aces, raw, findings


# =============================================================================
# mount reader (§5)
# =============================================================================

def _fixed_string(value, length: int) -> str:
    if type(value) is not bytes or len(value) != length:
        raise ValueError("fixed string buffer has the wrong size")
    end = value.find(b"\0")
    if end < 0:
        raise ValueError("fixed string buffer is not NUL terminated")
    return value[:end].decode("utf-8", errors="strict")


def decode_statfs(raw: dict) -> dict:
    """Typed statfs record; fixed buffers must be NUL terminated UTF-8."""
    fsid = raw["fsid"]
    if len(fsid) != 2 or any(type(item) is not int for item in fsid):
        raise ValueError("fsid is not two integers")
    for key in ("owner", "type", "flags", "fssubtype"):
        if type(raw[key]) is not int or not 0 <= raw[key] <= 0xFFFFFFFF:
            raise ValueError(f"{key} is not u32")
    return {
        "fsid": [fsid[0], fsid[1]], "owner": raw["owner"], "type": raw["type"],
        "flags": raw["flags"], "fssubtype": raw["fssubtype"],
        "fstypename": _fixed_string(raw["fstypename"], MFSTYPENAMELEN),
        "mntonname": _fixed_string(raw["mntonname"], MAXPATHLEN),
        "mntfromname": _fixed_string(raw["mntfromname"], MAXPATHLEN),
    }


def match_mount(fstatfs: dict, table: list[dict]) -> dict:
    """Exact full-field match only; a partial fsid/mountpoint hit is a conflict."""
    full = [index for index, entry in enumerate(table) if entry == fstatfs]
    partial = [index for index, entry in enumerate(table)
               if entry != fstatfs and (entry["fsid"] == fstatfs["fsid"] or
                                        entry["mntonname"] == fstatfs["mntonname"])]
    if len(full) == 1 and not partial:
        return {"kind": "unique", "index": full[0]}
    if not full and not partial:
        return {"kind": "none"}
    return {"kind": "conflict", "indexes": sorted(full + partial)}


def read_mount(adapter, fd: int):
    """Return ``(observation, findings)``."""
    result, err, raw = adapter.fstatfs(fd)
    fstatfs_call = {"return": result, "errno": err}
    fstatfs = None
    stage = None
    if result != 0 or raw is None:
        stage = "fstatfs"
    else:
        try:
            fstatfs = decode_statfs(raw)
        except (ValueError, KeyError, TypeError, UnicodeDecodeError):
            stage = "decode_fstatfs"
    count, table_err, entries = adapter.getmntinfo_r_np(MOUNT_TABLE_FLAGS)
    table_call = {"return": count, "errno": table_err}
    table = None
    if type(count) is not int or count <= 0 or entries is None or len(entries) != count:
        stage = stage or "getmntinfo_r_np"
    else:
        try:
            table = {"count": count, "entries": [decode_statfs(entry) for entry in entries]}
        except (ValueError, KeyError, TypeError, UnicodeDecodeError):
            stage = stage or "decode_mount_table"
    if stage is not None:
        failed = fstatfs_call if stage in ("fstatfs", "decode_fstatfs") else table_call
        observation = {
            "status": "error", "stage": stage, "return": failed["return"],
            "errno": failed["errno"], "requested": {"mount_table_flags": MOUNT_TABLE_FLAGS},
            "fstatfs_call": {"present": True, "value": fstatfs_call},
            "mount_table_call": {"present": True, "value": table_call},
            "fstatfs": {"present": True, "value": fstatfs} if fstatfs else {"present": False},
            "mount_table": {"present": True, "value": table} if table else {"present": False},
        }
        return observation, [_finding(UNRESOLVED, f"mount {stage} failed (errno={failed['errno']})")]
    match = match_mount(fstatfs, table["entries"])
    findings = []
    if fstatfs["flags"] & MNT_UNKNOWNPERMISSIONS:
        findings.append(_finding(INELIGIBLE, "MNT_UNKNOWNPERMISSIONS ignores ownership"))
    unknown = fstatfs["flags"] & ~MNT_VISFLAGMASK
    if unknown:
        findings.append(_finding(UNRESOLVED, f"unknown visible mount flags 0x{unknown:x}"))
    if match["kind"] == "none":
        findings.append(_finding(UNRESOLVED, "no mount table entry matches fstatfs"))
    elif match["kind"] == "conflict":
        findings.append(_finding(UNRESOLVED, "mount table has multiple or conflicting entries"))
    observation = {
        "status": "success", "stage": "complete", "fstatfs_call": fstatfs_call,
        "mount_table_call": table_call, "fstatfs": fstatfs, "mount_table": table,
        "match": match,
    }
    return observation, findings


# =============================================================================
# fgetattrlist buffer contract (§6)
# =============================================================================

class AttrBufferError(Exception):
    def __init__(self, stage: str, problem: str, *, length=None, returned=None,
                 missing=(0, 0), unexpected=(0, 0)):
        super().__init__(problem)
        self.stage, self.problem, self.length = stage, problem, length
        self.returned, self.missing, self.unexpected = returned, missing, unexpected


def parse_attr_buffer(buffer: bytes, buffer_size: int = ATTR_BUFFER_SIZE):
    """Validate a returned fgetattrlist buffer.  Returns (length, returned, decoded)."""
    if type(buffer) is not bytes or len(buffer) != buffer_size or buffer_size < ATTR_HEADER_BYTES:
        raise AttrBufferError("validate_length", "buffer does not have the requested size")
    (length,) = struct.unpack_from("<I", buffer, 0)
    if length > buffer_size:
        raise AttrBufferError("validate_length", "returned length exceeds buffer (truncated)")
    if length < ATTR_HEADER_BYTES:
        raise AttrBufferError("validate_length", "returned length shorter than header")
    returned = struct.unpack_from("<5I", buffer, 4)
    common, vol, dirattr, fileattr, fork = returned
    returned_pair = (common, fork)
    missing = (REQUIRED_COMMON & ~common, REQUIRED_FORK & ~fork)
    unexpected = (common & ~REQUESTED_COMMON, (fork & ~REQUESTED_FORK) | vol | dirattr | fileattr)
    if missing != (0, 0):
        raise AttrBufferError("validate_returned_masks", "required returned bits missing",
                              length=length, returned=returned_pair, missing=missing,
                              unexpected=unexpected)
    if unexpected != (0, 0):
        raise AttrBufferError("validate_returned_masks", "unrequested attribute bits returned",
                              length=length, returned=returned_pair, unexpected=unexpected)
    cursor = ATTR_HEADER_BYTES
    fixed_end = cursor + sum(_FIXED_SIZE[kind] for _, kind in _COMMON_LAYOUT + _FORK_LAYOUT)
    if fixed_end > length:
        raise AttrBufferError("decode_fixed", "fixed attributes exceed returned length",
                              length=length, returned=returned_pair)
    data = buffer[:length]
    decoded: dict = {}
    for layout, names in ((_COMMON_LAYOUT, _COMMON_NAMES), (_FORK_LAYOUT, _FORK_NAMES)):
        for bit, kind in layout:
            if kind == "fsid":
                decoded[names[bit]] = list(struct.unpack_from("<ii", data, cursor))
            elif kind == "u32":
                decoded[names[bit]] = struct.unpack_from("<I", data, cursor)[0]
            elif kind == "i32":
                decoded[names[bit]] = struct.unpack_from("<i", data, cursor)[0]
            elif kind == "u64":
                decoded[names[bit]] = struct.unpack_from("<Q", data, cursor)[0]
            else:
                decoded[names[bit]] = _attr_reference(data, cursor, fixed_end, length,
                                                      returned_pair)
            cursor += _FIXED_SIZE[kind]
    return length, returned_pair, decoded


def _attr_reference(data: bytes, position: int, fixed_end: int, length: int, returned) -> str:
    offset, size = struct.unpack_from("<iI", data, position)
    start = position + offset

    def fail(problem) -> NoReturn:
        raise AttrBufferError("decode_reference", problem, length=length, returned=returned)

    if offset <= 0 or start < fixed_end or start % 4:
        fail("attrreference offset out of range or misaligned")
    if size < 2 or size > PATH_MAX or start + size > length:
        fail("attrreference length out of range")
    value = data[start:start + size]
    if value[-1] != 0 or b"\0" in value[:-1]:
        fail("path is not exactly NUL terminated")
    try:
        text = value[:-1].decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        fail("path is not UTF-8")
    if not text.startswith("/"):
        fail("path is not absolute")
    return text


def _buffer_checks(missing=(0, 0), unexpected=(0, 0), problem="none") -> dict:
    return {"buffer_size": ATTR_BUFFER_SIZE, "missing_common": missing[0],
            "missing_fork": missing[1], "unexpected_common": unexpected[0],
            "unexpected_fork": unexpected[1], "problem": problem}


def read_attr(adapter, fd: int, raw_path: str):
    """Return ``(observation, raw | None, findings)``.  Failures never mean "absent"."""
    requested = {"options": ATTR_OPTIONS, "common": REQUESTED_COMMON, "fork": REQUESTED_FORK,
                 "buffer_size": ATTR_BUFFER_SIZE}
    result, err, buffer = adapter.fgetattrlist(fd, REQUESTED_COMMON, REQUESTED_FORK,
                                               ATTR_OPTIONS, ATTR_BUFFER_SIZE)
    if result != 0:
        observation = {
            "status": "error", "stage": "fgetattrlist", "return": result, "errno": err,
            "requested": requested, "buffer_length": {"present": False},
            "returned_common": {"present": False}, "returned_fork": {"present": False},
            "buffer_checks": {"present": False}, "raw": {"present": False},
        }
        return observation, None, [_finding(UNRESOLVED, f"fgetattrlist failed errno={err}")]
    try:
        length, returned, decoded = parse_attr_buffer(buffer)
    except AttrBufferError as error:
        raw = None
        raw_value: dict = {"present": False}
        if error.length is not None:
            raw = buffer[:error.length]
            raw_value = {"present": True,
                         "value": {"path": raw_path, "sha256": _sha256(raw), "length": len(raw)}}
        observation = {
            "status": "error", "stage": error.stage, "return": result, "errno": err,
            "requested": requested,
            "buffer_length": ({"present": True, "value": error.length}
                              if error.length is not None else {"present": False}),
            "returned_common": ({"present": True, "value": error.returned[0]}
                                if error.returned else {"present": False}),
            "returned_fork": ({"present": True, "value": error.returned[1]}
                              if error.returned else {"present": False}),
            "buffer_checks": {"present": True, "value": _buffer_checks(
                error.missing, error.unexpected, error.problem)},
            "raw": raw_value,
        }
        return observation, raw, [_finding(UNRESOLVED, f"attribute {error.stage}: {error.problem}")]
    raw = buffer[:length]
    observation = {
        "status": "success", "stage": "complete", "call": {"return": result, "errno": err},
        "options": ATTR_OPTIONS, "requested_common": REQUESTED_COMMON,
        "requested_fork": REQUESTED_FORK, "buffer_length": length,
        "returned_common": returned[0], "returned_fork": returned[1], "decoded": decoded,
        "buffer_checks": _buffer_checks(),
        "raw": {"path": raw_path, "sha256": _sha256(raw), "length": length},
    }
    return observation, raw, []


# =============================================================================
# component walk (§7) and collector
# =============================================================================

class PosixWalkOps:
    """Real no-follow directory-FD operations.  Read only."""

    def open_fs_root(self) -> int:
        """The only absolute open is "/" itself; every other component is openat-relative."""
        return os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)

    def lstat_fs_root(self):
        return os.lstat("/")

    def listdir(self, dir_fd: int) -> list[str]:
        return os.listdir(dir_fd)

    def lstat_at(self, dir_fd: int, name: str):
        return os.stat(name, dir_fd=dir_fd, follow_symlinks=False)

    def open_at(self, dir_fd: int, name: str, flags: int) -> int:
        return os.open(name, flags, dir_fd=dir_fd)

    def fstat(self, fd: int):
        return os.fstat(fd)

    def close(self, fd: int) -> None:
        os.close(fd)


@dataclass(frozen=True)
class TargetSpec:
    target_root_id: str
    root_path: str
    registered_path: str
    expected_role: str
    leaf_type: str  # "directory" | "regular"


@dataclass(frozen=True)
class Provenance:
    host_product: str
    host_build: str
    host_arch: str
    host_kernel: str
    source_oid: str
    collector_identity: str
    collector_sha256: str
    recorded_at: str


@dataclass(frozen=True)
class ResearchBundle:
    observation: dict
    files: dict  # relative path -> bytes (observation.json, TSVs, raw/*)
    references: AclReferences

def _clean_absolute(path: str, what: str) -> None:
    if type(path) is not str or not path.startswith("/") or "\0" in path:
        raise ValueError(f"{what} must be an absolute path")
    if path != "/" and (path.endswith("/") or "//" in path):
        raise ValueError(f"{what} has duplicate or trailing slash")
    if unicodedata.normalize("NFC", path) != path:
        raise ValueError(f"{what} is not NFC (Unicode alias)")
    if "$" in path:
        raise ValueError(f"{what} contains a variable reference")
    if len(path.encode("utf-8")) >= PATH_MAX:
        raise ValueError(f"{what} exceeds PATH_MAX")
    if any(part in (".", "..", "~") for part in path.split("/")[1:]):
        raise ValueError(f"{what} contains a dot, dot-dot or tilde component")


def split_registered_path(root_path: str, registered_path: str) -> list[str]:
    """Reject spelling that would need repair; never normalize it into acceptance."""
    _clean_absolute(root_path, "root path")
    _clean_absolute(registered_path, "registered path")
    if registered_path == root_path:
        return []
    prefix = "/" if root_path == "/" else root_path + "/"
    if not registered_path.startswith(prefix) or registered_path == prefix:
        raise ValueError("registered path is outside the trusted root")
    components = registered_path[len(prefix):].split("/")
    for name in components:
        if not name or len(name.encode("utf-8")) > 255:
            raise ValueError("registered path has an empty or overlong component")
    return components


def _node_role(index: int, root_index: int, root_is_target: bool) -> str:
    if root_is_target and index == root_index:
        return ROLE_REGISTERED
    return ROLE_SYSTEM_ANCESTOR if index <= root_index else ROLE_REGISTERED



def walk_names(root_path: str, registered_path: str) -> tuple[list[str], int]:
    """Every component from "/" to the leaf, and the node index of the trusted root.

    Components at or above the trusted root are system ancestors: each is walked with
    fstatat/openat no-follow from "/" and policy checked like every other node (§7).
    """
    components = split_registered_path(root_path, registered_path)
    ancestors = [] if root_path == "/" else root_path[1:].split("/")
    for name in ancestors:
        if not name or len(name.encode("utf-8")) > 255:
            raise ValueError("root path has an empty or overlong component")
    return ancestors + components, len(ancestors)


def _stat_type(mode: int) -> str:
    if stat_mod.S_ISDIR(mode):
        return "directory"
    if stat_mod.S_ISREG(mode):
        return "regular"
    if stat_mod.S_ISLNK(mode):
        return "symlink"
    return "special"


def _metadata(value) -> dict:
    return {"status": "success", "dev": value.st_dev, "ino": value.st_ino,
            "type": _stat_type(value.st_mode), "uid": value.st_uid, "gid": value.st_gid,
            "mode": stat_mod.S_IMODE(value.st_mode), "flags": value.st_flags,
            "nlink": value.st_nlink, "size": value.st_size}


_IDENTITY_FIELDS = ("dev", "ino", "type", "uid", "gid", "mode", "flags", "nlink")


def _same_identity(left: dict, right: dict) -> bool:
    return all(left[key] == right[key] for key in _IDENTITY_FIELDS)


def _call_error(stage: str, error: OSError, requested: str) -> dict:
    return {"status": "error", "stage": stage, "return": -1,
            "errno": error.errno if type(error.errno) is int else -1, "requested": requested}


def _not_called(reason: str) -> dict:
    return {"status": "not_called", "reason": reason}


def _ok(value: int = 0) -> dict:
    return {"status": "success", "return": value}


def _open_flags(expected_type: str) -> int:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    if expected_type == "directory":
        flags |= os.O_DIRECTORY
    else:
        flags |= os.O_NONBLOCK
    return flags


def _evidence_class(adapter, ops) -> str:
    library = getattr(adapter, "library", None)
    if (type(adapter) is LibSystemAdapter and type(ops) is PosixWalkOps and
            isinstance(library, ctypes.CDLL) and getattr(library, "_name", None) == LIBSYSTEM_PATH):
        return "host-readonly"
    return "synthetic"


class _Node:
    def __init__(self, index, logical_path, expected_type, parent_identity, role):
        self.index = index
        self.role = role
        self.logical_path = logical_path
        self.expected_type = expected_type
        self.parent_identity = parent_identity
        self.walk = {"open_flags": _open_flags(expected_type), "listing": None,
                     "lstat": None, "open": None, "fstat": None}
        self.fd = None
        self.moments = {}
        self.findings: list[dict] = []

    def fail(self, decision, reason):
        self.findings.append(_finding(decision, reason))


def _skip_moment(metadata: dict, reason: str) -> dict:
    return {"metadata": metadata, "acl": _not_called(reason), "mount": _not_called(reason),
            "attr": _not_called(reason)}


class _Collector:
    def __init__(self, spec, adapter, references, ops):
        self.spec, self.adapter, self.references, self.ops = spec, adapter, references, ops
        self.euid = os.geteuid()
        self.files: dict[str, bytes] = {}
        self.nodes: list[_Node] = []
        self.missing = None
        self.transition = []

    def raw_path(self, index, moment, kind):
        return f"raw/{self.spec.target_root_id}/{index}/{moment}/{kind}.bin"

    def observe(self, node: _Node, moment: str, metadata: dict) -> None:
        owner_trusted = metadata["uid"] in (0, self.euid)
        acl, aces, acl_raw, acl_findings = read_acl(
            self.adapter, node.fd, self.references, self.raw_path(node.index, moment, "acl"),
            owner_trusted=owner_trusted)
        mount, mount_findings = read_mount(self.adapter, node.fd)
        attr, attr_raw, attr_findings = read_attr(
            self.adapter, node.fd, self.raw_path(node.index, moment, "attr"))
        record = {"metadata": metadata, "acl": acl, "mount": mount, "attr": attr}
        if aces is not None:
            record["aces"] = aces
        if acl_raw is not None:
            self.files[self.raw_path(node.index, moment, "acl")] = acl_raw
        if attr_raw is not None:
            self.files[self.raw_path(node.index, moment, "attr")] = attr_raw
        node.moments[moment] = record
        findings = acl_findings + mount_findings + attr_findings
        if moment == "before":
            node.findings.extend(findings)
            self.attr_checks(node, metadata, mount, attr)
        else:
            for item in findings:
                if item["decision"] != ELIGIBLE:
                    node.fail(UNRESOLVED, f"after observation: {item['reason']}")

    def attr_checks(self, node: _Node, metadata: dict, mount: dict, attr: dict) -> None:
        if attr["status"] != "success":
            return
        decoded = attr["decoded"]
        if decoded["fileid"] != metadata["ino"]:
            node.fail(UNRESOLVED, "ATTR_CMN_FILEID differs from fstat st_ino")
        if decoded["objtype"] != _OBJTYPE_FOR.get(metadata["type"], -1):
            node.fail(UNRESOLVED, "ATTR_CMN_OBJTYPE differs from fstat type")
        if decoded["realdevid"] != metadata["dev"]:
            node.fail(UNRESOLVED, "REALDEVID differs from ordinary-view fstat st_dev; "
                                  "logical/physical correspondence is unqualified")
        if mount["status"] == "success" and decoded["realfsid"] != mount["fstatfs"]["fsid"]:
            node.fail(UNRESOLVED, "REALFSID differs from fstatfs f_fsid")
        if decoded["nofirmlinkpath"] != node.logical_path:
            self.transition.append(node.index)
            node.fail(UNRESOLVED, "NOFIRMLINKPATH differs from the logical path "
                                  "(unregistered firmlink mapping)")
        parent = self.nodes[node.index - 1] if node.index else None
        if parent is not None and parent.moments.get("before", {}).get("metadata", {}).get("dev") == metadata["dev"]:
            if decoded["parentid"] != parent.moments["before"]["metadata"]["ino"]:
                node.fail(UNRESOLVED, "ATTR_CMN_PARENTID differs from the held parent identity")

        if (self.spec.expected_role == "V" and
                node.logical_path == self.spec.registered_path and
                mount["status"] == "success" and
                mount["fstatfs"]["mntonname"] != node.logical_path):
            node.fail(UNRESOLVED, "V role target is not the observed volume mount root")

    def policy(self, node: _Node, metadata: dict) -> bool:
        """Node type/owner policy; returns False when the walk must stop here."""
        kind = metadata["type"]
        if kind == "symlink":
            node.fail(INELIGIBLE, "component is a symlink")
            return False
        if kind == "special":
            node.fail(INELIGIBLE, "component is a special file")
            return False
        if kind != node.expected_type:
            node.fail(INELIGIBLE, f"expected {node.expected_type}, found {kind}")
            return False
        if kind == "regular" and metadata["nlink"] != 1:
            node.fail(INELIGIBLE, "regular file has hardlinks (nlink != 1)")
            return False
        if metadata["uid"] not in (0, self.euid):
            node.fail(INELIGIBLE, f"{node.role}: owner is neither 0 nor euid")
        if metadata["mode"] & 0o022:
            node.fail(INELIGIBLE, f"{node.role}: group or other write permission")
        return True

    def open_node(self, node: _Node, parent_fd, name) -> bool:
        ops = self.ops
        requested = f"fstatat({name!r}, AT_SYMLINK_NOFOLLOW)" if name else "lstat('/')"
        if name is None:
            node.walk["listing"] = _not_called("filesystem root '/' has no parent directory")
            try:
                pre = ops.lstat_fs_root()
            except OSError as error:
                node.walk["lstat"] = _call_error("lstat", error, requested)
                return self.stop_walk(node, error, "/")
        else:
            try:
                listing = ops.listdir(parent_fd)
            except OSError as error:
                node.walk["listing"] = _call_error("listing", error, "listdir(parent dirfd)")
                return self.stop_walk(node, error, "parent listing")
            node.walk["listing"] = _ok()
            try:
                pre = ops.lstat_at(parent_fd, name)
            except OSError as error:
                node.walk["lstat"] = _call_error("lstat", error, requested)
                return self.stop_walk(node, error, name)
            if name not in listing:
                node.walk["lstat"] = _ok()
                node.fail(INELIGIBLE, "case/Unicode alias: spelling is not the on-disk entry name")
                return self.stop_walk(node, None, name, metadata=_metadata(pre))
        node.walk["lstat"] = _ok()
        metadata = _metadata(pre)
        if not self.policy(node, metadata):
            return self.stop_walk(node, None, name, metadata=metadata)
        flags = node.walk["open_flags"]
        try:
            fd = ops.open_fs_root() if name is None else ops.open_at(parent_fd, name, flags)
        except OSError as error:
            node.walk["open"] = _call_error("open", error, "open(O_NOFOLLOW)")
            if error.errno == errno_codes.ELOOP:
                node.fail(INELIGIBLE, "symlink appeared at no-follow open")
            return self.stop_walk(node, error, name, metadata=metadata)
        node.fd = fd
        node.walk["open"] = _ok(fd)
        try:
            held = _metadata(ops.fstat(fd))
        except OSError as error:
            node.walk["fstat"] = _call_error("fstat", error, "fstat(held fd)")
            return self.stop_walk(node, error, name, metadata=metadata)
        node.walk["fstat"] = _ok()
        if not _same_identity(held, metadata):
            node.fail(UNRESOLVED, "lstat metadata differs from the opened FD (replaced during walk)")
            self.observe(node, "before", held)
            return False
        self.observe(node, "before", held)
        return not any(item["decision"] != ELIGIBLE for item in node.findings)

    def stop_walk(self, node, error, name, metadata=None) -> bool:
        for key in ("listing", "lstat", "open", "fstat"):
            if node.walk[key] is None:
                node.walk[key] = _not_called("walk stopped at an earlier step")
        if error is not None:
            if error.errno == errno_codes.ENOENT:
                self.missing = node.index
                node.fail(UNRESOLVED, f"missing-layout: {name!r} does not exist (not created)")
            else:
                node.fail(UNRESOLVED, f"walk error errno={error.errno} at {name!r}")
        meta = metadata if metadata is not None else _not_called("metadata not obtained")
        node.moments["before"] = _skip_moment(meta, "component was not opened")
        return False

    def walk(self, names: list[str], root_index: int) -> None:
        spec = self.spec
        root_is_target = spec.root_path == spec.registered_path
        top = _Node(0, "/", "directory", {"kind": "filesystem-root"},
                    _node_role(0, root_index, root_is_target))
        self.nodes.append(top)
        if not self.open_node(top, None, None):
            return
        logical = "/"
        for offset, name in enumerate(names, start=1):
            parent = self.nodes[-1]
            logical = ("" if logical == "/" else logical) + "/" + name
            kind = spec.leaf_type if offset == len(names) else "directory"
            meta = parent.moments["before"]["metadata"]
            node = _Node(offset, logical, kind, {"kind": "node", "dev": meta["dev"],
                                                 "ino": meta["ino"]},
                         _node_role(offset, root_index, root_is_target))
            self.nodes.append(node)
            opened = self.open_node(node, parent.fd, name)
            parent_mount = parent.moments["before"]["mount"]
            mount = node.moments["before"]["mount"]
            if (parent_mount["status"] == "success" and mount["status"] == "success" and
                    parent_mount["fstatfs"] != mount["fstatfs"]):
                self.transition.append(node.index)
                node.fail(UNRESOLVED, "mount identity changes between components "
                                      "(unregistered transition)")
                return
            if not opened:
                return


    def after(self, names: list[str]) -> None:
        for node in self.nodes:
            if node.fd is None:
                node.moments["after"] = _skip_moment(
                    _not_called("component was not held"), "component was not held")
                continue
            try:
                metadata = _metadata(self.ops.fstat(node.fd))
            except OSError as error:
                node.fail(UNRESOLVED, f"after fstat failed errno={error.errno}")
                node.moments["after"] = _skip_moment(
                    _call_error("fstat", error, "fstat(held fd)"), "after fstat failed")
                continue
            self.observe(node, "after", metadata)
            self.compare(node)
        self.rewalk(names)

    def compare(self, node: _Node) -> None:
        before, after = node.moments["before"], node.moments["after"]
        if not _same_identity(before["metadata"], after["metadata"]):
            node.fail(UNRESOLVED, "held FD metadata changed between before and after")
        if _acl_identity(before["acl"]) != _acl_identity(after["acl"]):
            node.fail(UNRESOLVED, "ACL raw digest or status changed between before and after")
        if _mount_identity(before["mount"]) != _mount_identity(after["mount"]):
            node.fail(UNRESOLVED, "mount record changed between before and after")
        if _attr_identity(before["attr"]) != _attr_identity(after["attr"]):
            node.fail(UNRESOLVED, "firmlink attributes changed between before and after")

    def rewalk(self, names: list[str]) -> None:
        """Absolute re-walk from "/"; held dirfd agreement alone is not accepted."""
        held = [node for node in self.nodes if node.fd is not None]
        if not held:
            return
        opened = []
        current = held[0]
        try:
            fd = self.ops.open_fs_root()
            opened.append(fd)
            for current in held:
                if current.index:
                    name = names[current.index - 1]
                    fd = self.ops.open_at(fd, name, current.walk["open_flags"])
                    opened.append(fd)
                identity = _metadata(self.ops.fstat(fd))
                if not _same_identity(identity, current.moments["after"]["metadata"]):
                    current.fail(UNRESOLVED, "absolute path re-walk reaches a different object")
                    return
        except OSError as error:
            current.fail(UNRESOLVED, f"absolute path re-walk failed errno={error.errno}")
        finally:
            for fd in opened:
                self.ops.close(fd)

    def close(self) -> None:
        for node in self.nodes:
            if node.fd is not None:
                self.ops.close(node.fd)
                node.fd = None


def _acl_identity(value: dict):
    if value["status"] == "success":
        return ("success", value["raw"]["sha256"], value["ace_count"])
    return (value["status"], value.get("stage"), value.get("errno"))


def _mount_identity(value: dict):
    if value["status"] == "success":
        return ("success", value["fstatfs"], value["match"], value["mount_table"])
    return (value["status"], value.get("stage"), value.get("errno"))


def _attr_identity(value: dict):
    if value["status"] == "success":
        return ("success", value["decoded"])
    return (value["status"], value.get("stage"), value.get("errno"))


def collect_target(spec: TargetSpec, provenance: Provenance, adapter,
                   references: AclReferences, *, walk_ops=None) -> ResearchBundle:
    """Walk one registered target read-only and build the closed research record."""
    if not _TARGET_ID.fullmatch(spec.target_root_id or ""):
        raise ValueError("target_root_id is not a safe identifier")
    if spec.leaf_type not in ("directory", "regular"):
        raise ValueError("leaf_type must be directory or regular")
    names, root_index = walk_names(spec.root_path, spec.registered_path)
    ops = walk_ops if walk_ops is not None else PosixWalkOps()
    collector = _Collector(spec, adapter, references, ops)
    try:
        collector.walk(names, root_index)
        collector.after(names)
    finally:
        collector.close()
    nodes = [_node_record(node) for node in collector.nodes]
    if collector.missing is not None:
        state = STATE_MISSING
    elif collector.transition:
        state = STATE_TRANSITION
    else:
        state = STATE_COMPLETE
    reached_leaf = (len(collector.nodes) == len(names) + 1 and
                    collector.nodes[-1].walk["fstat"]["status"] == "success")
    node_decision = _worst(node["node_result"]["decision"] for node in nodes)
    if state != STATE_COMPLETE:
        decision = UNRESOLVED
    elif not reached_leaf:
        decision = node_decision if node_decision != ELIGIBLE else UNRESOLVED
    else:
        decision = node_decision
    stop_reasons = [f"component {node['component_index']}: {item['decision']}: {item['reason']}"
                    for node in nodes for item in node["node_result"]["reasons"]]
    if not reached_leaf and not stop_reasons:
        stop_reasons.append("walk did not reach the registered leaf")
    observation = {
        "schema_version": SCHEMA_VERSION, "contract_id": CONTRACT_ID,
        "record_kind": RECORD_KIND, "evidence_class": _evidence_class(adapter, ops),
        "native_qualified": False,
        "host": {"product": provenance.host_product, "build": provenance.host_build,
                 "arch": provenance.host_arch, "kernel": provenance.host_kernel},
        "source_oid": provenance.source_oid,
        "collector": {"identity": provenance.collector_identity,
                      "sha256": provenance.collector_sha256},
        "target_root_id": spec.target_root_id, "root_path": spec.root_path,
        "registered_path": spec.registered_path, "expected_role": spec.expected_role,
        "leaf_type": spec.leaf_type, "euid": collector.euid,
        "recorded_at": provenance.recorded_at, "nodes": nodes,
    }
    nodes_tsv = project_nodes_tsv(observation)
    acl_tsv = project_acl_meaning_tsv(observation)
    observation["result"] = {
        "decision": decision, "observation_state": state, "stop_reasons": stop_reasons,
        "raw_artifacts": sorted(_raw_refs(nodes), key=lambda ref: ref["path"]),
        "tsv_digests": {"nodes_tsv": _sha256(nodes_tsv), "acl_meaning_tsv": _sha256(acl_tsv)},
    }
    validate_observation(observation, references)
    files = dict(collector.files)
    files["observation.json"] = serialize_observation(observation)
    files["nodes.tsv"] = nodes_tsv
    files["acl-meaning.tsv"] = acl_tsv
    return ResearchBundle(observation, files, references)


def _node_record(node: _Node) -> dict:
    return {
        "component_index": node.index, "logical_path": node.logical_path,
        "expected_canonical_path": node.logical_path, "expected_type": node.expected_type,
        "role": node.role,
        "parent_identity": node.parent_identity, "walk": node.walk,
        "moments": {moment: node.moments[moment] for moment in MOMENTS},
        "node_result": {"decision": _worst(item["decision"] for item in node.findings),
                        "reasons": node.findings},
    }


def _raw_refs(nodes: list[dict]) -> list[dict]:
    refs = []
    for node in nodes:
        for moment in MOMENTS:
            record = node["moments"][moment]
            for key in ("acl", "attr"):
                value = record[key]
                if value["status"] == "success":
                    refs.append(value["raw"])
                elif value["status"] == "error" and value["raw"]["present"]:
                    refs.append(value["raw"]["value"])
    return refs


# =============================================================================
# serialization, projections, strict validation (§8)
# =============================================================================

def serialize_observation(observation: dict) -> bytes:
    return (json.dumps(observation, ensure_ascii=False, sort_keys=True, indent=2,
                       allow_nan=False) + "\n").encode("utf-8")


def _reject_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise U5RecordError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _reject_constant(name):
    raise U5RecordError(f"non-finite JSON number {name}")


def parse_observation_json(data: bytes, references: AclReferences) -> dict:
    """Strict parse and validate against separately supplied A3 ACL references."""
    try:
        text = data.decode("utf-8", errors="strict")
        value = json.loads(text, object_pairs_hook=_reject_duplicates,
                           parse_constant=_reject_constant,
                           parse_float=lambda token: _reject_constant(token))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise U5RecordError(f"observation JSON is not valid: {error}") from None
    validate_observation(value, references)
    return value


def _tsv_cell(value) -> str:
    text = str(value)
    return text.replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n").replace("\r", "\\r")


def _tsv(header: tuple, rows: list) -> bytes:
    lines = ["\t".join(header)] + ["\t".join(_tsv_cell(cell) for cell in row) for row in rows]
    return ("\n".join(lines) + "\n").encode("utf-8")


NODES_TSV_HEADER = (
    "target_id", "component_index", "logical_path", "expected_type", "dev", "ino", "type",
    "uid", "gid", "mode", "flags", "nlink", "mount_fsid", "mount_match", "nofirmlinkpath",
    "acl_before_sha256", "acl_after_sha256", "attr_before_sha256", "attr_after_sha256",
    "decision", "reasons")
ACL_TSV_HEADER = (
    "target_id", "component_index", "moment", "acl_sha256", "ace_index", "tag", "guid_hex",
    "permission_mask", "entry_flag_mask", "unknown_permission_bits", "unknown_entry_flag_bits",
    "principal_class", "rights_classes", "decision", "reason")


def _status_marker(value: dict) -> str:
    return f"<{value['status']}>"


def _raw_sha(value: dict) -> str:
    if value["status"] == "success":
        return value["raw"]["sha256"]
    if value["status"] == "error" and value["raw"]["present"]:
        return value["raw"]["value"]["sha256"] + "<error>"
    return _status_marker(value)


def project_nodes_tsv(observation: dict) -> bytes:
    rows = []
    for node in observation["nodes"]:
        before = node["moments"]["before"]
        meta = before["metadata"]
        if meta["status"] == "success":
            meta_cells = [meta["dev"], meta["ino"], meta["type"], meta["uid"], meta["gid"],
                          f"{meta['mode']:04o}", f"0x{meta['flags']:x}", meta["nlink"]]
        else:
            meta_cells = [_status_marker(meta)] * 8
        mount = before["mount"]
        if mount["status"] == "success":
            fsid = "{}:{}".format(*mount["fstatfs"]["fsid"])
            match = mount["match"]["kind"]
        else:
            fsid = match = _status_marker(mount)
        attr = before["attr"]
        firmlink = attr["decoded"]["nofirmlinkpath"] if attr["status"] == "success" else _status_marker(attr)
        rows.append([
            observation["target_root_id"], node["component_index"], node["logical_path"],
            node["expected_type"], *meta_cells, fsid, match, firmlink,
            _raw_sha(before["acl"]), _raw_sha(node["moments"]["after"]["acl"]),
            _raw_sha(before["attr"]), _raw_sha(node["moments"]["after"]["attr"]),
            node["node_result"]["decision"],
            " | ".join(f"{item['decision']}: {item['reason']}"
                       for item in node["node_result"]["reasons"]),
        ])
    return _tsv(NODES_TSV_HEADER, rows)


def project_acl_meaning_tsv(observation: dict) -> bytes:
    rows = []
    for node in observation["nodes"]:
        for moment in MOMENTS:
            record = node["moments"][moment]
            for ace in record.get("aces", ()):
                rows.append([
                    observation["target_root_id"], node["component_index"], moment,
                    record["acl"]["raw"]["sha256"], ace["index"], ace["tag"], ace["guid_hex"],
                    f"0x{ace['permission_mask']:x}", f"0x{ace['entry_flag_mask']:x}",
                    f"0x{ace['unknown_bits']['permission']:x}",
                    f"0x{ace['unknown_bits']['entry_flag']:x}", ace["principal_class"],
                    ",".join(ace["rights_classes"]), ace["decision"], ace["reason"],
                ])
    return _tsv(ACL_TSV_HEADER, rows)


# --- strict validator --------------------------------------------------------

def _fail(where: str, message: str) -> NoReturn:
    raise U5RecordError(f"{where}: {message}")


def _keys(value, keys, where: str) -> dict:
    if type(value) is not dict:
        _fail(where, "must be an object")
    if set(value) != set(keys):
        missing = sorted(set(keys) - set(value))
        extra = sorted(set(value) - set(keys))
        _fail(where, f"keys mismatch missing={missing} unknown={extra}")
    return value


def _int(value, where: str, low=None, high=None) -> int:
    if type(value) is not int:
        _fail(where, "must be an integer (bool is rejected)")
    if (low is not None and value < low) or (high is not None and value > high):
        _fail(where, "integer out of range")
    return value


def _str(value, where: str, *, empty=False) -> str:
    if type(value) is not str or (not empty and not value):
        _fail(where, "must be a non-empty string")
    return value


def _bool(value, where: str) -> bool:
    if type(value) is not bool:
        _fail(where, "must be a boolean")
    return value


def _enum(value, allowed, where: str):
    if type(value) is not str or value not in allowed:
        _fail(where, f"must be one of {list(allowed)}")
    return value


def _pattern(value, pattern, where: str) -> str:
    if type(value) is not str or not pattern.fullmatch(value):
        _fail(where, "has an invalid format")
    return value


def _present(value, where: str, check) -> None:
    if type(value) is not dict or type(value.get("present")) is not bool:
        _fail(where, "must be a {present, value} object")
    if value["present"]:
        _keys(value, ("present", "value"), where)
        check(value["value"], where + ".value")
    else:
        _keys(value, ("present",), where)


def _fsid(value, where):
    if type(value) is not list or len(value) != 2:
        _fail(where, "fsid must be two integers")
    for item in value:
        _int(item, where, -(2 ** 31), 2 ** 31 - 1)


def _raw_ref(value, where, kind):
    _keys(value, ("path", "sha256", "length"), where)
    match = _RAW_PATH.fullmatch(value["path"]) if type(value["path"]) is str else None
    if not match or match["kind"] != kind:
        _fail(where, "raw path does not follow raw/<target>/<component>/<moment>/<kind>.bin")
    _pattern(value["sha256"], _HEX64, where + ".sha256")
    limit = MAX_ACL_BYTES if kind == "acl" else ATTR_BUFFER_SIZE
    _int(value["length"], where + ".length", 1, limit)
    return match


def _call_variant(value, where):
    status = value.get("status") if type(value) is dict else None
    if status == "success":
        _keys(value, ("status", "return"), where)
        _int(value["return"], where + ".return")
    elif status == "error":
        _keys(value, ("status", "stage", "return", "errno", "requested"), where)
        _str(value["stage"], where + ".stage")
        _int(value["return"], where + ".return")
        _int(value["errno"], where + ".errno")
        _str(value["requested"], where + ".requested")
    elif status == "not_called":
        _keys(value, ("status", "reason"), where)
        _str(value["reason"], where + ".reason")
    else:
        _fail(where, "unknown status")


def _metadata_variant(value, where):
    status = value.get("status") if type(value) is dict else None
    if status == "success":
        _keys(value, ("status", "dev", "ino", "type", "uid", "gid", "mode", "flags", "nlink",
                      "size"), where)
        for key in ("dev", "ino", "uid", "gid", "mode", "flags", "nlink", "size"):
            _int(value[key], f"{where}.{key}", -(2 ** 63) if key == "dev" else 0)
        _enum(value["type"], ("directory", "regular", "symlink", "special"), where + ".type")
    else:
        _call_variant(value, where)


_ACL_ERROR_STAGES = ("acl_get_fd_np", "acl_size", "acl_copy_ext", "acl_get_flagset_np",
                     "acl_get_entry", "entry_limit", "acl_get_tag_type",
                     "acl_get_entry_flagset_np", "acl_get_permset_mask_np",
                     "acl_get_qualifier", "acl_free_qualifier", "acl_free",
                     "rebuild_init", "rebuild_flags", "rebuild_entry", "rebuild_fields",
                     "rebuild_export", "rebuild_compare", "rebuild_free")
_REBUILD_ERROR_STAGES = ("rebuild_init", "rebuild_flags", "rebuild_entry", "rebuild_fields",
                         "rebuild_export", "rebuild_compare", "rebuild_free")
_ACL_CALLS = ("acl_get_fd_np", "acl_size", "acl_copy_ext")
_ACL_ENTRY_STAGES = ("acl_get_entry", "entry_limit", "acl_get_tag_type",
                     "acl_get_entry_flagset_np", "acl_get_permset_mask_np",
                     "acl_get_qualifier", "acl_free_qualifier")
_REBUILD_OPERATIONS = {
    "rebuild_init": ("acl_init",),
    "rebuild_flags": ("acl_get_flagset_np", "acl_clear_flags_np", "acl_add_flag_np",
                      "acl_set_flagset_np"),
    "rebuild_entry": ("acl_create_entry_np",),
    "rebuild_fields": ("acl_set_tag_type", "acl_set_qualifier",
                       "acl_set_permset_mask_np", "acl_get_flagset_np",
                       "acl_clear_flags_np", "acl_add_flag_np", "acl_set_flagset_np"),
    "rebuild_export": ("acl_size", "acl_copy_ext"),
    "rebuild_compare": ("compare",),
    "rebuild_free": ("acl_free",),
}


def _acl_calls(value, where, *, full: bool):
    if type(value) is not dict:
        _fail(where, "must be an object")
    names = [name for name in _ACL_CALLS if name in value]
    if (set(value) != set(names) or names != list(_ACL_CALLS[:len(names)]) or
            (full and len(names) != 3) or not names):
        _fail(where, "calls must be a call-order prefix of acl_get_fd_np/acl_size/acl_copy_ext")
    for name in names:
        _keys(value[name], ("return", "errno"), f"{where}.{name}")
        if name == "acl_get_fd_np":
            _enum(value[name]["return"], ("null", "non-null"), f"{where}.{name}.return")
        else:
            _int(value[name]["return"], f"{where}.{name}.return")
        _int(value[name]["errno"], f"{where}.{name}.errno")


def _validate_rebuild_diagnostic(value, where, stage):
    _keys(value, ("operation", "enumerated_count", "created_count", "observed",
                  "rebuilt_raw"), where)
    operation = _enum(value["operation"], _REBUILD_OPERATIONS[stage], where + ".operation")
    counts = {}
    for name in ("enumerated_count", "created_count"):
        _present(value[name], where + "." + name,
                 lambda item, at: _int(item, at, 0, MAX_ACL_ENTRIES))
        counts[name] = value[name].get("value") if value[name]["present"] else None
    enumerated, created = counts["enumerated_count"], counts["created_count"]
    if enumerated is not None and created is not None and created > enumerated:
        _fail(where, "created_count exceeds enumerated_count")

    def validate_observed(observed, at):
        if stage == "rebuild_compare":
            observed = _keys(observed, ("acl_flags", "aces"), at)
            _int(observed["acl_flags"], at + ".acl_flags", 0, 0xFFFFFFFF)
            if type(observed["aces"]) is not list:
                _fail(at + ".aces", "must be a list")
            if enumerated is not None and len(observed["aces"]) != enumerated:
                _fail(at + ".aces", "does not match enumerated_count")
            for index, ace in enumerate(observed["aces"]):
                ace_where = f"{at}.aces[{index}]"
                _keys(ace, ("tag", "guid_hex", "permission_mask", "entry_flag_mask"), ace_where)
                _int(ace["tag"], ace_where + ".tag", -(2 ** 31), 2 ** 31 - 1)
                _pattern(ace["guid_hex"], _HEX32, ace_where + ".guid_hex")
                _int(ace["permission_mask"], ace_where + ".permission_mask", 0, 2 ** 64 - 1)
                _int(ace["entry_flag_mask"], ace_where + ".entry_flag_mask", 0, 0xFFFFFFFF)
            return
        has_pointer = operation in ("acl_get_flagset_np", "acl_get_permset_np")
        observed = _keys(observed, ("return", "errno") +
                         (("out_pointer",) if has_pointer else ()), at)
        if has_pointer:
            _enum(observed["out_pointer"], ("null", "non-null"), at + ".out_pointer")
        if operation == "acl_init":
            _enum(observed["return"], ("null", "non-null"), at + ".return")
        else:
            _int(observed["return"], at + ".return")
        _int(observed["errno"], at + ".errno")

    _present(value["observed"], where + ".observed", validate_observed)

    def validate_rebuilt_raw(rebuilt, at):
        rebuilt = _keys(rebuilt, ("length", "sha256"), at)
        _int(rebuilt["length"], at + ".length", MIN_ACL_BYTES, MAX_ACL_BYTES)
        _pattern(rebuilt["sha256"], _HEX64, at + ".sha256")

    _present(value["rebuilt_raw"], where + ".rebuilt_raw", validate_rebuilt_raw)


def _validate_count_check(value, where, acl):
    check = _keys(value, ("method", "enumerated_count", "created_count", "ace_count",
                          "terminal", "rebuilt_raw", "bytes_equal"), where)
    _enum(check["method"], ("opaque-rebuild-exact-v1",), where + ".method")
    enumerated = _int(check["enumerated_count"], where + ".enumerated_count", 0,
                      MAX_ACL_ENTRIES)
    if (_int(check["created_count"], where + ".created_count", 0, MAX_ACL_ENTRIES) != enumerated or
            _int(check["ace_count"], where + ".ace_count", 0, MAX_ACL_ENTRIES) !=
            acl["ace_count"] or enumerated != acl["ace_count"]):
        _fail(where, "enumeration, created, and ACE counts differ")
    terminal = _keys(check["terminal"], ("entry_id", "return", "errno"), where + ".terminal")
    entry_id = ACL_FIRST_ENTRY if enumerated == 0 else ACL_NEXT_ENTRY
    _int(terminal["entry_id"], where + ".terminal.entry_id", entry_id, entry_id)
    _int(terminal["return"], where + ".terminal.return", -1, -1)
    _int(terminal["errno"], where + ".terminal.errno", errno_codes.EINVAL,
         errno_codes.EINVAL)
    _bool(check["bytes_equal"], where + ".bytes_equal")
    if not check["bytes_equal"]:
        _fail(where, "exact byte comparison is required")
    rebuilt = _keys(check["rebuilt_raw"], ("length", "sha256"), where + ".rebuilt_raw")
    _int(rebuilt["length"], where + ".rebuilt_raw.length", MIN_ACL_BYTES, MAX_ACL_BYTES)
    _pattern(rebuilt["sha256"], _HEX64, where + ".rebuilt_raw.sha256")
    if (rebuilt["length"] != acl["raw"]["length"] or
            rebuilt["sha256"] != acl["raw"]["sha256"]):
        _fail(where, "rebuilt raw reference differs from source raw")
def _validate_acl(value, where, references: AclReferences) -> str:
    status = value.get("status") if type(value) is dict else None
    if status == "not_called":
        _call_variant(value, where)
        return status
    if status == "success":
        _keys(value, ("status", "stage", "calls", "requested", "raw", "acl_flags", "ace_count",
                      "count_check", "a0_match", "a1_match"), where)
        _enum(value["stage"], ("complete",), where + ".stage")
        _acl_calls(value["calls"], where + ".calls", full=True)
        _keys(value["requested"], ("type",), where + ".requested")
        _int(value["requested"]["type"], where + ".requested.type", ACL_TYPE_EXTENDED,
             ACL_TYPE_EXTENDED)
        _raw_ref(value["raw"], where + ".raw", "acl")
        if value["raw"]["length"] != value["calls"]["acl_size"]["return"]:
            _fail(where, "raw length differs from acl_size")
        if value["calls"]["acl_copy_ext"]["return"] != value["raw"]["length"]:
            _fail(where, "acl_copy_ext length differs from raw length")
        if value["calls"]["acl_get_fd_np"]["return"] != "non-null":
            _fail(where, "success requires a non-NULL acl_get_fd_np")
        flags = _keys(value["acl_flags"], ("mask", "no_inherit", "defer_inherit",
                                           "private_bits", "unknown_bits"), where + ".acl_flags")
        mask = _int(flags["mask"], where + ".acl_flags.mask", 0, 0xFFFFFFFF)
        if flags != acl_flags_record(mask):
            _fail(where, "acl_flags fields do not match the mask")
        _int(value["ace_count"], where + ".ace_count", 0, MAX_ACL_ENTRIES)
        _bool(value["a0_match"], where + ".a0_match")
        _bool(value["a1_match"], where + ".a1_match")
        a0_match = (value["raw"]["length"] == len(references.a0) and
                    value["raw"]["sha256"] == _sha256(references.a0) and
                    value["ace_count"] == 0 and mask == 0)
        a1_match = (value["raw"]["length"] == len(references.a1) and
                    value["raw"]["sha256"] == _sha256(references.a1) and
                    value["ace_count"] == 1 and mask == 0)
        if value["a0_match"] != a0_match:
            _fail(where, "a0_match differs from the trusted A3 A0 bytes and shape")
        if value["a1_match"] != a1_match:
            _fail(where, "a1_match differs from the trusted A1 fixture bytes and shape")
        _validate_count_check(value["count_check"], where + ".count_check", value)
        return status
    if status == "error":
        stage = _enum(value.get("stage"), _ACL_ERROR_STAGES, where + ".stage")
        fields = ("status", "stage", "requested", "calls", "raw", "failed_entry")
        if stage == "rebuild_compare":
            _keys(value, fields + ("rebuild_diagnostic",), where)
        else:
            _keys(value, fields + ("return", "errno") +
                  (("rebuild_diagnostic",) if stage in _REBUILD_ERROR_STAGES else ()), where)
            if stage in ("acl_get_fd_np", "acl_get_qualifier", "rebuild_init"):
                _enum(value["return"], ("null", "non-null"), where + ".return")
            else:
                _int(value["return"], where + ".return")
            _int(value["errno"], where + ".errno")
        _keys(value["requested"], ("type",), where + ".requested")
        _int(value["requested"]["type"], where + ".requested.type", ACL_TYPE_EXTENDED,
             ACL_TYPE_EXTENDED)
        _acl_calls(value["calls"], where + ".calls", full=False)
        _present(value["raw"], where + ".raw", lambda raw, at: _raw_ref(raw, at, "acl"))
        _present(value["failed_entry"], where + ".failed_entry",
                 lambda item, at: _int(item, at, 0, MAX_ACL_ENTRIES))
        before_copy = stage in ("acl_get_fd_np", "acl_size", "acl_copy_ext")
        if value["raw"]["present"] == before_copy:
            _fail(where, "raw presence does not match the failed stage")
        entry_failure = stage in _ACL_ENTRY_STAGES or stage in ("rebuild_entry", "rebuild_fields")
        if value["failed_entry"]["present"] != entry_failure:
            _fail(where, "failed_entry presence does not match the failed stage")
        if stage in _REBUILD_ERROR_STAGES:
            _validate_rebuild_diagnostic(value["rebuild_diagnostic"],
                                          where + ".rebuild_diagnostic", stage)
            if len(value["calls"]) != 3:
                _fail(where, "rebuild errors require completed source-copy calls")
        if stage == "acl_get_fd_np" and list(value["calls"]) != ["acl_get_fd_np"]:
            _fail(where, "NULL acl_get_fd_np must not record later calls")
        return status
    _fail(where, "unknown ACL status")


def _validate_ace(value, where, index, *, a1_match=False):
    _keys(value, ("index", "tag", "guid_hex", "permission_mask", "entry_flag_mask",
                  "unknown_bits", "principal_class", "rights_classes", "decision", "reason"),
          where)
    if _int(value["index"], where + ".index") != index:
        _fail(where, "ACE index is not in raw order")
    tag = _int(value["tag"], where + ".tag", -(2 ** 31), 2 ** 31 - 1)
    guid = _pattern(value["guid_hex"], _HEX32, where + ".guid_hex")
    permissions = _int(value["permission_mask"], where + ".permission_mask", 0, 2 ** 64 - 1)
    flags = _int(value["entry_flag_mask"], where + ".entry_flag_mask", 0, 0xFFFFFFFF)
    _keys(value["unknown_bits"], ("permission", "entry_flag"), where + ".unknown_bits")
    _int(value["unknown_bits"]["permission"], where + ".unknown_bits.permission", 0)
    _int(value["unknown_bits"]["entry_flag"], where + ".unknown_bits.entry_flag", 0)
    _enum(value["principal_class"], PRINCIPAL_CLASSES, where + ".principal_class")
    if type(value["rights_classes"]) is not list:
        _fail(where, "rights_classes must be a list")
    for item in value["rights_classes"]:
        _enum(item, RIGHTS_CLASSES, where + ".rights_classes")
    _enum(value["decision"], ACE_DECISIONS, where + ".decision")
    _str(value["reason"], where + ".reason")
    # Independent recomputation: stored meaning must follow from the stored masks.
    owner_cases = [classify_ace(index, tag, bytes.fromhex(guid), permissions, flags,
                                owner_trusted=trusted) for trusted in (True, False)]
    if a1_match:
        if not _is_a1_shape([(tag, bytes.fromhex(guid), permissions, flags)], 0):
            _fail(where, "a1_match ACE is not the A1 fixture shape")
        owner_cases = [{**case, "decision": FIXTURE_RECOGNIZED, "reason": A1_FIXTURE_REASON}
                       for case in owner_cases]
    if value not in owner_cases:
        _fail(where, "ACE meaning does not follow from tag/principal/masks")


def _statfs_record(value, where):
    _keys(value, ("fsid", "owner", "type", "flags", "fssubtype", "fstypename", "mntonname",
                  "mntfromname"), where)
    _fsid(value["fsid"], where + ".fsid")
    for key in ("owner", "type", "flags", "fssubtype"):
        _int(value[key], f"{where}.{key}", 0, 0xFFFFFFFF)
    for key in ("fstypename", "mntonname", "mntfromname"):
        _str(value[key], f"{where}.{key}", empty=True)


def _mount_table(value, where):
    _keys(value, ("count", "entries"), where)
    count = _int(value["count"], where + ".count", 1)
    if type(value["entries"]) is not list or len(value["entries"]) != count:
        _fail(where, "entries length differs from count")
    for index, entry in enumerate(value["entries"]):
        _statfs_record(entry, f"{where}.entries[{index}]")


def _call_pair(value, where):
    _keys(value, ("return", "errno"), where)
    _int(value["return"], where + ".return")
    _int(value["errno"], where + ".errno")


def _validate_mount(value, where):
    status = value.get("status") if type(value) is dict else None
    if status == "not_called":
        _call_variant(value, where)
    elif status == "success":
        _keys(value, ("status", "stage", "fstatfs_call", "mount_table_call", "fstatfs",
                      "mount_table", "match"), where)
        _enum(value["stage"], ("complete",), where + ".stage")
        _call_pair(value["fstatfs_call"], where + ".fstatfs_call")
        _call_pair(value["mount_table_call"], where + ".mount_table_call")
        if value["fstatfs_call"]["return"] != 0:
            _fail(where, "success requires fstatfs return 0")
        _statfs_record(value["fstatfs"], where + ".fstatfs")
        _mount_table(value["mount_table"], where + ".mount_table")
        if value["mount_table_call"]["return"] != value["mount_table"]["count"]:
            _fail(where, "mount table count differs from getmntinfo_r_np return")
        if value["match"] != match_mount(value["fstatfs"], value["mount_table"]["entries"]):
            _fail(where, "match is not the exact full-field match")
    elif status == "error":
        _keys(value, ("status", "stage", "return", "errno", "requested", "fstatfs_call",
                      "mount_table_call", "fstatfs", "mount_table"), where)
        _enum(value["stage"], ("fstatfs", "decode_fstatfs", "getmntinfo_r_np",
                               "decode_mount_table"), where + ".stage")
        _int(value["return"], where + ".return")
        _int(value["errno"], where + ".errno")
        _keys(value["requested"], ("mount_table_flags",), where + ".requested")
        _int(value["requested"]["mount_table_flags"], where + ".requested", 0, 0)
        _present(value["fstatfs_call"], where + ".fstatfs_call", _call_pair)
        _present(value["mount_table_call"], where + ".mount_table_call", _call_pair)
        _present(value["fstatfs"], where + ".fstatfs", _statfs_record)
        _present(value["mount_table"], where + ".mount_table", _mount_table)
        if value["fstatfs"]["present"] and value["mount_table"]["present"]:
            _fail(where, "error variant with both records present")
    else:
        _fail(where, "unknown mount status")


def _buffer_checks_record(value, where):
    _keys(value, ("buffer_size", "missing_common", "missing_fork", "unexpected_common",
                  "unexpected_fork", "problem"), where)
    _int(value["buffer_size"], where + ".buffer_size", ATTR_BUFFER_SIZE, ATTR_BUFFER_SIZE)
    for key in ("missing_common", "missing_fork", "unexpected_common", "unexpected_fork"):
        _int(value[key], f"{where}.{key}", 0, 0xFFFFFFFF)
    _str(value["problem"], where + ".problem")


def _validate_attr(value, where):
    status = value.get("status") if type(value) is dict else None
    if status == "not_called":
        _call_variant(value, where)
    elif status == "success":
        _keys(value, ("status", "stage", "call", "options", "requested_common",
                      "requested_fork", "buffer_length", "returned_common", "returned_fork",
                      "decoded", "buffer_checks", "raw"), where)
        _enum(value["stage"], ("complete",), where + ".stage")
        _call_pair(value["call"], where + ".call")
        if value["call"]["return"] != 0:
            _fail(where, "success requires fgetattrlist return 0")
        _int(value["options"], where + ".options", ATTR_OPTIONS, ATTR_OPTIONS)
        _int(value["requested_common"], where + ".requested_common", REQUESTED_COMMON,
             REQUESTED_COMMON)
        _int(value["requested_fork"], where + ".requested_fork", REQUESTED_FORK, REQUESTED_FORK)
        length = _int(value["buffer_length"], where + ".buffer_length", ATTR_HEADER_BYTES,
                      ATTR_BUFFER_SIZE)
        common = _int(value["returned_common"], where + ".returned_common", 0, 0xFFFFFFFF)
        fork = _int(value["returned_fork"], where + ".returned_fork", 0, 0xFFFFFFFF)
        if REQUIRED_COMMON & ~common or REQUIRED_FORK & ~fork:
            _fail(where, "required returned bits missing in a success record")
        if common & ~REQUESTED_COMMON or fork & ~REQUESTED_FORK:
            _fail(where, "unrequested returned bits in a success record")
        decoded = _keys(value["decoded"], ("fsid", "objtype", "flags", "fileid", "parentid",
                                           "nofirmlinkpath", "realdevid", "realfsid"),
                        where + ".decoded")
        _fsid(decoded["fsid"], where + ".decoded.fsid")
        _fsid(decoded["realfsid"], where + ".decoded.realfsid")
        _int(decoded["objtype"], where + ".decoded.objtype", 0, 0xFFFFFFFF)
        _int(decoded["flags"], where + ".decoded.flags", 0, 0xFFFFFFFF)
        _int(decoded["fileid"], where + ".decoded.fileid", 0, 2 ** 64 - 1)
        _int(decoded["parentid"], where + ".decoded.parentid", 0, 2 ** 64 - 1)
        _int(decoded["realdevid"], where + ".decoded.realdevid", -(2 ** 31), 2 ** 31 - 1)
        path = _str(decoded["nofirmlinkpath"], where + ".decoded.nofirmlinkpath")
        if not path.startswith("/") or "\0" in path or len(path.encode("utf-8")) >= PATH_MAX:
            _fail(where, "nofirmlinkpath is not a bounded absolute path")
        _buffer_checks_record(value["buffer_checks"], where + ".buffer_checks")
        if value["buffer_checks"] != _buffer_checks():
            _fail(where, "success buffer_checks must report no problems")
        _raw_ref(value["raw"], where + ".raw", "attr")
        if value["raw"]["length"] != length:
            _fail(where, "raw length differs from buffer_length")
    elif status == "error":
        _keys(value, ("status", "stage", "return", "errno", "requested", "buffer_length",
                      "returned_common", "returned_fork", "buffer_checks", "raw"), where)
        stage = _enum(value["stage"], ("fgetattrlist", "validate_length",
                                       "validate_returned_masks", "decode_fixed",
                                       "decode_reference"), where + ".stage")
        _int(value["return"], where + ".return")
        _int(value["errno"], where + ".errno")
        requested = _keys(value["requested"], ("options", "common", "fork", "buffer_size"),
                          where + ".requested")
        if requested != {"options": ATTR_OPTIONS, "common": REQUESTED_COMMON,
                         "fork": REQUESTED_FORK, "buffer_size": ATTR_BUFFER_SIZE}:
            _fail(where, "requested attribute set differs from the fixed contract")
        for key in ("buffer_length", "returned_common", "returned_fork"):
            _present(value[key], f"{where}.{key}", lambda item, at: _int(item, at, 0, 0xFFFFFFFF))
        _present(value["buffer_checks"], where + ".buffer_checks", _buffer_checks_record)
        _present(value["raw"], where + ".raw", lambda raw, at: _raw_ref(raw, at, "attr"))
        if stage == "fgetattrlist" and (value["buffer_checks"]["present"] or value["raw"]["present"]):
            _fail(where, "failed call cannot carry buffer evidence")
        if stage == "validate_returned_masks":
            checks = value["buffer_checks"]
            if not checks["present"] or not (
                    checks["value"]["missing_common"] or checks["value"]["missing_fork"] or
                    checks["value"]["unexpected_common"] or checks["value"]["unexpected_fork"]):
                _fail(where, "returned-mask failure must list missing or unexpected bits")
        if value["raw"]["present"] != value["buffer_length"]["present"]:
            _fail(where, "raw presence must follow a trusted buffer length")
        if value["raw"]["present"] and value["raw"]["value"]["length"] != value["buffer_length"]["value"]:
            _fail(where, "raw length differs from buffer_length")
    else:
        _fail(where, "unknown attribute status")


def _validate_walk(value, where):
    _keys(value, ("open_flags", "listing", "lstat", "open", "fstat"), where)
    _int(value["open_flags"], where + ".open_flags", 0)
    if not value["open_flags"] & os.O_NOFOLLOW:
        _fail(where, "walk open flags must include O_NOFOLLOW")
    for key in ("listing", "lstat", "open", "fstat"):
        _call_variant(value[key], f"{where}.{key}")


def _validate_moment(value, where, *, check_refs, references: AclReferences):
    if type(value) is not dict:
        _fail(where, "must be an object")
    acl_status = value.get("acl", {}).get("status") if type(value.get("acl")) is dict else None
    keys = ["metadata", "acl", "mount", "attr"] + (["aces"] if acl_status == "success" else [])
    _keys(value, keys, where)
    _metadata_variant(value["metadata"], where + ".metadata")
    _validate_acl(value["acl"], where + ".acl", references)
    if acl_status == "success":
        aces = value["aces"]
        if type(aces) is not list or len(aces) != value["acl"]["ace_count"]:
            _fail(where, "ACE array length differs from ace_count")
        for index, ace in enumerate(aces):
            _validate_ace(ace, f"{where}.aces[{index}]", index,
                          a1_match=value["acl"]["a1_match"])
    _validate_mount(value["mount"], where + ".mount")
    _validate_attr(value["attr"], where + ".attr")
    check_refs(value)

def _validate_result_reasons(value, where):
    _keys(value, ("decision", "reasons"), where)
    _enum(value["decision"], DECISIONS, where + ".decision")
    if type(value["reasons"]) is not list:
        _fail(where, "reasons must be a list")
    for index, item in enumerate(value["reasons"]):
        _keys(item, ("decision", "reason"), f"{where}.reasons[{index}]")
        _enum(item["decision"], DECISIONS, f"{where}.reasons[{index}].decision")
        _str(item["reason"], f"{where}.reasons[{index}].reason")
    if value["decision"] != _worst(item["decision"] for item in value["reasons"]):
        _fail(where, "node decision is not the worst finding")


def validate_observation(value, references: AclReferences) -> dict:
    """Validate a closed record against separately supplied trusted A3 ACL bytes."""
    if type(references) is not AclReferences:
        raise TypeError("trusted AclReferences are required")
    where = "observation"
    _keys(value, ("schema_version", "contract_id", "record_kind", "evidence_class",
                  "native_qualified", "host", "source_oid", "collector", "target_root_id",
                  "root_path", "registered_path", "expected_role", "leaf_type", "euid",
                  "recorded_at", "nodes", "result"), where)
    _int(value["schema_version"], where + ".schema_version", SCHEMA_VERSION, SCHEMA_VERSION)
    _enum(value["contract_id"], (CONTRACT_ID,), where + ".contract_id")
    _enum(value["record_kind"], (RECORD_KIND,), where + ".record_kind")
    _enum(value["evidence_class"], EVIDENCE_CLASSES, where + ".evidence_class")
    if value["native_qualified"] is not False:
        _fail(where, "native_qualified must be false for research records")
    host = _keys(value["host"], ("product", "build", "arch", "kernel"), where + ".host")
    for key in host:
        _str(host[key], f"{where}.host.{key}")
    _pattern(value["source_oid"], _HEX40, where + ".source_oid")
    collector = _keys(value["collector"], ("identity", "sha256"), where + ".collector")
    _str(collector["identity"], where + ".collector.identity")
    _pattern(collector["sha256"], _HEX64, where + ".collector.sha256")
    target = _pattern(value["target_root_id"], _TARGET_ID, where + ".target_root_id")
    _str(value["expected_role"], where + ".expected_role")
    _enum(value["leaf_type"], ("directory", "regular"), where + ".leaf_type")
    _int(value["euid"], where + ".euid", 0)
    _str(value["recorded_at"], where + ".recorded_at")
    try:
        names, root_index = walk_names(value["root_path"], value["registered_path"])
    except (ValueError, TypeError) as error:
        _fail(where, f"path spelling rejected: {error}")
    nodes = value["nodes"]
    if type(nodes) is not list or not 1 <= len(nodes) <= len(names) + 1:
        _fail(where + ".nodes", "node count does not fit the registered path")
    refs: list[dict] = []
    logical = "/"
    previous = None
    for index, node in enumerate(nodes):
        at = f"{where}.nodes[{index}]"


        _keys(node, ("component_index", "logical_path", "expected_canonical_path",
                     "expected_type", "role", "parent_identity", "walk", "moments",
                     "node_result"), at)
        if _int(node["component_index"], at + ".component_index", 0) != index:
            _fail(at, "component index duplicated or out of order")
        if index:
            logical = ("" if logical == "/" else logical) + "/" + names[index - 1]
        if node["logical_path"] != logical or node["expected_canonical_path"] != logical:
            _fail(at, "logical path does not follow the registered spelling")
        expected_type = ("directory" if index < len(names) else value["leaf_type"])
        if node["expected_type"] != expected_type:
            _fail(at, "expected_type does not follow the registered role")
        root_is_target = value["root_path"] == value["registered_path"]
        role = _node_role(index, root_index, root_is_target)
        if node["role"] != role:
            _fail(at, "role does not follow the trusted root position")


        parent = node["parent_identity"]
        if index == 0:
            _keys(parent, ("kind",), at + ".parent_identity")
            _enum(parent["kind"], ("filesystem-root",), at + ".parent_identity.kind")
        else:
            _keys(parent, ("kind", "dev", "ino"), at + ".parent_identity")
            _enum(parent["kind"], ("node",), at + ".parent_identity.kind")
            prior = previous["moments"]["before"]["metadata"]
            if prior.get("status") != "success" or (parent["dev"], parent["ino"]) != (
                    prior["dev"], prior["ino"]):
                _fail(at, "parent identity differs from the previous component")
        _validate_walk(node["walk"], at + ".walk")
        _keys(node["moments"], MOMENTS, at + ".moments")

        def check_refs(record):
            for kind in ("acl", "attr"):
                item = record[kind]
                ref = None
                if item["status"] == "success":
                    ref = item["raw"]
                elif item["status"] == "error" and item["raw"]["present"]:
                    ref = item["raw"]["value"]
                if ref is not None:
                    refs.append(ref)

        for moment in MOMENTS:
            before_count = len(refs)
            _validate_moment(node["moments"][moment], f"{at}.moments.{moment}",
                             check_refs=check_refs, references=references)
            for ref in refs[before_count:]:
                match = _RAW_PATH.fullmatch(ref["path"])
                if (match["target"] != target or int(match["index"]) != index or
                        match["moment"] != moment):
                    _fail(at, "raw artifact path is bound to another target/component/moment")
        if node["walk"]["fstat"]["status"] != "success" and any(
                node["moments"][moment][kind]["status"] != "not_called"
                for moment in MOMENTS for kind in ("acl", "mount", "attr")):
            _fail(at, "native observation recorded for a component that was not held")
        _validate_result_reasons(node["node_result"], at + ".node_result")
        if node["node_result"]["decision"] == ELIGIBLE and any(
                node["moments"][moment]["acl"].get("a1_match") is True for moment in MOMENTS):
            _fail(at, "A1 fixture-recognized node can never be eligible")
        previous = node
    result = _keys(value["result"], ("decision", "observation_state", "stop_reasons",
                                      "raw_artifacts", "tsv_digests"), where + ".result")
    decision = _enum(result["decision"], DECISIONS, where + ".result.decision")
    state = _enum(result["observation_state"], STATES, where + ".result.observation_state")
    if state != STATE_COMPLETE and decision != UNRESOLVED:
        _fail(where, f"{state} must carry decision unresolved")
    worst = _worst(node["node_result"]["decision"] for node in nodes)
    if decision == ELIGIBLE and (worst != ELIGIBLE or len(nodes) != len(names) + 1):
        _fail(where, "eligible requires every component of the registered path to pass")
    if state == STATE_COMPLETE and decision != ELIGIBLE and worst == ELIGIBLE and \
            len(nodes) == len(names) + 1 and nodes[-1]["walk"]["fstat"]["status"] == "success":
        _fail(where, "complete non-eligible decision without a non-eligible finding")
    if type(result["stop_reasons"]) is not list:
        _fail(where, "stop_reasons must be a list")
    for item in result["stop_reasons"]:
        _str(item, where + ".result.stop_reasons")
    if decision != ELIGIBLE and not result["stop_reasons"]:
        _fail(where, "non-eligible result requires stop reasons")
    if type(result["raw_artifacts"]) is not list:
        _fail(where, "raw_artifacts must be a list")
    if result["raw_artifacts"] != sorted(refs, key=lambda ref: ref["path"]):
        _fail(where, "result.raw_artifacts does not list exactly the node raw references")
    if len({ref["path"] for ref in refs}) != len(refs):
        _fail(where, "duplicate raw artifact path")
    digests = _keys(result["tsv_digests"], ("nodes_tsv", "acl_meaning_tsv"),
                    where + ".result.tsv_digests")
    _pattern(digests["nodes_tsv"], _HEX64, where + ".result.tsv_digests.nodes_tsv")
    _pattern(digests["acl_meaning_tsv"], _HEX64, where + ".result.tsv_digests.acl_meaning_tsv")
    return value


# =============================================================================
# artifact writer and independent cross-validation
# =============================================================================

def write_research_artifacts(out_dir, bundle: ResearchBundle) -> list[Path]:
    """Write ``E/u5`` files.  Refuses a non-empty directory and never overwrites."""
    root = Path(out_dir)
    if root.exists() and (not root.is_dir() or root.is_symlink() or any(root.iterdir())):
        raise FileExistsError(f"{root} exists and is not an empty directory")
    validate_observation(bundle.observation, bundle.references)
    written = []
    for relative in sorted(bundle.files):
        if relative not in ("observation.json", "nodes.tsv", "acl-meaning.tsv") and \
                not _RAW_PATH.fullmatch(relative):
            raise U5RecordError(f"refusing unexpected artifact path {relative!r}")
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW |
                             os.O_CLOEXEC, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(bundle.files[relative])
        written.append(path)
    return written


def _parse_tsv(data: bytes, header: tuple, name: str) -> list[list[str]]:
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise U5RecordError(f"{name} is not UTF-8") from None
    if not text.endswith("\n"):
        raise U5RecordError(f"{name} is not newline terminated")
    lines = text[:-1].split("\n")
    if tuple(lines[0].split("\t")) != header:
        raise U5RecordError(f"{name} header mismatch")
    rows = [line.split("\t") for line in lines[1:]]
    if any(len(row) != len(header) for row in rows):
        raise U5RecordError(f"{name} has a malformed row")
    return rows


def cross_validate_artifacts(out_dir, references: AclReferences, adapter) -> dict:
    """Re-verify JSON, both TSV projections and raw files against trusted references."""
    root = Path(out_dir)
    observation = parse_observation_json((root / "observation.json").read_bytes(), references)
    target = observation["target_root_id"]
    nodes = observation["nodes"]
    nodes_bytes = (root / "nodes.tsv").read_bytes()
    acl_bytes = (root / "acl-meaning.tsv").read_bytes()
    digests = observation["result"]["tsv_digests"]
    if _sha256(nodes_bytes) != digests["nodes_tsv"] or _sha256(acl_bytes) != digests["acl_meaning_tsv"]:
        raise U5RecordError("TSV digest differs from the JSON result")
    node_rows = _parse_tsv(nodes_bytes, NODES_TSV_HEADER, "nodes.tsv")
    if [row[1] for row in node_rows] != [str(node["component_index"]) for node in nodes]:
        raise U5RecordError("nodes.tsv component indexes differ from JSON")
    for row, node in zip(node_rows, nodes):
        if row[0] != target or row[2] != _tsv_cell(node["logical_path"]):
            raise U5RecordError("nodes.tsv target or path differs from JSON")
        for column, moment, kind in ((15, "before", "acl"), (16, "after", "acl"),
                                     (17, "before", "attr"), (18, "after", "attr")):
            if row[column] != _raw_sha(node["moments"][moment][kind]):
                raise U5RecordError("nodes.tsv raw digest differs from JSON")
        if row[19] != node["node_result"]["decision"]:
            raise U5RecordError("nodes.tsv decision differs from JSON")
    acl_rows = _parse_tsv(acl_bytes, ACL_TSV_HEADER, "acl-meaning.tsv")
    expected_aces = [(node, moment, ace) for node in nodes for moment in MOMENTS
                     for ace in node["moments"][moment].get("aces", ())]
    if len(acl_rows) != len(expected_aces):
        raise U5RecordError("acl-meaning.tsv row count differs from JSON ACEs")
    for row, (node, moment, ace) in zip(acl_rows, expected_aces):
        if (row[0] != target or row[1] != str(node["component_index"]) or row[2] != moment or
                row[3] != node["moments"][moment]["acl"]["raw"]["sha256"] or
                row[4] != str(ace["index"]) or row[6] != ace["guid_hex"] or
                int(row[7], 16) != ace["permission_mask"] or
                int(row[8], 16) != ace["entry_flag_mask"] or row[13] != ace["decision"]):
            raise U5RecordError("acl-meaning.tsv row differs from JSON ACE")
    if nodes_bytes != project_nodes_tsv(observation) or acl_bytes != project_acl_meaning_tsv(observation):
        raise U5RecordError("TSV is not the exact projection of JSON")
    referenced = {}
    for ref in observation["result"]["raw_artifacts"]:
        path = root / ref["path"]
        if path.is_symlink() or not path.is_file():
            raise U5RecordError(f"raw artifact {ref['path']} is missing")
        data = path.read_bytes()
        if len(data) != ref["length"] or _sha256(data) != ref["sha256"]:
            raise U5RecordError(f"raw artifact {ref['path']} digest/length mismatch")
        referenced[ref["path"]] = data
    raw_root = root / "raw"
    present = set()
    if raw_root.exists():
        for path in raw_root.rglob("*"):
            if path.is_symlink() or (not path.is_dir() and not path.is_file()):
                raise U5RecordError("raw tree contains a non-regular entry")
            if path.is_file():
                present.add(path.relative_to(root).as_posix())
    if present != set(referenced):
        raise U5RecordError("raw tree has unreferenced or missing artifacts")
    for relative, data in referenced.items():
        match = _RAW_PATH.fullmatch(relative)
        if match["target"] != target:
            raise U5RecordError("raw artifact belongs to another target")
        if match["kind"] == "attr":
            (length,) = struct.unpack_from("<I", data, 0) if len(data) >= 4 else (-1,)
            if length != len(data):
                raise U5RecordError("attr raw artifact does not end at its returned length")
    for node in nodes:
        for moment in MOMENTS:
            acl = node["moments"][moment]["acl"]
            if acl["status"] != "success":
                continue
            raw = referenced[acl["raw"]["path"]]
            entries = [(ace["tag"], bytes.fromhex(ace["guid_hex"]),
                        ace["permission_mask"], ace["entry_flag_mask"])
                       for ace in node["moments"][moment]["aces"]]
            try:
                rebuilt = _rebuild_acl(adapter, entries, acl["acl_flags"]["mask"],
                                       acl["count_check"]["terminal"], raw)
            except _AclStop as stop:
                raise U5RecordError(f"ACL JSON rebuild failed: {stop.stage}") from None
            if rebuilt["count_check"] != acl["count_check"]:
                raise U5RecordError("ACL rebuilt count_check differs from JSON")
    return observation
