# ACL/xattr Contract Helper Review Summary

**Design Reference:** `BOUNDARY_STAGE2_DESIGN_ADDENDUM3_20261207.md` §§1–6

**Files Reviewed:**
- `src/retryloom/replay/host_probe.py` (new ACL/xattr helpers, lines 1-820)
- `tests/test_host_probe.py` (ACL/xattr test cases, lines 1-642)

---

## Critical Issues (91-100)

**None.** All constants, signatures, and core logic match the design document exactly.

**Verified Constants (all match design):**
- `NATIVE_CONTRACT_ID = "darwin_arm64_acl_xattr_v1"` ✓
- `NATIVE_LIBRARY_PATH = "/usr/lib/libSystem.B.dylib"` ✓
- `ACL_TYPE_EXTENDED = 0x100` ✓
- `ACL_EXTENDED_ALLOW = 1` ✓
- `ACL_READ_ATTRIBUTES = 1 << 7 = 128` ✓
- `ACL_OWNER_GUID = bytes.fromhex("abcdefabcdefabcdefabcdef0000000a")` ✓
- `XATTR_NAME = b"org.retryloom.probe.v1"` ✓
- `XATTR_VALUE = b"retryloom-xattr-v1\n"` ✓
- `XATTR_NOFOLLOW = 0x0001` ✓
- `XATTR_CREATE = 0x0002` ✓
- `XATTR_SHOWCOMPRESSION = 0x0020` ✓
- `MAX_ACL_BYTES = 4096` ✓
- `MAX_XATTR_NAMES_BYTES = 4096` ✓
- `MAX_XATTR_NAME_BYTES = 127` ✓

---

## Important Issues (80-89)

### 1. Missing test for ACL entry/permset/flagset free handling (confidence: 90)

**File:** `tests/test_host_probe.py:256-318` (test_native_acl_recipe_uses_fixed_allow_guid_permission_and_frees_owned_acl)

**Issue:** The test verifies that `acl_free` is called exactly once on the owned ACL handle, but does NOT verify that `acl_free` is never called on borrowed entry/permset/flagset handles (which should not be freed). Design §2.3 states: "entry/permset/flagset are borrowed and individual free is not performed."

**Design Reference:** §2.3 "owned ACL is freed once after use. entry/permset/flagset are borrowed and individual free is not performed."

**Recommended Fix:** Extend the test to verify that only the final owned ACL is freed, not intermediate handles.

---

### 2. Missing test for ACL size validation range (confidence: 85)

**File:** `tests/test_host_probe.py:196-203` (test_acl_external_buffer_bounds)

**Issue:** The test validates buffer bounds (0, 4096, 4097 bytes), but does not test the ACL-specific design requirement that `acl_size` must return 1..4,096 bytes and the buffer must be zero-initialized before `acl_copy_ext` (design §4.1).

**Design Reference:** §4.1 "acl_size must be called... 1..4,096 bytes only... zero-initialized buffer before acl_copy_ext".

**Recommended Fix:** Add a test that verifies `acl_size` returns 1..4,096 and `acl_copy_ext` fails when buffer is not zero-initialized.

---

### 3. Missing test for ACL permission bit delta detection (confidence: 85)

**File:** `tests/test_host_probe.py:321-328` (test_acl_comparison_rejects_one_bit_permission_delta)

**Issue:** The test verifies that ACL comparison rejects changes with a single bit difference, but does NOT verify that ACL comparison accepts changes with multiple bits (e.g., adding READ_ATTRIBUTES + WRITE_ATTRIBUTES). Design §4.1 requires "before=A0, after=A1 and before/after differ".

**Design Reference:** §4.1 "before=A0, after=A1 and before/after differ".

**Recommended Fix:** Add a test that verifies multiple-bit changes are accepted.

---

## Minor Issues (26-50)

**11 minor issues** identified, primarily around missing edge case tests for:
- ACL permission mask validation (only READ_ATTRIBUTES used)
- ACL tag type validation (only ACL_EXTENDED_ALLOW used)
- ACL flagset validation (flags set to 0)
- ACL owner GUID validation (exact GUID value)
- xattr option validation (only XATTR_NOFOLLOW and XATTR_CREATE used)
- ACL getter error handling (EACCES, EPERM, ENOATTR)
- xattr getter error handling (ENOATTR, ERANGE)
- ACL copy_ext error handling (size mismatch)
- xattr fgetxattr error handling (ERANGE)

**Confidence ratings:** 35-40 for most minor issues.

---

## Overall Assessment

**Implementation Quality:** Correct and matches design document exactly.

**Test Coverage:** Good for core functionality, but missing edge cases and error handling paths.

**Fake Native Functions:** Tests only use fake APIs (`FakeAPI`, `SimpleNamespace`), no real native calls made. This is correct per the assignment requirements.

**Key Findings:**
- All constants, signatures, and core logic match design exactly
- Buffer handling is correct with proper bounds checking
- Record schemas (`NativeMetadataRecord`, `MetadataRecord`) match design
- Error classification logic appears correct
- Main gaps are in test coverage for edge cases and error handling

**Recommendation:** Address the 1 high-confidence issue and 3 medium-confidence issues before proceeding to Phase 2-4 acceptance.
