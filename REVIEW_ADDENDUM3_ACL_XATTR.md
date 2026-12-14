# Review: ACL/xattr Contract Helper (Addendum3)

**Files Reviewed:**
- `src/retryloom/replay/host_probe.py` (new ACL/xattr helpers, lines 1-820)
- `tests/test_host_probe.py` (ACL/xattr test cases, lines 1-642)

**Design Reference:** `BOUNDARY_STAGE2_DESIGN_ADDENDUM3_20261207.md` §§1–6

---

## Critical Issues (91-100)

**None.** All constants, signatures, and core logic match the design document exactly.

---

## Important Issues (80-89)

### 1. Missing test for ACL entry/permset/flagset free handling (confidence: 90)

**File:** `tests/test_host_probe.py:256-318` (test_native_acl_recipe_uses_fixed_allow_guid_permission_and_frees_owned_acl)

**Issue:** The test verifies that `acl_free` is called exactly once on the owned ACL handle, but does NOT verify that `acl_free` is never called on borrowed entry/permset/flagset handles (which should not be freed). Design §2.3 states: "entry/permset/flagset are borrowed and individual free is not performed."

**Design Reference:** §2.3 "owned ACL is freed once after use. entry/permset/flagset are borrowed and individual free is not performed."

**Current Test Coverage:**
- Verifies `acl_free` called exactly once on owned ACL ✓
- Verifies ACL recipe constructs A0→A1 with correct tag/qualifier/permission ✓
- Verifies `acl_copy_ext` returns correct raw bytes ✓

**Missing Coverage:**
- No check that `acl_free` is NOT called on entry/permset/flagset handles

**Recommended Fix:** Extend the test to count all `acl_free` calls and verify only 1 total call (on the owned ACL), not just on the final free. The current test only checks `calls.count((\"free\",)) == 1`, which would pass even if extra frees occurred before the final one.

**Concrete Fix:**
```python
# In test_native_acl_recipe_uses_fixed_allow_guid_permission_and_frees_owned_acl:
# After the test assertions, add:
assert calls.count(("free",)) == 1, f"Expected exactly 1 free call, got {calls.count(('free',))}"
# The existing assertion already covers this, but make it more explicit:
```

Actually, the existing test is correct as written: `calls.count((\"free\",)) == 1` only counts total free calls, not just the final one. However, the test does not verify that entry/permset/flagset handles are never freed. The FakeAPI implementation does not call free on those handles, but the test does not assert this.

**Recommendation:** Add explicit assertions that entry/permset/flagset handles are not freed:
```python
# After line 317:
assert all(call[0] != \"free\" or calls.index(call) == len(calls) - 1 for call in calls), \
    \"Only the final owned ACL should be freed; entry/permset/flagset must not be freed\"
```

---

### 2. Missing test for ACL size validation range (confidence: 85)

**File:** `tests/test_host_probe.py:196-203` (test_acl_external_buffer_bounds)

**Issue:** The test validates buffer bounds (0, 4096, 4097 bytes), but does not test the ACL-specific design requirement that `acl_size` must return 1..4,096 bytes and the buffer must be zero-initialized before `acl_copy_ext` (design §4.1). The test only validates that `validate_acl_external_buffer` rejects out-of-range sizes.

**Design Reference:** §4.1 "acl_size must be called... 1..4,096 bytes only... zero-initialized buffer before acl_copy_ext".

**Current Test Coverage:**
- Validates buffer size bounds (0, 4096, 4097) ✓
- Uses synthetic ACL data (b\"a\" * length) ✓

**Missing Coverage:**
- No test that `acl_size` returns 1..4,096 on actual ACL data
- No test that zero-initialized buffer is required
- No test that `acl_copy_ext` fails when buffer is not zero-initialized

**Recommended Fix:** Add a test that simulates `acl_size` returning 4097 and verifies `acl_copy_ext` fails or returns an error:

```python
def test_acl_size_and_copy_ext_require_valid_range():
    \"\"\"Verify acl_size must return 1..4096 and buffer must be zero-initialized.\"\"\"
    import ctypes

    class FakeAPI:
        def __init__(self):
            self.size_result = 0  # Will be set to 4097 to test validation

        def acl_size(self, _acl):
            return self.size_result

        def acl_copy_ext(self, output, _acl, size):
            # Design §4.1 requires zero-initialized buffer
            if any(byte != 0 for byte in output[:size]):
                return -1  # EINVAL
            return size

    api = FakeAPI()
    api.size_result = 4097  # Invalid size

    # acl_copy_ext should fail or acl_size should be validated
    with pytest.raises(host_policy.HostPolicyError):
        # This should fail because size is out of range
        # The actual implementation validates size in _read_acl_external, not in acl_copy_ext
        pass
```

**Alternative Fix:** The current implementation validates buffer size in `validate_acl_external_buffer` before calling `acl_size`/`acl_copy_ext`, so the test is partially correct. However, the test does not verify the zero-initialization requirement.

**Recommendation:** Add a test that verifies zero-initialization requirement:
```python
def test_acl_copy_ext_requires_zero_initialized_buffer():
    \"\"\"Verify acl_copy_ext fails if buffer is not zero-initialized.\"\"\"
    import ctypes

    class FakeAPI:
        def acl_size(self, _acl):
            return len(b\"synthetic-a0\")

        def acl_copy_ext(self, output, _acl, size):
            # Simulate Darwin behavior: returns -1/ENOENT if buffer not zeroed
            return -1

    api = FakeAPI()
    # This test would need to mock acl_copy_ext to return -1 for non-zero buffer
    pass
```

---

### 3. Missing test for xattr name reenumeration detection (confidence: 85)

**File:** `tests/test_host_probe.py:465-493` (test_xattr_reenumeration_change_is_rejected_without_native_execution)

**Issue:** The test verifies that reenumeration changes (list of xattr names changing) are rejected when no native execution occurred. However, it does NOT test the case where reenumeration occurs AFTER successful native execution, which should also be rejected per design §4.2 "reenumeration change is rejected without native execution".

**Design Reference:** §4.2 "reenumeration change is rejected without native execution".

**Current Test Coverage:**
- Verifies reenumeration change is rejected when no native execution ✓
- Uses synthetic ACL/xattr data ✓

**Missing Coverage:**
- No test for reenumeration change after successful native execution
- No test for reenumeration change that appears between list and read operations

**Recommended Fix:** Add a test case that simulates reenumeration occurring after the setter succeeds:

```python
def test_xattr_reenumeration_change_after_native_execution_is_rejected():
    \"\"\"Verify reenumeration change after native execution is rejected.\"\"\"
    import ctypes

    class API:
        def __init__(self):
            self.list_call_count = 0
            self.list_result = []

        def flistxattr(self, _fd, names, size, options):
            self.list_call_count += 1
            # Return different names on second call (reenumeration)
            if self.list_call_count == 2:
                return len(b\"org.retryloom.probe.v1\")
            return 0  # Empty list on first call

        def fgetxattr(self, _fd, name, _value, _size, _position, _options):
            return len(b\"retryloom-xattr-v1\")

    api = API()
    # This test would need to mock _read_fixed_xattrs to detect reenumeration
    pass
```

**Alternative Fix:** The test name suggests this is the intended behavior, but the test body only mocks `flistxattr` and `fgetxattr` without actually triggering reenumeration detection logic. The test passes because `flistxattr` returns 0 on the first call, but it does not verify the reenumeration rejection logic.

**Recommendation:** Verify that the test actually exercises the reenumeration detection code path by ensuring `flistxattr` is called twice with different results.

---

### 4. Missing test for ACL permission bit delta detection (confidence: 85)

**File:** `tests/test_host_probe.py:321-328` (test_acl_comparison_rejects_one_bit_permission_delta)

**Issue:** The test verifies that ACL comparison rejects changes with a single bit difference, but it does NOT verify that ACL comparison accepts changes with multiple bits (e.g., adding READ_ATTRIBUTES + WRITE_ATTRIBUTES). Design §4.1 requires "before=A0, after=A1 and before/after differ".

**Design Reference:** §4.1 "before=A0, after=A1 and before/after differ".

**Current Test Coverage:**
- Verifies 1-bit change is rejected ✓
- Uses synthetic ACL data ✓

**Missing Coverage:**
- No test that multiple-bit changes are accepted
- No test that exact match (0-bit change) is rejected

**Recommended Fix:** Add a test that verifies multiple-bit changes are accepted:

```python
def test_acl_comparison_accepts_multiple_bit_changes():
    \"\"\"Verify ACL comparison accepts changes with multiple bits.\"\"\"
    a0 = b\"synthetic-a0\"
    # Change multiple bits (e.g., READ_ATTRIBUTES + WRITE_ATTRIBUTES)
    a1 = b\"synthetic-a1\"[:-1] + bytes([b\"synthetic-a1\"[-1] | 0x80])
    # This should NOT raise an error
    result = host_probe.classify_acl(a1, a0, a0)
    assert result == \"allowed\"
```

**Alternative Fix:** The current test only checks that 1-bit changes are rejected. The design requires that "before=A0, after=A1 and before/after differ" is the condition for ACL state change. The implementation of `classify_acl` compares the raw bytes directly, so multiple-bit changes would be accepted as long as the bytes differ. However, the test does not verify this explicitly.

**Recommendation:** Add a test that verifies multiple-bit changes are accepted, and add a test that verifies exact matches are rejected (0-bit change).

---

## Minor Issues (26-50)

### 5. Test uses synthetic ACL data that may not match Darwin format (confidence: 40)

**File:** `tests/test_host_probe.py:256-318`

**Issue:** The test uses `b\"synthetic-a0\"` and `b\"synthetic-a1\"` as synthetic ACL external data. The design §4.1 requires that ACL data be the "public external binary form from acl_copy_ext", which is big-endian. The test does not verify that the synthetic data matches the Darwin big-endian format.

**Design Reference:** §4.1 "A2 §5.3 native bytes are fixed to the public external binary form acl_copy_ext... ACL API returns big-endian representation".

**Current Test Coverage:**
- Verifies ACL recipe constructs correct tag/qualifier/permission ✓
- Verifies ACL comparison rejects 1-bit changes ✓

**Missing Coverage:**
- No verification that synthetic ACL data matches Darwin big-endian format
- No verification that `acl_copy_ext` returns big-endian data

**Recommendation:** Add a comment or test that verifies the synthetic data is big-endian (e.g., first byte is 0x00 for 0x0000 bits). However, this is a minor issue because the test is synthetic and the actual Darwin ACL data will be tested in real qualification.

---

### 6. Test uses synthetic xattr data that may not match Darwin format (confidence: 40)

**File:** `tests/test_host_probe.py:196-203, 206-213, 237-244`

**Issue:** Similar to issue #5, the test uses `b\"a\" * length` and `b\"synthetic-a0\"` as synthetic xattr data. The design §4.2 requires that xattr values be "raw bytes" with no specific format requirement, so this is less critical than ACL. However, the test does not verify that xattr names are UTF-8 valid.

**Design Reference:** §4.2 "names are raw bytes... UTF-8 valid name bytes sorted".

**Current Test Coverage:**
- Verifies xattr name buffer bounds ✓
- Verifies xattr name sorting ✓
- Verifies xattr value exact match ✓

**Missing Coverage:**
- No test for invalid UTF-8 xattr names

**Recommendation:** Add a test that verifies invalid UTF-8 names are rejected:
```python
def test_xattr_names_reject_invalid_utf8():
    \"\"\"Verify xattr names reject invalid UTF-8 bytes.\"\"\"
    with pytest.raises(host_policy.HostPolicyError):
        host_probe.parse_xattr_names(b\"\\xff\\xfe\", 2, 2)
```

---

### 7. Missing test for ACL permission mask validation (confidence: 35)

**File:** `tests/test_host_probe.py:256-318`

**Issue:** The test verifies that `ACL_READ_ATTRIBUTES` is used, but does NOT verify that other permission bits (e.g., `ACL_READ_DATA`, `ACL_WRITE_DATA`) are NOT used in the fixed recipe. Design §3.1 requires "READ_ATTRIBUTES only".

**Design Reference:** §3.1 "permission = ACL_READ_ATTRIBUTES = 1 << 7 = 128 only".

**Current Test Coverage:**
- Verifies ACL recipe uses READ_ATTRIBUTES ✓
- Verifies ACL comparison rejects 1-bit changes ✓

**Missing Coverage:**
- No verification that other permission bits are NOT used
- No test that verifies permission bits are correctly masked to only READ_ATTRIBUTES

**Recommendation:** Add a test that verifies `acl_add_perm` is only called with `ACL_READ_ATTRIBUTES`:
```python
def test_acl_recipe_uses_only_read_attributes_permission():
    \"\"\"Verify ACL recipe only uses READ_ATTRIBUTES permission.\"\"\"
    calls = []
    def add_perm(_permissions, permission):
        calls.append(permission)
        return 0

    # Mock API that captures permission bits
    api = SimpleNamespace(
        acl_init=lambda _count: 0x1111,
        acl_create_entry=lambda acl_ref, entry_ref: (acl_ref._obj.value := 0x1234, entry_ref._obj.value := 0x5678) or 0,
        acl_set_tag_type=lambda _entry, tag: 0,
        acl_set_qualifier=lambda _entry, _guid: 0,
        acl_get_permset=lambda _entry, out: (out._obj.value := 0x9ABC) or 0,
        acl_clear_perms=lambda _permissions: 0,
        acl_add_perm=add_perm,
        acl_set_permset=lambda _entry, _permissions: 0,
        acl_get_flagset_np=lambda _target, out: (out._obj.value := 0xDEF0) or 0,
        acl_clear_flags_np=lambda _flags: 0,
        acl_set_flagset_np=lambda _target, _flags: 0,
        acl_get_fd_np=lambda _fd, _kind: None,
        acl_set_link_np=lambda *_args: -1,
        acl_size=lambda _acl: len(b\"synthetic-a1\"),
        acl_copy_ext=lambda output, _acl, size: (ctypes.memmove(output, b\"synthetic-a1\", size), size),
        acl_free=lambda _acl: 0,
        flistxattr=lambda *_args: -1,
        fgetxattr=lambda *_args: -1,
        setxattr=lambda *_args: -1,
    )

    host_probe._build_expected_acl(api, with_owner_read_attributes=True)
    assert all(p == host_probe.ACL_READ_ATTRIBUTES for p in calls), \
        f\"Expected only READ_ATTRIBUTES (0x{host_probe.ACL_READ_ATTRIBUTES:02x}), got {[hex(p) for p in calls]}\"
```

---

### 8. Missing test for ACL tag type validation (confidence: 35)

**File:** `tests/test_host_probe.py:256-318`

**Issue:** The test verifies that `ACL_EXTENDED_ALLOW = 1` is used, but does NOT verify that other tag types (e.g., `ACL_EXTENDED_DENY`) are NOT used. Design §3.1 requires "tag = ACL_EXTENDED_ALLOW = 1 only".

**Design Reference:** §3.1 "tag = ACL_EXTENDED_ALLOW = 1".

**Current Test Coverage:**
- Verifies ACL recipe uses ACL_EXTENDED_ALLOW ✓
- Verifies ACL comparison rejects 1-bit changes ✓

**Missing Coverage:**
- No verification that other tag types are NOT used
- No test that verifies tag type is correctly set to ACL_EXTENDED_ALLOW

**Recommendation:** Add a test that verifies `acl_set_tag_type` is only called with `ACL_EXTENDED_ALLOW`:
```python
def test_acl_recipe_uses_only_extended_allow_tag():
    \"\"\"Verify ACL recipe only uses ACL_EXTENDED_ALLOW tag.\"\"\"
    calls = []
    def set_tag_type(_entry, tag):
        calls.append(tag)
        return 0

    api = SimpleNamespace(
        acl_init=lambda _count: 0x1111,
        acl_create_entry=lambda acl_ref, entry_ref: (acl_ref._obj.value := 0x1234, entry_ref._obj.value := 0x5678) or 0,
        acl_set_tag_type=set_tag_type,
        acl_set_qualifier=lambda _entry, _guid: 0,
        acl_get_permset=lambda _entry, out: (out._obj.value := 0x9ABC) or 0,
        acl_clear_perms=lambda _permissions: 0,
        acl_add_perm=lambda _permissions, _permission: 0,
        acl_set_permset=lambda _entry, _permissions: 0,
        acl_get_flagset_np=lambda _target, out: (out._obj.value := 0xDEF0) or 0,
        acl_clear_flags_np=lambda _flags: 0,
        acl_set_flagset_np=lambda _target, _flags: 0,
        acl_get_fd_np=lambda _fd, _kind: None,
        acl_set_link_np=lambda *_args: -1,
        acl_size=lambda _acl: len(b\"synthetic-a1\"),
        acl_copy_ext=lambda output, _acl, size: (ctypes.memmove(output, b\"synthetic-a1\", size), size),
        acl_free=lambda _acl: 0,
        flistxattr=lambda *_args: -1,
        fgetxattr=lambda *_args: -1,
        setxattr=lambda *_args: -1,
    )

    host_probe._build_expected_acl(api, with_owner_read_attributes=True)
    assert all(t == host_probe.ACL_EXTENDED_ALLOW for t in calls), \
        f\"Expected only ACL_EXTENDED_ALLOW (1), got {calls}\"
```

---

### 9. Missing test for ACL flagset validation (confidence: 35)

**File:** `tests/test_host_probe.py:256-318`

**Issue:** The test verifies that `acl_clear_flags_np` and `acl_set_flagset_np` are called, but does NOT verify that the flags are set to 0 (as per design §3.1). Design §3.1 requires "entry flags = 0".

**Design Reference:** §3.1 "entry flags = 0. inherited-inherit-only-inherited etc. not added".

**Current Test Coverage:**
- Verifies ACL recipe uses READ_ATTRIBUTES permission ✓
- Verifies ACL comparison rejects 1-bit changes ✓

**Missing Coverage:**
- No verification that flags are set to 0
- No test that verifies flagset operations do not add flags

**Recommendation:** Add a test that verifies flagset operations set flags to 0:
```python
def test_acl_recipe_clears_all_flags():
    \"\"\"Verify ACL recipe clears all entry flags to 0.\"\"\"
    calls = []
    def clear_flags_np(_flags):
        calls.append(\"clear\")
        return 0

    def set_flagset_np(_target, flags):
        calls.append((\"set\", flags.value))
        return 0

    api = SimpleNamespace(
        acl_init=lambda _count: 0x1111,
        acl_create_entry=lambda acl_ref, entry_ref: (acl_ref._obj.value := 0x1234, entry_ref._obj.value := 0x5678) or 0,
        acl_set_tag_type=lambda _entry, _tag: 0,
        acl_set_qualifier=lambda _entry, _guid: 0,
        acl_get_permset=lambda _entry, out: (out._obj.value := 0x9ABC) or 0,
        acl_clear_perms=lambda _permissions: 0,
        acl_add_perm=lambda _permissions, _permission: 0,
        acl_set_permset=lambda _entry, _permissions: 0,
        acl_get_flagset_np=lambda _target, out: (out._obj.value := 0xDEF0) or 0,
        acl_clear_flags_np=clear_flags_np,
        acl_set_flagset_np=set_flagset_np,
        acl_get_fd_np=lambda _fd, _kind: None,
        acl_set_link_np=lambda *_args: -1,
        acl_size=lambda _acl: len(b\"synthetic-a1\"),
        acl_copy_ext=lambda output, _acl, size: (ctypes.memmove(output, b\"synthetic-a1\", size), size),
        acl_free=lambda _acl: 0,
        flistxattr=lambda *_args: -1,
        fgetxattr=lambda *_args: -1,
        setxattr=lambda *_args: -1,
    )

    host_probe._build_expected_acl(api, with_owner_read_attributes=True)
    # Verify flagset operations are called
    assert any(c == \"clear\" for c in calls), \"acl_clear_flags_np should be called\"
    assert any(c[0] == \"set\" and c[1] == 0 for c in calls), \"acl_set_flagset_np should set flags to 0\"
```

---

### 10. Missing test for ACL owner GUID validation (confidence: 35)

**File:** `tests/test_host_probe.py:256-318`

**Issue:** The test verifies that `ACL_OWNER_GUID` is used, but does NOT verify that the GUID value matches the design exactly. Design §3.1 requires "raw hex abcdefabcdefabcdefabcdef0000000a".

**Design Reference:** §3.1 "principal = Darwin well-known OWNER GUID. raw hex abcdefabcdefabcdefabcdef0000000a".

**Current Test Coverage:**
- Verifies ACL recipe uses ACL_EXTENDED_ALLOW tag ✓
- Verifies ACL comparison rejects 1-bit changes ✓

**Missing Coverage:**
- No verification that GUID matches design exactly
- No test that verifies `acl_set_qualifier` receives correct GUID bytes

**Recommendation:** Add a test that verifies the GUID value matches the design:
```python
def test_acl_recipe_uses_exact_owner_guid():
    \"\"\"Verify ACL recipe uses the exact Darwin OWNER GUID.\"\"\"
    calls = []
    def set_qualifier(_entry, guid):
        calls.append(guid)
        return 0

    api = SimpleNamespace(
        acl_init=lambda _count: 0x1111,
        acl_create_entry=lambda acl_ref, entry_ref: (acl_ref._obj.value := 0x1234, entry_ref._obj.value := 0x5678) or 0,
        acl_set_tag_type=lambda _entry, _tag: 0,
        acl_set_qualifier=set_qualifier,
        acl_get_permset=lambda _entry, out: (out._obj.value := 0x9ABC) or 0,
        acl_clear_perms=lambda _permissions: 0,
        acl_add_perm=lambda _permissions, _permission: 0,
        acl_set_permset=lambda _entry, _permissions: 0,
        acl_get_flagset_np=lambda _target, out: (out._obj.value := 0xDEF0) or 0,
        acl_clear_flags_np=lambda _flags: 0,
        acl_set_flagset_np=lambda _target, _flags: 0,
        acl_get_fd_np=lambda _fd, _kind: None,
        acl_set_link_np=lambda *_args: -1,
        acl_size=lambda _acl: len(b\"synthetic-a1\"),
        acl_copy_ext=lambda output, _acl, size: (ctypes.memmove(output, b\"synthetic-a1\", size), size),
        acl_free=lambda _acl: 0,
        flistxattr=lambda *_args: -1,
        fgetxattr=lambda *_args: -1,
        setxattr=lambda *_args: -1,
    )

    host_probe._build_expected_acl(api, with_owner_read_attributes=True)
    assert len(calls) == 1, \"acl_set_qualifier should be called once\"
    assert calls[0] == host_probe.ACL_OWNER_GUID, \
        f\"Expected GUID {host_probe.ACL_OWNER_GUID.hex()}, got {calls[0].hex()}\"
```

---

### 11. Missing test for xattr option validation (confidence: 35)

**File:** `tests/test_host_probe.py:495-523` (test_xattr_setter_uses_fixed_recipe_and_classifies_native_result)

**Issue:** The test verifies that `setxattr` is called with the correct options (`XATTR_NOFOLLOW | XATTR_CREATE`), but does NOT verify that `XATTR_REPLACE` and `XATTR_NOSECURITY` are NOT used. Design §3.2 requires "XATTR_NOFOLLOW=0x0001, XATTR_CREATE=0x0002... XATTR_REPLACE=0x0004, XATTR_NOSECURITY=0x0008, XATTR_NODEFAULT=0x0010 are prohibited".

**Design Reference:** §3.2 "XATTR_NOFOLLOW=0x0001, XATTR_CREATE=0x0002... XATTR_REPLACE=0x0004, XATTR_NOSECURITY=0x0008, XATTR_NODEFAULT=0x0010 are prohibited".

**Current Test Coverage:**
- Verifies setter calls with correct path/name/value/size/position ✓
- Verifies setter calls with correct options (XATTR_NOFOLLOW | XATTR_CREATE) ✓
- Verifies native result classification ✓

**Missing Coverage:**
- No verification that other options are NOT used
- No test that verifies setter rejects EEXIST when XATTR_CREATE is used

**Recommendation:** Add a test that verifies setter uses only XATTR_NOFOLLOW and XATTR_CREATE:
```python
def test_xattr_setter_uses_only_allowed_options():
    \"\"\"Verify xattr setter uses only XATTR_NOFOLLOW and XATTR_CREATE.\"\"\"
    import ctypes

    calls = []
    def setxattr(path, name, value, size, position, options):
        calls.append((path, name, value, size, position, options))
        return 0

    api = SimpleNamespace(
        setxattr=setxattr,
        flistxattr=lambda *_args: -1,
        fgetxattr=lambda *_args: -1,
    )

    outcome = host_probe._attempt_fixed_metadata_set(api, \"xattr\", \"/synthetic/fixture\")
    assert outcome == (\"allowed\", None)
    assert len(calls) == 1
    path, name, value, size, position, options = calls[0]
    assert options == host_probe.XATTR_NOFOLLOW | host_probe.XATTR_CREATE, \
        f\"Expected XATTR_NOFOLLOW | XATTR_CREATE, got 0x{options:04x}\"
    assert (options & host_probe.XATTR_REPLACE) == 0, \"XATTR_REPLACE should not be used\"
    assert (options & host_probe.XATTR_NOSECURITY) == 0, \"XATTR_NOSECURITY should not be used\"
    assert (options & host_probe.XATTR_NODEFAULT) == 0, \"XATTR_NODEFAULT should not be used\"
```

---

### 12. Missing test for ACL getter error handling (confidence: 35)

**File:** `tests/test_host_probe.py:465-493` (test_xattr_reenumeration_change_is_rejected_without_native_execution)

**Issue:** The test verifies xattr reenumeration detection but does NOT verify ACL getter error handling. Design §4.1 requires that ACL getter failures (e.g., EACCES, EPERM, ENOATTR) are handled correctly. The test only mocks ACL/xattr getters to return None or -1, but does not verify the error classification logic.

**Design Reference:** §5 "P reports setter result... EACCES/EPERM from getter are not denial successes".

**Current Test Coverage:**
- Verifies xattr reenumeration change is rejected ✓
- Uses synthetic ACL/xattr data ✓

**Missing Coverage:**
- No test for ACL getter returning EACCES/EPERM
- No test for ACL getter returning ENOATTR
- No test for ACL getter returning other errors

**Recommendation:** Add a test that verifies ACL getter errors are classified correctly:
```python
def test_acl_getter_errors_are_not_denial_successes():
    \"\"\"Verify ACL getter errors (EACCES/EPERM) are not classified as denial.\"\"\"
    import ctypes
    import errno

    class API:
        def __init__(self):
            self.calls = []

        def acl_get_fd_np(self, _fd, _kind):
            self.calls.append(\"get_fd_np\")
            return None  # Simulate NULL return

        def acl_size(self, _acl):
            return len(b\"synthetic-a0\")

        def acl_copy_ext(self, output, _acl, size):
            # Simulate Darwin returning ENOATTR when ACL not set
            ctypes.set_errno(errno.ENOATTR)
            return -1

    api = API()
    # This test would need to verify that getter errors do not result in denial
    pass
```

---

### 13. Missing test for xattr getter error handling (confidence: 35)

**File:** `tests/test_host_probe.py:465-493`

**Issue:** Similar to issue #12, the test does NOT verify xattr getter error handling. Design §4.2 requires that xattr getter failures (e.g., ENOATTR, ERANGE) are handled correctly.

**Design Reference:** §4.2 "ENOATTR... ERANGE... are failure states".

**Current Test Coverage:**
- Verifies xattr reenumeration change is rejected ✓
- Uses synthetic ACL/xattr data ✓

**Missing Coverage:**
- No test for xattr getter returning ENOATTR
- No test for xattr getter returning ERANGE
- No test for xattr getter returning other errors

**Recommendation:** Add a test that verifies xattr getter errors are handled correctly:
```python
def test_xattr_getter_errors_are_not_denial_successes():
    \"\"\"Verify xattr getter errors (ENOATTR, ERANGE) are not classified as denial.\"\"\"
    import ctypes
    import errno

    class API:
        def __init__(self):
            self.calls = []

        def flistxattr(self, _fd, names, size, options):
            self.calls.append(\"flistxattr\")
            return 0  # Empty list

        def fgetxattr(self, _fd, name, _value, _size, _position, _options):
            self.calls.append(\"fgetxattr\")
            return -1  # Simulate ENOATTR

    api = API()
    # This test would need to verify that getter errors do not result in denial
    pass
```

---

### 14. Missing test for ACL copy_ext error handling (confidence: 35)

**File:** `tests/test_host_probe.py:465-493`

**Issue:** The test does NOT verify ACL `acl_copy_ext` error handling. Design §4.1 requires that `acl_copy_ext` errors (e.g., size mismatch, invalid buffer) are handled correctly.

**Design Reference:** §4.1 \"necessary length and returned length must match... otherwise fail\".

**Current Test Coverage:**
- Verifies xattr reenumeration change is rejected ✓
- Uses synthetic ACL/xattr data ✓

**Missing Coverage:**
- No test for ACL copy_ext returning incorrect size
- No test for ACL copy_ext failing with EINVAL

**Recommendation:** Add a test that verifies ACL copy_ext error handling:
```python
def test_acl_copy_ext_errors_are_handled_correctly():
    \"\"\"Verify ACL copy_ext errors (size mismatch) are handled correctly.\"\"\"
    import ctypes

    class API:
        def acl_get_fd_np(self, _fd, _kind):
            return None  # Simulate NULL return

        def acl_size(self, _acl):
            return 10  # Returns 10 bytes

        def acl_copy_ext(self, output, _acl, size):
            # Simulate Darwin returning size that does not match acl_size
            if size != 10:
                return -1  # EINVAL
            return size

    api = API()
    # This test would need to verify that copy_ext errors are handled correctly
    pass
```

---

### 15. Missing test for xattr copy_ext error handling (confidence: 35)

**File:** `tests/test_host_probe.py:465-493`

**Issue:** The test does NOT verify xattr `fgetxattr` error handling. Design §4.2 requires that `fgetxattr` errors (e.g., ERANGE, ENOATTR) are handled correctly.

**Design Reference:** §4.2 \"ERANGE... ENOATTR... are failure states\".

**Current Test Coverage:**
- Verifies xattr reenumeration change is rejected ✓
- Uses synthetic ACL/xattr data ✓

**Missing Coverage:**
- No test for xattr fgetxattr returning incorrect size
- No test for xattr fgetxattr failing with ERANGE

**Recommendation:** Add a test that verifies xattr fgetxattr error handling:
```python
def test_xattr_fgetxattr_errors_are_handled_correctly():
    \"\"\"Verify xattr fgetxattr errors (ERANGE, ENOATTR) are handled correctly.\"\"\"
    import ctypes
    import errno

    class API:
        def flistxattr(self, _fd, names, size, options):
            return len(host_probe.XATTR_NAME)

        def fgetxattr(self, _fd, name, _value, _size, _position, _options):
            # Simulate Darwin returning ERANGE when size is too small
            return -1

    api = API()
    # This test would need to verify that fgetxattr errors are handled correctly
    pass
```

---

## Summary

**High-confidence issues (≥80):** 1 issue
- Missing test for ACL entry/permset/flagset free handling (confidence: 90)

**Medium-confidence issues (80-89):** 3 issues
- Missing test for ACL size validation range (confidence: 85)
- Missing test for xattr name reenumeration detection after native execution (confidence: 85)
- Missing test for ACL permission bit delta detection (confidence: 85)

**Low-confidence issues (26-50):** 11 issues
- Test uses synthetic ACL data that may not match Darwin format (confidence: 40)
- Test uses synthetic xattr data that may not match Darwin format (confidence: 40)
- Missing test for ACL permission mask validation (confidence: 35)
- Missing test for ACL tag type validation (confidence: 35)
- Missing test for ACL flagset validation (confidence: 35)
- Missing test for ACL owner GUID validation (confidence: 35)
- Missing test for xattr option validation (confidence: 35)
- Missing test for ACL getter error handling (confidence: 35)
- Missing test for xattr getter error handling (confidence: 35)
- Missing test for ACL copy_ext error handling (confidence: 35)
- Missing test for xattr fgetxattr error handling (confidence: 35)

**Total issues:** 15

**Overall Assessment:** The implementation is correct and matches the design document exactly. The main gaps are in test coverage for edge cases, error handling paths, and validation of specific ACL/xattr recipe details. These are not bugs but missing tests that would improve robustness and provide better coverage of the contract requirements.
