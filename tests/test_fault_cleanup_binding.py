"""Fault cleanup references are checked against the retained C evidence."""
import os

import pytest

from retryloom.replay import host_boundary, host_qualification
from retryloom.replay.host_protocol import ProtocolError


@pytest.mark.parametrize("case", ["valid", "missing_observation", "foreign_controller", "foreign_session"])
def test_fault_controller_cleanup_binding(tmp_path, case):
    os.chmod(tmp_path, 0o700)
    probe_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    binding = {"run_id": "a" * 32, "nonce": "b" * 64,
               "request_sha256": "c" * 64, "invocation_id": "00000001"}
    layout = "d" * 64
    controller = "e" * 64
    try:
        observation = {"schema_version": 1, "invocation_id": binding["invocation_id"],
                       "after": [], "layout_identity_sha256": layout,
                       "escrow_state": "not_used"}
        observation_sha, _ = host_boundary._publish_probe_detail(probe_fd, observation)
        if case == "missing_observation":
            observation_sha = "f" * 64
        record_binding = dict(binding)
        if case == "foreign_session":
            record_binding["nonce"] = "1" * 64
        _, _, cleanup_sha = host_boundary._publish_controller_record(
            probe_fd, "cleanup", **record_binding, payload={
                "controller_sha256": controller,
                "cleanup_observation_sha256": observation_sha,
                "fixture_cleanup_complete": True, "escrow_state": "not_used",
                "failure_code": None,
            })
        expected_controller = "2" * 64 if case == "foreign_controller" else controller
        if case == "valid":
            host_qualification._validate_fault_controller_cleanup(
                probe_fd, binding, cleanup_sha, layout, expected_controller)
        else:
            with pytest.raises(ProtocolError):
                host_qualification._validate_fault_controller_cleanup(
                    probe_fd, binding, cleanup_sha, layout, expected_controller)
    finally:
        os.close(probe_fd)
