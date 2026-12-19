"""The public C ABI must match the frozen 1.0 manifest.

``abi/yog-1.0.json`` is the contract that bindings and embedders compile
against.  This module fails when ``yog/include/api/yog.h`` changes without a
deliberate ABI decision (see ``docs/ABI_POLICY.md``), and it checks the built
shared library exports every function the manifest promises.

Layout sizes and offsets are asserted on every platform by
``yog/tests/api/test_v2.c``; this test covers the declarations, enum values and
exported names that a binding mirrors by hand.
"""
from __future__ import annotations

import ctypes
import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "abi" / "yog-1.0.json"


def _load_tool():
    spec = importlib.util.spec_from_file_location("abi_snapshot", ROOT / "tools" / "abi_snapshot.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


abi_snapshot = _load_tool()


def _manifest() -> dict:
    return json.loads(MANIFEST.read_text(encoding="utf-8"))


def _shared_library() -> str | None:
    names = ["yog.dll", "libyog.dylib", "libyog.so"]
    roots = [ROOT / "yog"] + sorted(ROOT.glob("yog/build*"))
    for root in roots:
        for name in names:
            for candidate in sorted(root.rglob(name)):
                if candidate.is_file():
                    return str(candidate)
    return None


def test_manifest_matches_the_public_header():
    problems = abi_snapshot._difference(_manifest(), abi_snapshot.snapshot())
    assert not problems, "ABI drift:\n" + "\n".join(problems)


def test_manifest_is_the_frozen_1_0_surface():
    manifest = _manifest()
    assert set(manifest) == {"enums", "structs", "opaque", "functions"}
    assert manifest["enums"]["YogDecision"] == {
        "YOG_ALLOW": 0,
        "YOG_DENY": 1,
        "YOG_REQUIRE_APPROVAL": 2,
    }
    # A removal or rename is a breaking change; additions require a new manifest
    # and a versioning decision, never a silent edit.
    expected_functions = {
        "yog_check", "yog_check_json", "yog_compile", "yog_decision_name",
        "yog_error_to_json", "yog_free", "yog_get_limits", "yog_module",
        "yog_policy_version", "yog_result_free", "yog_result_to_json",
        "yog_run_queries", "yog_set_limits", "yog_string_free", "yog_version",
    }
    assert set(manifest["functions"]) == expected_functions


def test_every_struct_used_by_value_is_frozen():
    manifest = _manifest()
    # Callers allocate these structs themselves, so their fields are ABI.
    assert set(manifest["structs"]) == {
        "YogError", "YogLimits", "YogObligation", "YogObligationArg", "YogResult",
    }
    assert manifest["structs"]["YogError"][-1] == "char message[192]"
    assert manifest["opaque"] == ["Yog", "YogModule"]


@pytest.mark.skipif(_shared_library() is None, reason="no built shared library (build yog/build*)")
def test_shared_library_exports_every_frozen_function():
    library = ctypes.CDLL(_shared_library())
    missing = [name for name in _manifest()["functions"] if not hasattr(library, name)]
    assert not missing, f"shared library does not export: {missing}"


def test_check_mode_exits_zero_on_a_matching_tree():
    assert abi_snapshot.main(["--check"]) == 0
