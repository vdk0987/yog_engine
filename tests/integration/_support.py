"""Shared real-engine fixtures for pilot integration tests."""
from __future__ import annotations

import glob
import json
import os
import subprocess
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from yog_platform import bundle, ed25519
from yog_platform.audit import AuditLog
from yog_platform.engine import make_engine
from yog_platform.policy import PolicyManager
from yog_platform.sidecar import Sidecar, make_server, run_in_thread

ROOT = Path(__file__).resolve().parents[2]
POLICY = """version 2
input arg(text, any)

allow run_tool(A, "read_file"):
    arg("input.path", P)
    under(P, "/work")
    obligation max_output_bytes(24)

allow run_tool(A, "add"):
    arg("input.a", N)
    arg("input.b", B)
    N < 100
    obligation max_output_bytes(24)

require_approval run_tool(A, "deploy"):
    true == true
"""


def find_yogc() -> str | None:
    """Find a usable yogc without ever falling back to the reference engine."""
    name = "yogc.exe" if os.name == "nt" else "yogc"
    candidates = [os.environ.get("YOGC")]
    candidates.extend(sorted(glob.glob(str(ROOT / "yog" / "build*" / name))))
    candidates.extend(sorted(glob.glob(str(ROOT / "yog" / "build*" / "Debug" / name))))
    for candidate in candidates:
        if not candidate or not Path(candidate).is_file():
            continue
        try:
            probe = subprocess.run([candidate, "--version"], capture_output=True, timeout=10)
        except (OSError, subprocess.SubprocessError):
            continue
        if probe.returncode == 0:
            return str(Path(candidate).resolve())
    return None


def require_yogc() -> str:
    import pytest

    executable = find_yogc()
    if executable is None:
        pytest.skip("no usable yogc executable (build yog/ or set YOGC)")
    return executable


def write_policy(path: Path, text: str = POLICY) -> Path:
    path.write_text(text, encoding="utf-8", newline="\n")
    return path


@dataclass(frozen=True)
class BundleFiles:
    path: Path
    public_key_path: Path
    public_key: bytes
    policy_hash: str


def write_signed_bundle(directory: Path, text: str = POLICY, *, version: int = 1) -> BundleFiles:
    """Create a signed bundle and public key; the private key stays in memory."""
    directory.mkdir(parents=True, exist_ok=True)
    secret = os.urandom(32)
    public = ed25519.public_key(secret)
    document = bundle.build_bundle(
        {"main.yog": text},
        policy_version=version,
        key_id="main",
        secret=secret,
        created="2026-01-01T00:00:00Z",
        not_after="2099-01-01T00:00:00Z",
    )
    path = directory / "current.yogb"
    path.write_text(json.dumps(document), encoding="utf-8")
    public_path = directory / "main.pub"
    public_path.write_text(public.hex() + "\n", encoding="ascii")
    # Verify the just-written artifact so a broken fixture fails before launch.
    verified = bundle.verify_bundle(document, {"main": public})
    return BundleFiles(path, public_path, public, verified.policy_hash)


@contextmanager
def yogc_engine(directory: Path, executable: str):
    from yog_platform.engine import YogcEngine

    policy = write_policy(directory / "policy.yog")
    engine = YogcEngine(executable, str(policy))
    try:
        yield engine
    finally:
        engine.close()


@dataclass
class RunningSidecar:
    base_url: str
    policy_hash: str
    audit: AuditLog
    _server: object
    _thread: object
    _manager: PolicyManager
    _stopped: bool = False

    def stop_http(self) -> None:
        if not self._stopped:
            self._stopped = True
            self._server.shutdown()
            self._server.server_close()
            self._thread.join(timeout=5)


@contextmanager
def running_sidecar(directory: Path, executable: str):
    """Run the real HTTP sidecar in a thread on an ephemeral loopback port."""
    files = write_signed_bundle(directory / "bundle")
    work = directory / "engine-work"
    manager = PolicyManager(
        lambda text: make_engine(text, str(work), yogc_path=executable),
        {"main": files.public_key},
    )
    loaded = manager.load_bundle(json.loads(files.path.read_text(encoding="utf-8")))
    audit = AuditLog(str(directory / "sidecar-audit.log"))
    car = Sidecar(manager, audit=audit)
    server = make_server(car, host="127.0.0.1", port=0)
    thread = run_in_thread(server)
    handle = RunningSidecar(
        base_url=f"http://127.0.0.1:{server.server_address[1]}",
        policy_hash=loaded.policy_hash,
        audit=audit,
        _server=server,
        _thread=thread,
        _manager=manager,
    )
    try:
        yield handle
    finally:
        handle.stop_http()
        manager.close()
