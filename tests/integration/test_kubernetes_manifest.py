"""Structural validation of the Kubernetes pilot manifest.

The project does not carry a cluster credential, so this test validates the
manifest's API shape and the security properties the pilot gate depends on. A
real cluster apply and load test remain environment-specific; the checklist in
``docs/PILOT_GATES.md`` records that distinction.
"""
from __future__ import annotations

from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "deploy" / "kubernetes" / "sidecar.yaml"


@pytest.fixture(scope="module")
def documents():
    loaded = list(yaml.safe_load_all(MANIFEST.read_text(encoding="utf-8")))
    return [document for document in loaded if document]


def test_manifest_has_a_deployment_and_service(documents):
    kinds = {document["kind"] for document in documents}
    assert kinds == {"Deployment", "Service"}
    for document in documents:
        assert document["apiVersion"]
        assert document["metadata"]["name"]


def test_deployment_security_context_is_restricted(documents):
    deployment = next(document for document in documents if document["kind"] == "Deployment")
    pod = deployment["spec"]["template"]["spec"]
    pod_security = pod["securityContext"]
    assert pod_security["runAsNonRoot"] is True
    assert pod_security["runAsUser"] == 10001
    assert pod.get("automountServiceAccountToken") is False

    containers = pod["containers"]
    assert len(containers) == 1
    container = containers[0]
    security = container["securityContext"]
    assert security["readOnlyRootFilesystem"] is True
    assert security["allowPrivilegeEscalation"] is False
    assert security.get("privileged", False) is False
    assert security.get("runAsUser", 10001) == 10001


def test_deployment_has_resource_bounds_probes_and_writable_tmp(documents):
    deployment = next(document for document in documents if document["kind"] == "Deployment")
    pod = deployment["spec"]["template"]["spec"]
    container = pod["containers"][0]

    assert container["resources"]["requests"]["memory"]
    assert container["resources"]["limits"]["memory"]
    assert container["resources"]["limits"]["cpu"]
    for probe in ("readinessProbe", "livenessProbe"):
        assert container[probe]["httpGet"]["path"] == "/healthz"
        assert container[probe]["httpGet"]["port"] == 8787

    mounts = {mount["name"]: mount for mount in container["volumeMounts"]}
    assert mounts["tmp"]["mountPath"] == "/tmp"
    assert "readOnly" not in mounts["tmp"] or mounts["tmp"]["readOnly"] is False
    assert mounts["policy"]["readOnly"] is True
    assert mounts["keys"]["readOnly"] is True

    volumes = {volume["name"]: volume for volume in pod["volumes"]}
    assert "emptyDir" in volumes["tmp"]
    assert "emptyDir" in volumes["audit"]
    assert "hostPath" not in volumes["tmp"]
    assert "hostPath" not in volumes["audit"]
    assert "hostPath" not in volumes["policy"]


def test_no_cluster_wide_or_host_namespace_access(documents):
    deployment = next(document for document in documents if document["kind"] == "Deployment")
    pod = deployment["spec"]["template"]["spec"]
    assert pod.get("hostNetwork", False) is False
    assert pod.get("hostPID", False) is False
    assert pod.get("hostIPC", False) is False
    assert "hostPath" not in {key for volume in pod["volumes"] for key in volume}


def test_service_targets_the_sidecar_port(documents):
    service = next(document for document in documents if document["kind"] == "Service")
    port = service["spec"]["ports"][0]
    assert port["port"] == 8787
    assert port["targetPort"] == 8787
    assert service["spec"]["selector"] == {"app": "yog-sidecar"}
