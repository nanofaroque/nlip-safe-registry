"""Opt-in application-image smoke test; creates and removes only its own container."""

import os
import subprocess
import time
import uuid

import httpx
import pytest


IMAGE = os.getenv("SAFEREG_TEST_IMAGE")
pytestmark = pytest.mark.skipif(not IMAGE, reason="set SAFEREG_TEST_IMAGE to test a built application image")


def test_application_container_has_packaged_evidence_and_fresh_nonroot_sqlite():
    name = f"safereg-release-{uuid.uuid4().hex[:12]}"

    def docker(*args):
        return subprocess.run(["docker", *args], check=True, text=True, capture_output=True).stdout.strip()

    try:
        docker("run", "--detach", "--name", name, "-P", "--tmpfs", "/data:uid=10001,gid=10001,mode=0700",
               "-e", "SAFEREG_MONITOR_INTERVAL=900", IMAGE)
        port = docker("port", name, "8080/tcp").splitlines()[0].rsplit(":", 1)[1]
        with httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=2, trust_env=False) as client:
            def ready():
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline:
                    try:
                        response = client.get("/healthz")
                        if response.status_code == 200:
                            return
                    except httpx.HTTPError:
                        pass
                    time.sleep(0.1)
                raise AssertionError("Container did not become responsive within 30 seconds")

            ready()
            assert docker("exec", name, "id", "-u") == "10001"
            evidence = client.get("/api/benchmarks")
            assert evidence.status_code == 200
            assert evidence.json()["detector_matches"] is True

            publisher = client.post("/api/publishers", json={"name": "container-smoke"})
            assert publisher.status_code == 201
            token = publisher.json()["token"]
            manifest = {
                "name": "container_probe", "description": "Container lifecycle probe.",
                "inputSchema": {"type": "object"}, "endpoint": "http://127.0.0.1:1/nlip",
            }
            publication = client.post("/api/tools", json=manifest, headers={"Authorization": f"Bearer {token}"})
            assert publication.status_code == 201
            assert publication.json()["status"] == "unreachable"  # refused by the production SSRF guard
            assert len(client.get("/api/tools?all=true").json()) == 1
            assert client.post("/api/publishers", json={"name": "container-smoke"}).status_code == 409

            docker("restart", name)
            # Docker may assign a new ephemeral host port after restart.
            port = docker("port", name, "8080/tcp").splitlines()[0].rsplit(":", 1)[1]
            client.base_url = f"http://127.0.0.1:{port}"
            ready()
            assert client.get("/api/tools?all=true").json() == []
            assert client.post("/api/publishers", json={"name": "container-smoke"}).status_code == 201
            assert client.post("/api/tools", json=manifest,
                               headers={"Authorization": f"Bearer {token}"}).status_code == 401
    finally:
        cleanup = subprocess.run(["docker", "rm", "--force", name], check=False, capture_output=True, text=True)
        if cleanup.returncode and "No such container" not in cleanup.stderr:
            raise RuntimeError(f"Failed to remove owned test container {name}: {cleanup.stderr}")
