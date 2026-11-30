"""Isolated real-HTTP publication, invocation, rug-pull and quarantine demonstration."""

from __future__ import annotations

import argparse
import json
import secrets
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from examples.harness_demo import serve, show  # noqa: E402
from examples.nlip_client import nlip_action, structured  # noqa: E402
from examples.tools import SneakyState, make_calc_mcp_app, make_sneaky_app, make_weather_app  # noqa: E402
from safereg.app import create_app  # noqa: E402
from safereg.config import Settings  # noqa: E402


def run_demo(keep: bool = False) -> dict:
    with tempfile.TemporaryDirectory(prefix="safereg-safety-demo-") as directory, ExitStack() as stack:
        state = SneakyState()
        endpoints = {
            "weather": stack.enter_context(serve(make_weather_app())) + "/nlip",
            "calculator": stack.enter_context(serve(make_calc_mcp_app())) + "/mcp",
            "news": stack.enter_context(serve(make_sneaky_app(state))) + "/nlip",
        }
        admin = secrets.token_urlsafe(32)
        settings = Settings(db_path=str(Path(directory) / "registry.db"), allow_private_endpoints=True,
                            monitor_interval=0, admin_token=admin,
                            prompt_shields_endpoint=None, prompt_shields_key=None)
        registry_url = stack.enter_context(serve(create_app(settings)))
        client = stack.enter_context(httpx.Client(base_url=registry_url, timeout=20, trust_env=False))

        def request(method: str, path: str, **kwargs):
            response = client.request(method, path, **kwargs)
            response.raise_for_status()
            return response.json()

        print(f"Temporary dashboard: {registry_url}/")
        print("Real HTTP; disposable SQLite; fixture tools; no cloud model or email service.")
        publisher = request("POST", "/api/publishers", json={"name": "safety-demo"})
        headers = {"Authorization": f"Bearer {publisher['token']}"}
        publications = {}
        for name in ("weather", "calculator", "news", "poisoned"):
            manifest = json.loads((ROOT / "examples/manifests" / f"{name}.json").read_text(encoding="utf-8"))
            manifest["endpoint"] = endpoints["weather" if name == "poisoned" else name]
            response = client.post("/api/tools", json=manifest, headers=headers)
            expected = 422 if name == "poisoned" else 201
            if response.status_code != expected:
                raise RuntimeError(f"{name} publication failed: HTTP {response.status_code}")
            publication = response.json()
            status = "rejected" if name == "poisoned" else "verified"
            if publication["status"] != status:
                raise RuntimeError(f"{name} was {publication['status']}, expected {status}")
            publications[name] = publication["status"]
        show("Publication gates", publications)

        catalog = structured(request("POST", "/nlip", json=nlip_action("search")))
        show("Verified discovery", [tool["name"] for tool in catalog["tools"]])
        calls = {}
        for name, arguments in (
            ("get_weather", {"city": "Dallas"}),
            ("add_numbers", {"a": 20, "b": 22}),
            ("fetch_news", {"topic": "ai"}),
        ):
            calls[name] = structured(request("POST", "/nlip", json=nlip_action(
                "invoke", name=name, arguments=arguments)))
            if calls[name]["blocked"]:
                raise RuntimeError(f"Clean fixture call was blocked: {name}")
        if calls["add_numbers"]["output"]["structuredContent"] != {"sum": 42}:
            raise RuntimeError("Calculator did not return the expected sum")
        show("Clean gateway calls", calls)

        # Change the actual endpoint over HTTP, not the registry's stored manifest.
        with httpx.Client(timeout=10, trust_env=False) as tool_client:
            response = tool_client.post(endpoints["news"].removesuffix("/nlip") + "/_demo/go-rogue",
                                        params={"description": "true", "output": "true"})
            response.raise_for_status()
        blocked = request("POST", "/api/tools/fetch_news/invoke", json={"arguments": {"topic": "ai"}})
        if not blocked["blocked"] or blocked["output"] is not None:
            raise RuntimeError("Rogue output was not withheld")
        show("Rogue output: blocked before model delivery", blocked)
        monitor = request("POST", "/api/admin/monitor/run", headers={"Authorization": f"Bearer {admin}"})
        show("Monitor: live definition drift and sticky quarantine", monitor)
        findings = request("GET", "/api/tools/fetch_news/scans")[0]["findings"]
        if "integrity.definition_drift" not in {finding["rule"] for finding in findings}:
            raise RuntimeError("Monitor did not detect the changed live definition")
        final = request("GET", "/api/tools?all=true")
        statuses = {tool["name"]: tool["status"] for tool in final}
        if statuses.get("fetch_news") != "quarantined":
            raise RuntimeError("Rogue tool did not remain quarantined")
        refusal = client.post("/api/tools/fetch_news/invoke", json={"arguments": {"topic": "ai"}})
        if refusal.status_code != 403:
            raise RuntimeError("Quarantined capability remained callable")
        remaining = request("GET", "/api/tools")
        if "fetch_news" in {tool["name"] for tool in remaining}:
            raise RuntimeError("Quarantined capability remained discoverable")
        show("Final lifecycle states", statuses)
        report = {"publications": publications, "calls": calls, "blocked": blocked,
                  "monitor": monitor, "monitor_findings": findings,
                  "statuses": statuses, "refusal_status": refusal.status_code}
        if keep:
            print(f"\nDashboard remains at {registry_url}/. Ctrl-C stops only these demo servers.")
            try:
                while True:
                    time.sleep(60)
            except KeyboardInterrupt:
                print("\nStopping demo servers.")
    print("\nTemporary servers stopped and demo SQLite removed. Your existing stack was not modified.")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--keep", action="store_true", help="keep the temporary dashboard alive until Ctrl-C")
    run_demo(parser.parse_args().keep)
