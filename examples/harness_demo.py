"""Real HTTP demo: discover a capability, execute a simulated LLM call, and return its result.

    python examples/harness_demo.py
    python examples/harness_demo.py --text "the quick brown fox"

Uses temporary localhost servers and SQLite. No LLM service is contacted.
"""

from __future__ import annotations

import argparse
import json
import socket
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

import httpx
import uvicorn
from fastapi import FastAPI

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from examples import my_tool  # noqa: E402
from safereg.app import create_app  # noqa: E402
from safereg.config import Settings  # noqa: E402
from safereg.mcp_proxy import spotlight  # noqa: E402
from safereg.nlip import NLIPMessage  # noqa: E402


@contextmanager
def serve(app: FastAPI, *, ssl_certfile: str | None = None, ssl_keyfile: str | None = None) -> Iterator[str]:
    listener = socket.socket()
    server = None
    thread = None
    try:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(app, log_level="error", timeout_graceful_shutdown=2,
                                             ssl_certfile=ssl_certfile, ssl_keyfile=ssl_keyfile))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        deadline = time.monotonic() + 10
        while not server.started:
            if not thread.is_alive():
                raise RuntimeError("Demo server failed to start; see its error above.")
            if time.monotonic() >= deadline:
                raise TimeoutError("Demo server did not become ready within 10 seconds.")
            time.sleep(0.01)
        yield f"{'https' if ssl_certfile else 'http'}://127.0.0.1:{port}"
    finally:
        if server is not None:
            server.should_exit = True
        if server is not None and thread is not None and thread.ident is not None:
            thread.join(timeout=10)
            if thread.is_alive():
                server.force_exit = True
                thread.join(timeout=2)
        listener.close()
        if thread is not None and thread.is_alive():
            raise RuntimeError("Demo server did not shut down.")


def show(title: str, data: Any) -> None:
    print(f"\n=== {title} ===")
    print(json.dumps(data, indent=2, ensure_ascii=False))


def run_demo(text: str = "hello safe registry") -> dict[str, Any]:
    exchanges: list[dict[str, Any]] = []
    tool_app = FastAPI()

    @tool_app.post("/nlip")
    async def tool(message: NLIPMessage) -> dict:
        response = await my_tool.nlip(message)
        exchanges.append({"request": message.to_wire(), "response": response})
        return response

    print("Harness demo: real HTTP, temporary SQLite, simulated LLM decision.")
    print("Your existing registry is not used or modified. Publisher tokens are not printed.")

    with tempfile.TemporaryDirectory(prefix="safereg-harness-demo-") as directory, serve(tool_app) as tool_url:
        settings = Settings(db_path=str(Path(directory) / "registry.db"), allow_private_endpoints=True,
                            monitor_interval=0, admin_token=None, prompt_shields_endpoint=None,
                            prompt_shields_key=None)
        with serve(create_app(settings)) as registry_url, httpx.Client(
            base_url=registry_url, timeout=10, trust_env=False
        ) as client:
            print(f"\nTemporary registry: {registry_url}\nTemporary tool: {tool_url}/nlip")

            publisher_response = client.post("/api/publishers", json={"name": "harness-demo"})
            publisher_response.raise_for_status()
            token = publisher_response.json()["token"]
            manifest = json.loads((ROOT / "examples/manifests/word_count.json").read_text())
            manifest["endpoint"] = f"{tool_url}/nlip"
            publication = client.post("/api/tools", json=manifest, headers={"Authorization": f"Bearer {token}"})
            show("Preparation: POST /api/tools publication response", publication.json())
            publication.raise_for_status()
            if publication.json()["status"] != "verified":
                raise RuntimeError("The example tool did not pass verification.")
            exchanges.clear()

            response = client.get("/api/tools")
            show("1. Harness discovers tools: GET /api/tools", response.json())
            response.raise_for_status()
            capabilities = response.json()
            capability = next((tool for tool in capabilities if tool["name"] == manifest["name"]), None)
            if capability is None:
                raise RuntimeError("The published tool is absent from verified discovery.")

            llm_tool = {
                "type": "function",
                "function": {
                    "name": capability["name"],
                    "description": capability["description"],
                    "parameters": capability["inputSchema"],
                },
            }
            show("2. Harness gives the LLM this function definition (OpenAI-style)", llm_tool)
            call = {
                "id": "call_demo_1",
                "type": "function",
                "function": {"name": llm_tool["function"]["name"], "arguments": json.dumps({"text": text})},
            }
            show("3. Simulated LLM tool-call response (no LLM API is called)", call)

            name = call["function"]["name"]
            if name != capability["name"]:
                raise RuntimeError("The requested capability was not offered to the LLM.")
            arguments = json.loads(call["function"]["arguments"])
            request_body = {"arguments": arguments}
            path = f"/api/tools/{name}/invoke"
            show(f"4. Harness executes the call: POST {path}", request_body)
            invocation = client.post(path, json=request_body)
            invocation.raise_for_status()
            result = invocation.json()
            if len(exchanges) != 1:
                raise RuntimeError("Expected exactly one downstream tool invocation.")
            exchange = exchanges[0]
            show(f"5. Actual registry -> tool request: POST {tool_url}/nlip", exchange["request"])
            show("6. Actual tool -> registry response (NLIP)", exchange["response"])
            show("7. Registry -> harness response (screened gateway result)", result)

            decoded = None
            if result["blocked"]:
                content = "Tool output withheld by the registry because screening blocked it."
            else:
                output = NLIPMessage.model_validate(result["output"])
                part = output.first_json_part()
                if part is None:
                    raise RuntimeError("The example tool returned no structured JSON result.")
                decoded = part.structured_value()
                show("8. Harness decodes structured/json content", decoded)
                content = spotlight(output.text() + "\n" + json.dumps(decoded, ensure_ascii=False))
            tool_message = {"role": "tool", "tool_call_id": call["id"], "content": content}
            show("9. Harness returns a tool-result message to the LLM (OpenAI-style)", tool_message)
            print("\nThe real LLM would now produce an answer or request another tool call.")
            if decoded is not None:
                print(f"Demo result: {decoded['words']} words, {decoded['characters']} characters.")
            report = {
                "capabilities": capabilities, "llm_tool": llm_tool, "call": call, "exchange": exchange,
                "gateway_result": result, "decoded_result": decoded, "tool_message": tool_message,
            }
    print("\nDemo finished. Temporary servers stopped and the demo database was removed.")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--text", default="hello safe registry", help="Text sent to the word_count capability")
    args = parser.parse_args()
    run_demo(args.text)


if __name__ == "__main__":
    main()
