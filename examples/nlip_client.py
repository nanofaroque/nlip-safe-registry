"""Talk to the registry over NLIP: register a publisher, publish a tool, search, and invoke.

    python examples/nlip_client.py signup acme                  # prints a publisher token (shown once)
    python examples/nlip_client.py publish examples/manifests/word_count.json --token srt_...
    python examples/nlip_client.py search "count words"
    python examples/nlip_client.py invoke word_count '{"text": "hello world"}'

Use --registry URL (default http://127.0.0.1:8080, or $SAFEREG_URL). The token can also come
from $SAFEREG_TOKEN. Every request except signup is a plain NLIP message POSTed to /nlip.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any

import httpx
from safereg.nlip import NLIPMessage, NLIPSubMessage

_TOKENS: dict[str, list[NLIPMessage]] = {}


def nlip_action(action: str, **payload: Any) -> dict:
    """An NLIP message carrying a registry action in a structured/JSON submessage."""
    return NLIPMessage(format="text", subformat="English", content=action,
                       submessages=[NLIPSubMessage(format="structured", subformat="json",
                                                   content={"action": action, **payload})]).to_wire()


def send(registry: str, message: dict, token: str | None = None) -> dict:
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    peer = registry.rstrip("/")
    request = NLIPMessage.model_validate(message)
    request.submessages.extend(_TOKENS.pop(peer, []))
    r = httpx.post(f"{peer}/nlip", json=request.to_wire(), headers=headers, timeout=30)
    r.raise_for_status()
    response = NLIPMessage.model_validate(r.json())
    _TOKENS[peer] = [p.model_copy(deep=True) for p in response.parts() if p.kind == "token"]
    return response.to_wire()


def structured(reply: dict) -> Any:
    part = NLIPMessage.model_validate(reply).first_json_part()
    return part.structured_value() if part is not None else None


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--registry", default=os.environ.get("SAFEREG_URL", "http://127.0.0.1:8080"))
    p.add_argument("--token", default=os.environ.get("SAFEREG_TOKEN"))
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("signup").add_argument("name")
    sub.add_parser("publish").add_argument("manifest")
    sub.add_parser("search").add_argument("query", nargs="?", default="")
    inv = sub.add_parser("invoke")
    inv.add_argument("name")
    inv.add_argument("arguments", nargs="?", default="{}", help="JSON object")
    args = p.parse_args(argv)

    if args.cmd == "signup":  # publisher signup is REST-only
        r = httpx.post(f"{args.registry.rstrip('/')}/api/publishers", json={"name": args.name}, timeout=30)
        r.raise_for_status()
        print(r.json()["token"])
        return 0

    if args.cmd == "publish":
        if not args.token:
            p.error("publish needs --token or $SAFEREG_TOKEN (get one with: signup <name>)")
        with open(args.manifest, encoding="utf-8") as f:
            reply = send(args.registry, nlip_action("publish", manifest=json.load(f)), args.token)
    elif args.cmd == "search":
        reply = send(args.registry, nlip_action("search", query=args.query))
    else:
        reply = send(args.registry, nlip_action("invoke", name=args.name, arguments=json.loads(args.arguments)))

    print(reply.get("content"))
    data = structured(reply)
    if data is not None:
        print(json.dumps(data, indent=2, ensure_ascii=False))
    return 1 if NLIPMessage.model_validate(reply).is_error() else 0


if __name__ == "__main__":
    sys.exit(main())
