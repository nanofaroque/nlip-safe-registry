"""Talks to published tool endpoints (NLIP or MCP Streamable HTTP), safely.

Safety properties:
* SSRF guard: refuses endpoints that resolve to private/loopback/link-local/
  reserved addresses (disable only for local development/tests).
* No redirects are followed (a redirect could bounce us to an internal host).
* Response bodies are capped (default 1 MB) and requests time out.

NLIP tool convention used by this registry
------------------------------------------
* describe: POST an NLIP control message whose text content is ``describe``.
  The tool replies with an NLIP message whose first structured/JSON part is
  its MCP tool definition (name, description, inputSchema, outputSchema...).
* invoke:   POST an NLIP message ``{"format":"text","content":"call <name>",
  "submessages":[{"format":"structured","subformat":"JSON","label":"arguments",
  "content": "<JSON-encoded arguments>"}]}``. The tool replies with an NLIP
  message; control errors and unsupported redirects are treated as probe failures.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import ssl
from typing import Any
from urllib.parse import urlparse

import httpx

from . import __version__
from .models import ToolManifest
from .nlip import NLIPMessage, NLIPSubMessage, decode_json, text_message

MCP_PROTOCOL_VERSION = "2025-06-18"
USER_AGENT = f"nlip-safe-registry-monitor/{__version__}"
MISSING_OUTPUT = object()


class ProbeError(Exception):
    pass


def _is_public_ip(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return not (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast
                or addr.is_reserved or addr.is_unspecified)


async def _public_ips(url: str) -> list[str]:
    u = urlparse(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ProbeError(f"unsupported URL: {url}")
    host = u.hostname
    try:
        ipaddress.ip_address(host)
        ips = [host]
    except ValueError:
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(
                host, u.port or (443 if u.scheme == "https" else 80), type=socket.SOCK_STREAM)
        except socket.gaierror as e:
            raise ProbeError(f"cannot resolve {host}: {e}") from e
        ips = [i[4][0] for i in infos]
    if not ips:
        raise ProbeError(f"cannot resolve {host}: no addresses returned")
    bad = [ip for ip in ips if not _is_public_ip(ip)]
    if bad:
        raise ProbeError(f"endpoint {host} resolves to non-public address {bad[0]} (SSRF protection)")
    return ips


async def assert_public_url(url: str) -> None:
    await _public_ips(url)


class Prober:
    def __init__(self, *, allow_private: bool = False, transport: httpx.AsyncBaseTransport | None = None,
                 timeout: float = 10.0, max_bytes: int = 1_000_000, ssl_context: ssl.SSLContext | None = None):
        if ssl_context and (not ssl_context.check_hostname or ssl_context.verify_mode != ssl.CERT_REQUIRED):
            raise ValueError("TLS contexts must validate certificates and hostnames")
        self.allow_private = allow_private
        self.max_bytes = max_bytes
        self._nlip_tokens: dict[str, list[NLIPMessage]] = {}
        self._nlip_locks: dict[str, asyncio.Lock] = {}
        # Pinned IP origins must not reuse a TLS connection authenticated for a different hostname.
        limits = httpx.Limits(max_keepalive_connections=0) if not allow_private else httpx.Limits()
        self._client = httpx.AsyncClient(transport=transport, timeout=timeout, follow_redirects=False,
                                        trust_env=False, limits=limits, verify=ssl_context or True,
                                        headers={"User-Agent": USER_AGENT})

    async def aclose(self) -> None:
        await self._client.aclose()
        self._nlip_tokens.clear()
        self._nlip_locks.clear()

    # -- low level -----------------------------------------------------------
    async def _post(self, url: str, body: Any, headers: dict[str, str] | None = None) -> tuple[httpx.Response, bytes]:
        try:
            original = httpx.URL(url)
        except httpx.InvalidURL as e:
            raise ProbeError("endpoint URL is invalid") from e
        destination = original
        request_headers = httpx.Headers(headers or {})
        extensions: dict[str, Any] = {}
        if not self.allow_private:
            ips = await _public_ips(url)
            ip = min(ips, key=lambda value: ipaddress.ip_address(value).version)
            destination = original.copy_with(host=ip)
            request_headers["Host"] = original.netloc.decode("ascii")
            extensions["sni_hostname"] = original.raw_host.decode("ascii")
        try:
            async with self._client.stream("POST", destination, json=body, headers=request_headers,
                                           extensions=extensions) as resp:
                buf = bytearray()
                async for chunk in resp.aiter_bytes():
                    buf += chunk
                    if len(buf) > self.max_bytes:
                        raise ProbeError(f"response exceeds {self.max_bytes} bytes")
        except httpx.HTTPError as e:
            raise ProbeError(f"endpoint request failed: {e.__class__.__name__}") from e
        if resp.is_redirect:
            raise ProbeError(f"endpoint redirected ({resp.status_code}); redirects are not allowed")
        return resp, bytes(buf)

    @staticmethod
    def _json(raw: bytes, what: str) -> Any:
        try:
            return decode_json(raw)
        except ValueError as e:
            raise ProbeError(f"{what}: response is not JSON") from e

    # -- NLIP ------------------------------------------------------------------
    async def _nlip(self, url: str, msg: NLIPMessage) -> NLIPMessage:
        async with self._nlip_locks.setdefault(url, asyncio.Lock()):
            return await self._nlip_exchange(url, msg)

    async def _nlip_exchange(self, url: str, msg: NLIPMessage) -> NLIPMessage:
        msg = msg.model_copy(deep=True)
        msg.submessages.extend(self._nlip_tokens.pop(url, []))
        resp, raw = await self._post(url, msg.to_wire())
        if resp.status_code >= 400:
            raise ProbeError(f"NLIP endpoint returned HTTP {resp.status_code}")
        try:
            reply = NLIPMessage.model_validate(self._json(raw, "NLIP"))
        except ValueError as e:
            raise ProbeError("invalid NLIP response: envelope validation failed") from e
        self._nlip_tokens[url] = [p.model_copy(deep=True) for p in reply.parts() if p.kind == "token"]
        if reply.is_error():
            raise ProbeError("NLIP endpoint returned a control error response")
        if reply.kind in ("redirect", "redirect response"):
            raise ProbeError("NLIP redirects are not supported")
        return reply

    # -- MCP Streamable HTTP ------------------------------------------------------
    async def _mcp_rpc(self, url: str, method: str, params: dict, rid: int, session: str | None) -> tuple[Any, str | None]:
        headers = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": MCP_PROTOCOL_VERSION}
        if session:
            headers["Mcp-Session-Id"] = session
        body: dict[str, Any] = {"jsonrpc": "2.0", "method": method, "params": params}
        if rid:
            body["id"] = rid
        resp, raw = await self._post(url, body, headers)
        session = resp.headers.get("mcp-session-id", session)
        if resp.status_code >= 400:
            raise ProbeError(f"MCP {method} returned HTTP {resp.status_code}")
        if session is not None and (not session or any(not 0x21 <= ord(char) <= 0x7E for char in session)):
            raise ProbeError(f"MCP {method}: invalid session header")
        if not rid:
            return None, session
        if "text/event-stream" in resp.headers.get("content-type", ""):
            msgs = []
            try:
                lines = raw.decode("utf-8").splitlines()
            except UnicodeDecodeError as e:
                raise ProbeError(f"MCP {method}: invalid SSE encoding") from e
            event_data: list[str] = []
            for line in [*lines, ""]:
                if not line:
                    if event_data:
                        msgs.append(self._json("\n".join(event_data).encode(), f"MCP {method} SSE"))
                        event_data.clear()
                elif line.startswith("data:"):
                    value = line[5:]
                    event_data.append(value[1:] if value.startswith(" ") else value)
        else:
            data = self._json(raw, f"MCP {method}")
            msgs = data if isinstance(data, list) else [data]
        for m in msgs:
            if isinstance(m, dict) and type(m.get("id")) is int and m["id"] == rid:
                if m.get("jsonrpc") != "2.0" or ("error" in m) == ("result" in m):
                    raise ProbeError(f"MCP {method}: invalid JSON-RPC response")
                if "error" in m:
                    error = m["error"]
                    code = error.get("code") if isinstance(error, dict) else None
                    suffix = f" (code {code})" if type(code) is int else ""
                    # Endpoint error text is untrusted and must not reach a model unscreened.
                    raise ProbeError(f"MCP {method} returned a JSON-RPC error{suffix}")
                if not isinstance(m["result"], dict):
                    raise ProbeError(f"MCP {method}: result must be an object")
                return m["result"], session
        raise ProbeError(f"MCP {method}: no response with id {rid}")

    async def _mcp_open(self, url: str) -> str | None:
        result, session = await self._mcp_rpc(url, "initialize", {
            "protocolVersion": MCP_PROTOCOL_VERSION, "capabilities": {},
            "clientInfo": {"name": "nlip-safe-registry-monitor", "version": __version__}}, 1, None)
        if result.get("protocolVersion") != MCP_PROTOCOL_VERSION:
            raise ProbeError("MCP initialize: unsupported negotiated protocol version")
        await self._mcp_rpc(url, "notifications/initialized", {}, 0, session)
        return session

    # -- public ------------------------------------------------------------------
    async def describe(self, m: ToolManifest) -> dict[str, Any]:
        """Fetch the tool definition the endpoint is *currently* serving to models."""
        if m.transport == "nlip":
            reply = await self._nlip(m.endpoint, text_message("describe", control=True))
            defn = reply.first_structured()
            if not defn:
                raise ProbeError("NLIP describe reply has no structured tool definition")
            return defn
        session = await self._mcp_open(m.endpoint)
        cursor, rid = None, 2
        for _ in range(20):  # follow pagination, bounded
            result, session = await self._mcp_rpc(m.endpoint, "tools/list",
                                                  {"cursor": cursor} if cursor else {}, rid, session)
            tools = result.get("tools")
            if not isinstance(tools, list) or any(not isinstance(tool, dict) for tool in tools):
                raise ProbeError("MCP tools/list: tools must be an array of tool objects")
            for tool in tools:
                if tool.get("name") == m.name:
                    return tool
            cursor = result.get("nextCursor")
            if cursor is not None and not isinstance(cursor, str):
                raise ProbeError("MCP tools/list: nextCursor must be a string")
            rid += 1
            if not cursor:
                break
        raise ProbeError(f"MCP server does not list a tool named {m.name!r}")

    async def invoke(self, m: ToolManifest, arguments: dict[str, Any]) -> Any:
        """Call the tool and return its raw output (NLIP message dict or MCP CallToolResult)."""
        if m.transport == "nlip":
            msg = NLIPMessage(format="text", subformat="English", content=f"call {m.name}",
                              submessages=[NLIPSubMessage(format="structured", subformat="JSON",
                                                          label="arguments", content=arguments)])
            reply = await self._nlip(m.endpoint, msg)
            return reply.to_wire()
        session = await self._mcp_open(m.endpoint)
        result, _ = await self._mcp_rpc(m.endpoint, "tools/call", {"name": m.name, "arguments": arguments}, 2, session)
        return result


def structured_output(m: ToolManifest, raw: Any) -> Any:
    """Extract the structured result (for outputSchema validation), if any."""
    if not isinstance(raw, dict):
        return MISSING_OUTPUT
    if m.transport == "mcp":
        return raw.get("structuredContent", MISSING_OUTPUT)
    try:
        part = NLIPMessage.model_validate(raw).first_json_part()
        return part.structured_value() if part is not None else MISSING_OUTPUT
    except ValueError:
        return MISSING_OUTPUT


def output_for_scan(m: ToolManifest, raw: Any) -> Any:
    if m.transport == "nlip":
        return NLIPMessage.model_validate(raw).scan_payload()
    return raw
