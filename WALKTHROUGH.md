# Walkthrough: register a tool over NLIP, then use it from an AI agent

This guide takes one tool from source code to an AI agent calling it:

```
 1. your tool server ──▶ 2. registry (publish over NLIP) ──▶ 3. AI agent
    (NLIP endpoint)         scans it, marks it verified          • any MCP client, via `safereg mcp-proxy`
                                                                 • or a native NLIP agent, via POST /nlip
```

The agent never calls your tool directly. Every call goes through the registry's gateway, which screens
the output for prompt injection before a model sees it.

Files used here:

| File | What it is |
|---|---|
| `examples/my_tool.py` | Template NLIP tool server (`word_count`). Copy it to build your own tool. |
| `examples/manifests/word_count.json` | The manifest you publish for it. |
| `examples/nlip_client.py` | Small CLI that talks to the registry over NLIP: `signup`, `publish`, `search`, `invoke`. |

Setup (once): `python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"`

---

## Step 1: Run your tool server

```bash
.venv/bin/python -m uvicorn examples.my_tool:app --port 9010
```

An NLIP tool endpoint handles two kinds of POSTed NLIP message:

**describe**: the registry asks what the tool is. Reply with your MCP tool definition in a structured part.
```json
{"control": true, "format": "text", "subformat": "English", "content": "describe"}
```

**call**: the registry passes arguments in a structured part. Reply with the result.
```json
{"format": "text", "subformat": "English", "content": "call word_count",
 "submessages": [{"format": "structured", "subformat": "JSON", "label": "arguments",
                  "content": "{\"text\":\"hello world\"}"}]}
```

Try it directly:
```bash
curl -s -X POST localhost:9010/nlip -H 'content-type: application/json' \
  -d '{"control":true,"format":"text","subformat":"English","content":"describe"}'
```

> Already have an MCP server? Skip this step. Set `"transport": "mcp"` and point `endpoint` at your MCP
> Streamable HTTP URL. The registry speaks MCP to it (`initialize` → `tools/list` → `tools/call`).

## Step 2: Start the registry

In a second terminal:
```bash
export SAFEREG_ALLOW_PRIVATE_ENDPOINTS=true   # dev only: lets the registry reach a localhost tool
.venv/bin/safereg serve --port 8080           # dashboard at http://127.0.0.1:8080/
```

`SAFEREG_ALLOW_PRIVATE_ENDPOINTS` turns off the SSRF guard. In production, tools must be on public URLs and
this stays off.

## Step 3: Register the tool over NLIP

**From the dashboard:** open http://127.0.0.1:8080/ and go to the **Register tool** tab.
1. Enter a publisher name and click **Get a token**. Copy the token; it is shown once.
2. Click **Load example** (or paste or upload your own manifest).
3. Click **Check** for a dry-run scan, then **Publish**. The result (`verified`, `under_review` or
   `rejected`) appears with any findings.

The tab sends the same NLIP `scan` and `publish` messages described below.

**From the command line**, in a third terminal:

```bash
# 1. Get a publisher token. It is shown once, so keep it.
export SAFEREG_TOKEN=$(.venv/bin/python examples/nlip_client.py signup my-team)

# 2. Publish the manifest over NLIP
.venv/bin/python examples/nlip_client.py publish examples/manifests/word_count.json
# -> Tool word_count is verified.
```

What `publish` sends is an ordinary NLIP message to `POST /nlip`, with the action and manifest in a
structured part and the token in the `Authorization` header:
```json
{"format": "text", "subformat": "English", "content": "publish",
 "submessages": [{"format": "structured", "subformat": "JSON",
                  "content": "{\"action\":\"publish\",\"manifest\":{...contents of word_count.json...}}"}]}
```

`structured/json` content is a **JSON-encoded string**, not an embedded object. The CLI handles
this encoding and response decoding for you. The registry accepts the previous object form for
compatibility, but emits the string form required by the linked NLIP draft.

When you publish, the registry:
1. scans every model-visible string in the manifest for prompt injection,
2. sends `describe` to your endpoint and flags the tool if the live definition differs from the manifest,
3. runs your `examples` and checks the output against `outputSchema`.

The result is `verified` (agents can see and call it), `under_review`, or `rejected`. The reply lists the
findings. To check a manifest without publishing, run `safereg scan examples/manifests/word_count.json`.

**Changing the tool later:** edit the manifest (bump `version`) and publish again with the same token. Only
the publisher that first registered a name can update it.

The REST equivalent is `POST /api/tools` with the manifest as the body; both run the same checks.

## Step 4: Use the tool from an AI agent

### Option A: any MCP client (Claude Code, Claude Desktop, VS Code, ...)

`safereg mcp-proxy` is a stdio MCP server. To the agent, the whole registry looks like one MCP server whose
tools are the **verified** tools. Calls go through the gateway, and results are marked as untrusted data.

**Claude Code:**
```bash
claude mcp add safe-tools -- "$PWD/.venv/bin/safereg" mcp-proxy --registry http://127.0.0.1:8080
```
Start `claude` and ask: *"Use word_count to count the words in 'the quick brown fox'."*
Run `/mcp` in Claude Code to check the server is connected and see its tools.

**Claude Desktop** (`claude_desktop_config.json`):
```json
{"mcpServers": {"safe-tools": {
  "command": "/absolute/path/to/nlip-safe-registry/.venv/bin/safereg",
  "args": ["mcp-proxy", "--registry", "http://127.0.0.1:8080"]}}}
```

**VS Code** (`.vscode/mcp.json`):
```json
{"servers": {"safe-tools": {"type": "stdio",
  "command": "${workspaceFolder}/.venv/bin/safereg",
  "args": ["mcp-proxy", "--registry", "http://127.0.0.1:8080"]}}}
```

Notes:
- Use the **absolute path** to `safereg` (or install it on your `PATH`). MCP clients don't activate your venv.
- `--query weather` exposes only tools that match a search, so the agent sees a small, relevant tool list.
- The tool list is read when the client connects. Restart or reconnect the MCP server to pick up newly
  published tools.

Test the proxy without an MCP client by piping JSON-RPC into it:
```bash
printf '%s\n' \
 '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}' \
 '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
 '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"word_count","arguments":{"text":"one two three"}}}' \
| .venv/bin/safereg mcp-proxy --registry http://127.0.0.1:8080
```

### Option B: an agent that speaks NLIP

An NLIP-native agent talks to `POST /nlip` directly:

```bash
.venv/bin/python examples/nlip_client.py search "count words"
.venv/bin/python examples/nlip_client.py invoke word_count '{"text": "hello safe registry"}'
```

Or with raw NLIP messages:
```bash
# Search: plain text is treated as a search query
curl -s -X POST localhost:8080/nlip -H 'content-type: application/json' \
  -d '{"format":"text","subformat":"English","content":"count words"}'

# Invoke through the gateway
curl -s -X POST localhost:8080/nlip -H 'content-type: application/json' -d '{
  "format":"text","subformat":"English","content":"invoke",
  "submessages":[{"format":"structured","subformat":"JSON",
                  "content":"{\"action\":\"invoke\",\"name\":\"word_count\",\"arguments\":{\"text\":\"hello world\"}}"}]}'
```

The `invoke` reply has `blocked: false` and the tool's `output`, or `blocked: true` if the output contained an
injection. In that case the output is withheld and the tool is quarantined.

To build your own NLIP agent, give the model one tool per verified tool (from `search`) and send each tool
call as an `invoke` message. `examples/agent_demo.py` is a complete example with Claude.

## Step 5: Keep it monitored

```bash
.venv/bin/safereg monitor --once        # one sweep; use --interval 900 to repeat every 15 min
```

Each sweep re-fetches every tool's live definition, replays its examples, and quarantines tools that changed
or started returning injected content. To see this happen, run `./examples/demo.sh`, where a tool goes rogue
after it was approved.

## Troubleshooting

| Symptom | Cause |
|---|---|
| `resolves to non-public address ... (SSRF protection)` on publish | Set `SAFEREG_ALLOW_PRIVATE_ENDPOINTS=true` (dev only) before starting the registry. |
| `Live tool definition differs from the published manifest` | Your server's `describe` reply differs from the manifest. Keep them identical. |
| `tool name '...' is owned by another publisher` | Someone else registered that name, or you're using a new token. Use the original token or another name. |
| `address already in use` on 8080 | Another registry (for example from `KEEP=1 ./examples/demo.sh`) is still running. Stop it, or use `--port`. |
| Tool missing from the MCP client | It isn't `verified` (check the dashboard), or the client connected before you published. Reconnect. |
