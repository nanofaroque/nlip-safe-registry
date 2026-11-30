# NLIP Safe Tool Registry: Architecture

This document describes the current implementation. It distinguishes supported behavior from
future capabilities; it is not a claim that every registered tool or agent is safe.

## 1. What the product does

The product is a capability registry and an inspection gateway for AI applications. Publishers
register tools, the registry checks their definitions and sample responses, and consuming agents
discover and invoke verified capabilities through the registry.

Its principal concern is **cross-prompt injection attacks (XPIA)**: instructions hidden in
third-party descriptions or results that attempt to redirect an AI agent, override its instructions,
or cause it to disclose information.

The registry provides three checks at different points in a capability's lifetime:

1. **At publication:** inspect the manifest, compare it with the live definition, and replay examples.
2. **During monitoring:** repeat those checks to detect changed definitions or newly malicious results.
3. **At invocation:** inspect the actual response before returning it to the consuming application.

The registry stores metadata and scan findings. **It does not store, deploy, or sandbox tool code.**
The publisher runs the implementation at an external endpoint.

### Tools and agents use the same capability model

A capability can be implemented by a function, an API wrapper, an LLM, or a multi-step agent.
For example, a document-processing agent could publish separate capabilities named
`summarize_document` and `extract_invoice_fields`, each with its own input and output contract.

There is no separate agent registration type or agent orchestration engine. An `agent` tag is
descriptive metadata, not a different execution or authorization model.

## 2. System overview

```mermaid
flowchart LR
    Publisher["Publisher / dashboard"]
    Consumer["AI application"]
    Proxy["MCP stdio proxy"]
    Endpoint["Publisher-operated tool or agent"]
    Azure["Optional Azure Prompt Shields"]

    subgraph RegistryService["Registry service"]
        API["FastAPI: REST + /nlip"]
        Logic["Registry business logic"]
        Detector["Local XPIA detectors"]
        Prober["NLIP / MCP HTTP prober"]
        Monitor["Scheduled monitor"]
        DB[("SQLite: publishers, tools, scans")]

        API --> Logic
        Logic --> Detector
        Logic --> Prober
        Logic --> DB
        Monitor --> Logic
    end

    Publisher -->|"Register / inspect / review"| API
    Consumer -->|"NLIP or REST"| API
    Consumer -->|"MCP"| Proxy
    Proxy -->|"REST gateway"| API
    Prober <-->|"Describe / invoke"| Endpoint
    Detector -.->|"Opt-in document analysis"| Azure
```

The web dashboard is served by the same FastAPI application. In the current Compose deployment,
the API, monitor, and SQLite database live in one registry container. Tool endpoints remain outside
that container.

## 3. Components and responsibilities

| Component | Responsibility | Implementation |
|---|---|---|
| HTTP application | REST endpoints, NLIP dispatch, authentication checks, dashboard, health and activity APIs | [app.py](src/safereg/app.py) |
| Registry | Publishing, discovery, state transitions, review decisions, and safe invocation | [service.py](src/safereg/service.py) |
| Manifest and reports | Capability contracts, JSON Schema validation, findings, verdicts, and statuses | [models.py](src/safereg/models.py) |
| NLIP envelope | Recursive messages, control flags, JSON encoding/decoding, and token acknowledgements | [nlip.py](src/safereg/nlip.py) |
| Endpoint prober | Bounded outbound HTTP requests; NLIP and MCP protocol exchanges | [prober.py](src/safereg/prober.py) |
| Detection pipeline | Local pattern and intent checks, plus optional external ML analysis | [xpia.py](src/safereg/xpia.py), [intent.py](src/safereg/intent.py), [prompt_shields.py](src/safereg/prompt_shields.py) |
| Monitor | One-shot or repeated re-verification with bounded concurrency | [monitor.py](src/safereg/monitor.py) |
| SQLite store | Publisher ownership, current manifests, tool state, and scan history | [db.py](src/safereg/db.py) |
| MCP client adapter | Exposes verified tools over stdio and routes calls through the registry | [mcp_proxy.py](src/safereg/mcp_proxy.py) |
| Browser UI | Overview, tool inventory, registration, and Attack Lab | [ui.py](src/safereg/ui.py) |

HTTP and NLIP handlers share the same business logic. There is no separate registry or safety
policy for each interface.

## 4. Capability contract and registration

A manifest contains an MCP-compatible definition plus routing and verification metadata:

| Field | Purpose |
|---|---|
| `name`, `title`, `description` | Identify the capability and describe it to clients |
| `inputSchema` | JSON Schema for invocation arguments; inputs must describe an object |
| `outputSchema` | Optional JSON Schema for structured results |
| `endpoint`, `transport` | Where the publisher runs it; transport is `nlip` or `mcp` |
| `version`, `tags`, `annotations` | Publisher-declared version and descriptive metadata |
| `examples` | Sample inputs executed during publication and monitoring |

Definitions are not executable instructions for the registry. The endpoint determines what the
tool actually does.

### Publication flow

1. The publisher creates an identity through `POST /api/publishers` and receives a token once.
2. The publisher submits a manifest through `POST /api/tools` or the NLIP `publish` action.
3. The registry validates the manifest and checks ownership of the name.
4. It scans model-visible metadata, schemas, tags, and examples, and checks for confusable names
   belonging to other publishers.
5. Unless the static scan is already malicious, it retrieves the live definition and compares
   its fingerprint with the submitted definition.
6. It executes any declared examples, scans their outputs, and validates declared output schemas.
7. It stores the manifest, status, risk score, reason, and publication scan.

The fingerprint is a SHA-256 hash of the normalized definition fields: name, title, description,
input schema, output schema, and annotations. It detects definition drift; it is **not** a hash
of executable code, a publisher signature, or proof of the endpoint's behavior.

Republishing replaces the current manifest under the same name and clears previously accepted
findings. Only the original publisher can update that name. The database does not retain separate
manifest versions, although scan history is retained while the database exists.

**Examples are real calls, not simulated tests.** Publishers should supply safe, idempotent samples.
An annotation such as `readOnlyHint` is not an enforced sandbox or permission boundary.

## 5. Discovery and invocation

### Discovery

Default REST discovery, NLIP search, and the MCP proxy expose only `verified` tools. Search is
case-insensitive keyword matching over names, titles, descriptions, and tags, not semantic retrieval.

Inspection is broader: `GET /api/tools?all=true` and direct tool lookup can expose non-verified
records. The dashboard can show these records for troubleshooting. This does not make them invocable.
The current inventory is not a private, per-publisher catalog.

### Invocation flow

1. The consumer requests a capability by name and supplies an argument object.
2. The registry loads its stored manifest and refuses the call unless its status is `verified`.
3. Arguments are validated against `inputSchema`.
4. The prober calls the publisher's endpoint.
5. NLIP structured JSON is decoded before scanning, including escaped text and nested messages.
6. The response is scanned and, when declared, validated against `outputSchema`.
7. A malicious verdict blocks the response, records a scan, and quarantines the capability.
   The consumer receives `blocked: true` with no tool output.
8. Otherwise, the consumer receives the result and safety report. Suspicious or low-severity
   findings may be returned as warnings; they do not automatically block that invocation.

The gateway does not re-fetch the definition on every invocation. Publication and monitoring perform
definition-integrity checks; invocation inspects the actual result.

Malformed remote envelopes and protocol failures raise explicit probe errors. Remote NLIP control-error
text and MCP JSON-RPC error messages are not echoed into model-facing errors; their untrusted contents
would otherwise bypass output screening. MCP error codes are retained when they are integers.

The MCP proxy returns stored, verified definitions rather than fetching definitions directly from
the tool. It wraps text in explicit untrusted-data delimiters and maps blocked calls to MCP errors.
Clients should reconnect the proxy to refresh a changed capability list.

**The gateway checks results after execution.** It cannot undo side effects performed by the tool,
inspect an agent's internal steps, or stop an application from bypassing it and calling endpoints directly.

## 6. Safety decisions and lifecycle

Detection combines local attack-pattern rules and linguistic intent heuristics. Azure AI Prompt
Shields is an optional additional ML layer, not a prerequisite for local operation.

Findings have a severity and a location. The risk score is a capped weighted sum from 0 to 100;
the verdict is determined by the most severe finding: high/critical becomes `malicious`, medium
becomes `suspicious`, and lower severities remain `safe`. A verified tool can therefore have
low-severity findings; verified does not mean a zero risk score.

| Status | Meaning | Default discovery / invocation |
|---|---|---|
| `verified` | Currently satisfies the verification policy | Allowed |
| `under_review` | Medium-risk findings require review | Excluded / refused |
| `rejected` | Publication produced a malicious verdict | Excluded / refused |
| `quarantined` | Monitoring or invocation produced a malicious verdict | Excluded / refused |
| `unreachable` | An endpoint check failed | Excluded / refused |

An administrator can approve an `under_review` record. Accepted findings are tracked by rule and
location; high and critical findings cannot be waived. Rejected and quarantined states are sticky
across monitoring: clearing them requires a fresh publication that passes verification.

The monitor re-scans stored metadata using current detectors, re-fetches live definitions, and
replays examples. Repeated sweeps skip rejected tools. A clean reachable tool can recover from
an unreachable state; newly discovered medium-risk findings can move it into review.

Monitoring does not observe every possible input or every internal action of an agent. The invocation
gateway reduces the gap between scheduled checks by inspecting each response routed through it.

## 7. Protocols and authentication

### NLIP

The primary endpoint is `POST /nlip`. Supported registry actions are `search`, `get`, `scan`,
`publish`, and `invoke`; plain text supports discovery. Control requests such as `describe` and
`capabilities` explain the supported operations and policy.

Structured JSON rejects nonstandard NaN/Infinity constants before serialization. Upstream MCP probing
supports version `2025-06-18`, validates response objects and pagination, checks initialization
notification HTTP failures, and joins multiline SSE `data:` fields within each event.

The envelope follows sections 7.1-7.2 of the
[November 20, 2024 NLIP draft](https://github.com/ctn/nlip-documents/blob/main/NLIP_Specification.pdf):
boolean `control`, recursive submessages, case-insensitive keywords, and JSON-encoded strings for
`structured/json` content. Legacy control fields and embedded JSON objects remain accepted as input.

Opaque token messages are acknowledged to their issuing peer. The prober keeps token state per endpoint
and serializes exchanges to that endpoint so concurrent calls do not lose acknowledgements.
These tokens do not themselves grant publisher permissions.

This is a text/JSON registry profile, not a complete general-purpose NLIP chat runtime. Federated
redirects, URI downloads, large-data upload endpoints, general LLM dialogue, and negotiated
conversation state are not implemented. Unsupported requests are explicitly refused. Because the
draft leaves error details unfinished, the registry uses text control responses with a JSON error payload.

### MCP

Publisher endpoints can use MCP Streamable HTTP. The prober initializes a session, lists tools to
find the matching definition, and invokes it with `tools/call`. JSON and SSE responses are supported.
Consumers that speak MCP instead of NLIP can use the separate stdio proxy.

### Access controls

Publisher tokens are random bearer credentials; SQLite stores their SHA-256 hashes rather than
the raw values. Publisher authentication protects publication, update ownership, and deletion.
Admin operations require the separately configured `SAFEREG_ADMIN_TOKEN`; without it, admin access
is unavailable.

Discovery and invocation are currently public. Publisher authentication is not an end-user
permission system for invoking individual capabilities. The prober also has no per-tool credential
configuration for private upstream APIs. An authenticated downstream API can be wrapped by a
publisher-operated endpoint, with its credentials kept outside the registry manifest.

## 8. Storage and deployment

| SQLite table | Stored data |
|---|---|
| `publishers` | Identity, optional contact, token hash, creation time |
| `tools` | Current JSON manifest, owner, definition hash, status, risk, timestamps, and accepted findings |
| `scans` | Tool name, scan source, verdict, risk, findings, and timestamp |

SQLite uses WAL mode for file-backed databases. Store operations are protected by a process-local
lock. The registry does not keep a complete invocation log: publication and monitor reports are
recorded, while gateway scans are recorded when there are findings. Findings can include excerpts
of scanned content, so the database and public scan APIs should not be treated as a secret vault.

### Current container lifecycle

[Docker Compose](docker-compose.yml) starts one registry service. The image runs as a non-root user
and uses `/data/safereg.db`. `/data` is mounted as temporary `tmpfs`, not a persistent volume.

**Every container start or restart begins with an empty database.** Publishers, tools, accepted
review decisions, and scan history disappear when the container stops. Publishers must register again
after a restart. The current deployment intentionally prioritizes a fresh demonstration environment
over durable catalog storage.

Compose enables the in-process monitor with `SAFEREG_MONITOR_INTERVAL=900`. It runs an initial sweep,
then repeats after each interval. Standalone server runs default to monitoring disabled; local
SQLite files persist unless the caller chooses a temporary database.

Alternative scheduling options are `safereg monitor --once`, a repeated CLI monitor sharing the
same database, or the [GitHub Actions sweep](.github/workflows/xpia-monitor.yml) that calls the
deployed admin API. These are alternatives; a separate container with its own temporary database
would not monitor the registry's catalog.

## 9. Trust boundaries and operational limits

The publisher endpoint and its content are untrusted. Outbound requests reject non-public network
addresses by default, do not follow HTTP redirects, and use a 1,000,000-byte response limit and
configurable timeouts. `SAFEREG_ALLOW_PRIVATE_ENDPOINTS=true` bypasses the address restriction
for development and testing only.

Guarded requests connect to a checked IP, preserving the original HTTP Host and HTTPS certificate
identity instead of resolving the hostname again. Connection reuse is disabled for pinned-IP origins
to avoid sharing TLS authentication across hostnames; environment proxies are ignored. Custom
transports are trusted configuration. Local demos use plain HTTP with the development opt-in.
Public deployments still need suitable transport termination, egress controls and request/rate
limits; the application currently has no built-in rate limiting.

When Prompt Shields is configured, scanned text is sent to the configured Azure service. This changes
the data-processing boundary and should be evaluated before scanning sensitive content. If that service
is unavailable, its layer fails open with a logged warning; local detectors still run.

The system can produce false positives and false negatives. "Passed screening" means the current
checks did not produce a blocking verdict, not that the content, endpoint, or agent is trustworthy.
It does not provide malware analysis, correctness verification, business-action authorization,
or a cryptographic attestation of tool code.

SQLite and process-local state fit a single-node deployment. Durable storage, multi-replica
coordination, private catalogs, per-capability permissions, and full agent lifecycle management
would require additional design beyond the current product.

## 10. Further reading

- [README](README.md): setup, API reference, configuration, and protocol compatibility.
- [Walkthrough](WALKTHROUGH.md): build, register, and invoke a capability.
- [Benchmarks](BENCHMARKS.md): measured detector performance and limitations.
- [NLIP interoperability tests](tests/test_nlip.py): envelope, token, error, and safety regressions.
- [Registry tests](tests/test_registry.py): publication, review, monitoring, and gateway behavior.
