# NLIP Safe Tool Registry: pitch and demo guide

## One line

**Publication checks, scheduled re-verification and runtime output screening for third-party
NLIP/MCP capabilities, with shared lifecycle decisions and an MCP integration path.**

## The problem

Tool descriptions and results enter an agent's context as third-party data. A compromised
endpoint can change after approval or return instructions intended to divert the agent.
Discovery alone does not establish trust in subsequent responses.

## What this prototype demonstrates

| Mechanism | Demonstrated behavior |
|---|---|
| Publication gate | Scans metadata and schemas; compares submitted and live definitions |
| Scheduled monitor | Re-fetches definitions, detects drift and replays declared examples |
| Runtime gateway | Validates arguments, executes, scans output and blocks high/critical findings |
| Shared quarantine | Excludes a flagged capability from subsequent discovery and invocation |
| MCP proxy | Adapts verified definitions and wraps successful text results as untrusted data |
| NLIP profile | Recursive envelopes, encoded JSON and token acknowledgements for registry actions |

Local detection combines known-pattern rules and linguistic heuristics. Azure Prompt Shields
is opt-in and excluded from the reported local results. These mechanisms reduce risk; they
do not guarantee that novel attacks, side effects or direct endpoint calls are contained.

## Evidence, not promises

The reproduced 1,239-sample regression detects 462/600 BIPIA attack samples (77.0%) and
blocks 372/600 (62.0%). Across both attack datasets, detection is 483/660 (73.2%) and
blocking is 393/660 (59.5%); one of 579 benign samples is blocked.

The inputs include repeated attack families and some inspected test contexts. The historical
blind-benign set is now a regression fixture. Approximately 0.7 ms measures the local scanner,
not end-to-end agent latency. See [BENCHMARKS.md](BENCHMARKS.md) for provenance and the
experiments still needed for a paper.

## Three-minute demonstration

```bash
pip install -e ".[dev]"
KEEP=1 ./examples/demo.sh
```

Use the **temporary dashboard URL printed by the demo**, not a fixed port. The demo publishes
three clean fixture tools and rejects poisoned metadata, invokes tools over real HTTP, changes
the news endpoint after approval, withholds its malicious output, detects live definition drift,
and verifies sticky quarantine. Existing registries and databases are untouched.

In another terminal:

```bash
python examples/agent_demo.py
```

Explain the red/green comparison accurately: a **deliberately vulnerable simulated agent**
copies a **fabricated key** to an **in-memory email outbox** without the gateway; the same
fixture attack is blocked through it. No actual email or default cloud call occurs.
The optional real-model path requires explicit `--agent claude --model <model-id>` and may
resist the attack even without the gateway. It is not part of the reported evaluation.

Show the dashboard's lifecycle events and Attack Lab, then the benchmark provenance and
known misses. Invite an adversarial input without promising every attack will be detected.
Close with: **"Approval is a moment. Re-verification and screened invocation make trust
decisions observable and revisable."**

## Questions to answer honestly

| Question | Answer |
|---|---|
| Can it be bypassed? | Yes: novel phrasing can evade detection, and direct calls bypass the gateway. Report misses rather than claiming perfect safety. |
| Is it novel? | The prototype integrates these mechanisms. A publication needs version-pinned, cited related work and comparable baselines; no blanket competitor claim is made here. |
| Does it stop side effects? | No. Screening occurs after execution. Capability permissions and sandboxing remain harness/deployment responsibilities. |
| Does it scale? | SQLite and bounded monitor concurrency suit a single-node prototype. Multi-node consistency and workload throughput have not been established. |
| Is the demo a real model evaluation? | No. The default agent is simulated, weather/news are fixtures, and emails are never sent. |
| Is this full NLIP conformance? | It implements the documented text/JSON registry profile of the November 2024 draft, not full federation, conversation or media workflows. |
