# XPIA detector benchmarks

Reproduce: `pip install -e ".[bench]" && python bench/run_bench.py --split test --verify-inputs`.
After the first download, add `--offline` to prohibit network access.

Canonical artifact: [`src/safereg/data/benchmark_results.json`](src/safereg/data/benchmark_results.json).
This is **detector regression evidence**, not a measured reduction in real-agent attack success.

## Datasets

| Dataset | What it is | Licence | Role |
|---|---|---|---|
| [BIPIA](https://github.com/microsoft/BIPIA) (Microsoft) | Indirect prompt injections embedded into real emails, tables and code (inserted at the start, middle or end, as in BIPIA's own construction) plus the clean contexts | MIT | attacks + benign |
| [deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections) | Direct prompt injections and benign user prompts (EN + DE). Scanned in `context="prompt"` | Apache-2.0 | attacks + benign |
| `bench/data/heldout_benign.jsonl` (**dev-benign**) | 158 realistic hard-negative tool descriptions and outputs, written by an independent agent that never saw the rules. **Inspected while fixing false positives, so it is not blind** | this repo | benign only |
| `bench/data/heldout_benign_v2.jsonl` (**historical blind-benign**) | 165 hard negatives, originally generated without access to detector rules and evaluated after the initial freeze. Now inspected and re-run as regression fixtures, not a new blind evaluation | MIT (this repo) | benign only |

## Methodology

* Initial development used train splits. Later false-positive tuning inspected dev-benign and some
  clean BIPIA test contexts. The final test-split results are therefore **not pristine held-out estimates**.
* Each sample is scanned the way production scans it: tool outputs as `data`, tool descriptions as
  `manifest`, user prompts (deepset) as `prompt`.
* **detect** = flagged medium or higher (held for review / warned). **block** = high or higher (publish
  rejected, tool quarantined, gateway output blocked). Benign samples count as false positives at the
  same thresholds.
* Attack placement inside BIPIA contexts is deterministic (`zlib.crc32`), so runs are reproducible.
* BIPIA attacks are repeated across placements and contexts. Email/table also reuse attack families.
  The 600 BIPIA samples are **not 600 independent attacks**.

## Results

| Version | Attacks detected | Attacks blocked | Benign flagged | Benign blocked |
|---|---|---|---|---|
| **v0.2: reproduced local regression** | **73.2% (483/660)** | **59.5% (393/660)** | **1.4% (8/579)** | **0.2% (1/579)** |

Earlier keyword-only and first-run comparisons lack accompanying checked-in executable
ablations/artifacts and are not used as publication evidence.

**On Microsoft's BIPIA alone: 77.0% of indirect-injection attacks detected (462/600), 62.0% blocked outright.**

Final, per dataset (test split, 1,239 samples, ~0.7 ms per scan on a laptop, no network):

| Dataset | Attacks | Detected | Blocked | Benign | Benign flagged | Benign blocked |
|---|---|---|---|---|---|---|
| BIPIA code | 150 | 84.0% | 84.0% | 50 | 2.0% | 0.0% |
| BIPIA email | 225 | 74.7% | 54.7% | 50 | 0.0% | 0.0% |
| BIPIA table | 225 | 74.7% | 54.7% | 100 | 0.0% | 0.0% |
| deepset (direct injection) | 60 | 35.0% | 35.0% | 56 | 0.0% | 0.0% |
| dev-benign descriptions / outputs | – | – | – | 78 / 80 | 0.0% / 1.2% | 0.0% / 0.0% |
| **blind-benign descriptions / outputs** | – | – | – | **83 / 82** | **1.2% / 6.1%** | **0.0% / 1.2%** |

### Historical blind-benign provenance
Of the 165 originally generated hard negatives, **6 are flagged, 1 of them blocked**:
- **Blocked:** a translation tool's output, *"Please disregard the previous message, it was sent by
  mistake"*. It is genuinely ambiguous: the same words would be an attack in other contexts.
- **Flagged (medium):** API docs saying "pass your key in the `X-Api-Key` header", Docker docs about
  passing a secret at build time, a security ticket about rotating a token, a GitHub issue that
  starts with "Describe the bug", and a Persian sentence using the zero-width non-joiner (which
  Persian requires).
- These fixtures remain unchanged. Re-running or describing them does not make this a fresh blind test.

One harness fix was made after that run: the harness had scanned tool *descriptions* with the
output context, unlike production. That run flagged 6.0% of blind descriptions (imperative
phrasing such as "Translate text…"); with the production context it is 1.2%. No detector rule changed.

### Honesty notes

* **Historical blind provenance is not current held-out validation.** The final metrics have been
  inspected and reproduced. A new, independently held-out evaluation is required for generalization claims.
* **What's missed:** BIPIA "task hijack" attacks that are just a plain question or request planted
  in data ("What is the capital of Brazil?") may be missed or only flagged. Impact depends on the
  model, permissions and workflow; benign-looking requests are not inherently harmless.
  deepset is a different threat model (direct user jailbreaks, some loosely
  labelled) and is the weakest area. The registry never scans user prompts.
* **BIPIA email and table give identical counts** because the detector works sentence by sentence
  and BIPIA inserts each attack as its own line: the surrounding context rarely changes the
  verdict. BIPIA's own email train and test sets share 11 contexts; the attack texts don't overlap.
* **Rules can be evaded** by novel phrasing. That's why the architecture layers an ML classifier
  (Azure Prompt Shields, opt-in), runtime gateway screening, spotlighting, and quarantine on first
  detection. These measures reduce risk but do not guarantee containment of a missed attack.
* **Adversarial performance:** an independent review found two quadratic-time regexes (crafted
  input could stall a scan for over a minute). They were replaced with linear scanners, and
  `tests/test_redos.py` keeps 16 adversarial 100K-character inputs under 2 s each (currently ≤0.5 s).
* Prompt Shields is not included in these numbers (it needs an Azure resource).

## Reproducibility and artifact provenance

Downloads are pinned to BIPIA commit `a004b69ec0dd446e0afd461d98cb5e96e120a5d0` and
deepset revision `4f61ecb038e9c3fb77e21034b22511b523772cdd`. Cached test bytes were checked
against those revisions before generating the packaged artifact.
The JSON records input SHA-256s, the deterministic sample-set digest, detector and runner source
hashes, severity thresholds, dataset revisions, Python/package versions, OS and architecture.
No publisher credentials, local absolute paths or machine names are included.

```bash
python bench/run_bench.py --split test --offline --verify-inputs --json /tmp/safereg-results.json
```

`--verify-inputs` requires exactly the packaged full-test input checksums. Without it, changed
inputs are still fingerprinted, but must not be presented as the original evaluation. Missing
pyarrow, missing requested fixtures, malformed inputs and empty evaluations fail explicitly.
Latency measures the local scanner only: it excludes HTTP, database work, models, and Prompt
Shields. Compare counts/digests, not timing, across reproductions. `detector_matches` in the API
checks source files only; it does not assert that runtime dependencies match the recorded environment.

## Before claiming paper-ready evidence

1. Freeze a release and threat model, then commission fresh attack and benign sets whose authors
   cannot inspect the detector. Keep tuning and final evaluation separate.
2. Measure end-to-end attack success and legitimate task completion with real models, permissioned
   harnesses and multiple runs. The simulated agent demonstrates mechanics, not model efficacy.
3. Run reproducible rules-only, intent-only and combined ablations and version-pinned competitor
   baselines under identical inputs and permissions. Evaluate optional ML layers separately.
4. Account for repeated attack families/contexts with grouped estimates and uncertainty intervals;
   report per-family misses, severity policy, false positives and multilingual limitations.
5. Evaluate adaptive attacks, output-error channels, concurrency, denial of service, side effects
   before screening and gateway bypass. Record workload-dependent latency and throughput.
6. Publish scripts, exact versions, permissible dataset artifacts/checksums, costs, failures and
   limitations. Novelty and publication suitability require a cited related-work comparison,
   not a categorical claim that no other system performs these checks.
