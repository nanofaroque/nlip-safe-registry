# Eshika manuscript

**Eshika: A Reference Monitor for Untrusted Tool Providers over NLIP**

- `eshika.pdf`: concise five-page ACM SIGPLAN-format manuscript, including references.
- `eshika.tex` and `eshika.bib`: original manuscript and verified primary-source references.
- `evaluation.json`: checksummed regression, paired ablation, provenance, and ten timing passes per variant.
- `evaluate.py`: offline-first experiment runner; generates `results.tex` for the paper's tables and rates.

The manuscript uses the distinct filename `eshika.tex`. Local ACM sample/vendor files are preserved but are not redistributed with the paper. Install `acmart` through your TeX distribution; the repository includes the public-domain `ACM-Reference-Format.bst` bibliography style.

The manuscript identifies Md Omar Faroque (omarfaroque@microsoft.com), Microsoft, USA, using the author details supplied for this paper. It remains an unpublished manuscript without an invented accepted conference, funding, DOI, or ISBN; it is not a blinded submission artifact.

The paper focuses on the architecture, threat model, release condition, evidence, and limitations. Detailed reproduction instructions remain below rather than extending the paper with an appendix.

## Build the PDF

Requires a TeX installation with `latexmk`, BibTeX, and the packages used by `acmart`, TikZ, listings, and xurl:

```bash
cd paper
latexmk -pdf -interaction=nonstopmode -halt-on-error eshika.tex
```

The provided `results.tex` permits building without downloading datasets or rerunning experiments. Build intermediates are ignored; `eshika.pdf` is the deliverable.

## Reproduce the experiments

From the repository root, using Python 3.11 or newer:

```bash
python -m venv .venv
.venv/bin/python -m pip install -e ".[bench]"

# Explicitly download missing revision-pinned public inputs.
.venv/bin/python paper/evaluate.py --download --repeats 10

# Subsequent runs are offline and fail on missing or changed inputs.
.venv/bin/python paper/evaluate.py --repeats 10
```

The runner requires exact agreement with the packaged regression's input, sample, detector, and benchmark-runner hashes. It also verifies dataset and family counts. The evaluated product revision is `5886d1edfadd563bed2edc49b1654796c545e68e`; manuscript-specific files supplement that release and are not present in the older commit.

The combined pipeline flags **483/660** attack examples and reaches blocking severity on **393/660**, with **8/579** benign flags and **1/579** benign block. Disabling only the intent entry point, including recursive calls, yields **7/660** attack flags and **1/660** blocking-threshold result, with **5/579** benign flags and no benign blocks. The paired analysis verifies the individual decision changes, not just aggregate subtraction.

Timing is the median of ten full-pass mean scan times after warm-up, with alternating variant order. It excludes network, SQLite, LLM inference, and external detectors. Times will vary; counts and hashes are the reproduction assertions.

## What the evidence supports

This is a systems/design manuscript with reproducible detector regression and mechanism-validation evidence. It explicitly distinguishes payload gating from semantic safety, serial state rules from concurrent revocation, and text spotlighting from information-flow enforcement.

The corpus contains reused attack strings, tuning-informed inputs, historical rather than fresh blind fixtures, and direct prompts as a separate workload. No untouched held-out generalization, real-agent attack-success rate, certified reference monitor, or state-of-the-art comparison is claimed. The paper documents diagnostic excerpts, partial string inspection, side effects, and stale-state races rather than hiding them.

For publication, the remaining research needs are fresh independent evaluation, real-agent utility and attacker-success measurements, and stronger generation-bound and provenance-aware enforcement.
