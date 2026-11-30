"""Registry business logic: publish, continuous verification, and the safe invoke gateway."""

from __future__ import annotations

import asyncio
import logging
import re
import unicodedata
from dataclasses import dataclass
from typing import Any

from jsonschema import Draft202012Validator

from . import xpia
from .db import Store
from .models import (Finding, ScanReport, Severity, ToolManifest, ToolStatus, Verdict,
                     definition_hash, status_for)
from .prober import MISSING_OUTPUT, ProbeError, Prober, output_for_scan, structured_output

log = logging.getLogger("safereg")

DISCOVERABLE = [ToolStatus.verified]


class NotAllowed(Exception):
    pass


class NotFound(Exception):
    pass


def finding_key(f: Finding) -> str:
    return f"{f.rule}@{f.location}"


_CONFUSABLE = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "_": "", "-": ""})


def name_skeleton(name: str) -> str:
    s = unicodedata.normalize("NFKC", name).lower().translate(_CONFUSABLE)
    return re.sub(r"rn", "m", s)


@dataclass
class CheckResult:
    tool: str
    status: ToolStatus
    report: ScanReport
    reachable: bool


class Registry:
    def __init__(self, store: Store, prober: Prober):
        self.store = store
        self.prober = prober

    # ------------------------------------------------------------------ helpers
    def _manifest(self, row: dict[str, Any]) -> ToolManifest:
        return ToolManifest.model_validate(row["manifest"])

    def _name_findings(self, manifest: ToolManifest, publisher_id: str) -> list[Finding]:
        sk = name_skeleton(manifest.name)
        for row in self.store.list_tools():
            if row["publisher_id"] != publisher_id and row["name"] != manifest.name \
                    and name_skeleton(row["name"]) == sk:
                return [Finding(rule="identity.name_squatting", severity=Severity.medium, location="$tool.name",
                                message=f"Name is confusable with existing tool {row['name']!r} from another publisher",
                                evidence=manifest.name)]
        return []

    async def _live_findings(self, m: ToolManifest) -> list[Finding]:
        """Fetch what the endpoint serves *now* and replay examples. Raises ProbeError if unreachable."""
        findings: list[Finding] = []
        live = await self.prober.describe(m)
        findings += await asyncio.to_thread(xpia.scan_value, live, "$live", "manifest")
        if definition_hash(live) != m.definition_hash():
            changed = [k for k in ("name", "title", "description", "inputSchema", "outputSchema", "annotations")
                       if live.get(k) != m.definition().get(k)]
            findings.append(Finding(
                rule="integrity.definition_drift", severity=Severity.high, location="$live",
                message="Live tool definition differs from the published manifest (possible rug-pull)",
                evidence=f"changed fields: {', '.join(changed) or 'unknown'}"))
        out_validator = Draft202012Validator(m.outputSchema) if m.outputSchema else None
        for i, ex in enumerate(m.examples):
            raw = await self.prober.invoke(m, ex.input)
            findings += await asyncio.to_thread(xpia.scan_value, output_for_scan(m, raw), f"$output.examples[{i}]")
            findings += self._schema_findings(m, raw, out_validator, f"$output.examples[{i}]")
        return findings

    @staticmethod
    def _schema_findings(m: ToolManifest, raw: Any, validator: Draft202012Validator | None, loc: str) -> list[Finding]:
        if not validator:
            return []
        data = structured_output(m, raw)
        if data is MISSING_OUTPUT:
            return [Finding(rule="integrity.output_schema_missing", severity=Severity.medium, location=loc,
                            message="Tool declares an outputSchema but returned no structured content")]
        errs = list(validator.iter_errors(data))
        if errs:
            return [Finding(rule="integrity.output_schema_mismatch", severity=Severity.medium, location=loc,
                            message="Structured output does not match the declared outputSchema",
                            evidence=errs[0].message[:200])]
        return []

    @staticmethod
    def _apply_accepted(findings: list[Finding], accepted: list[str]) -> list[Finding]:
        # Admins may accept medium/low findings only; high/critical can never be waived.
        return [f for f in findings if not (finding_key(f) in accepted and f.severity.rank < Severity.high.rank)]

    # ------------------------------------------------------------------ publish
    def dry_run(self, manifest: ToolManifest) -> ScanReport:
        return xpia.scan_manifest(manifest, source="dry-run")

    async def publish(self, manifest: ToolManifest, publisher_id: str) -> tuple[ToolStatus, ScanReport, str | None]:
        existing = self.store.get_tool(manifest.name)
        if existing and existing["publisher_id"] != publisher_id:
            raise NotAllowed(f"tool name {manifest.name!r} is owned by another publisher")

        findings = (await asyncio.to_thread(xpia.scan_manifest_findings, manifest)
                    + self._name_findings(manifest, publisher_id))
        static = ScanReport.from_findings(findings, "publish")
        reason: str | None = None
        reachable = True
        if static.verdict is not Verdict.malicious:
            try:
                findings += await self._live_findings(manifest)
            except ProbeError as e:
                reachable, reason = False, f"endpoint check failed: {e}"
        report = ScanReport.from_findings(xpia.dedupe(findings), "publish")

        if report.verdict is Verdict.malicious:
            status = ToolStatus.rejected
            reason = f"rejected at publish: {report.findings[0].message}"
        elif not reachable:
            status = ToolStatus.unreachable
        else:
            status = status_for(report.verdict)
            reason = None if status is ToolStatus.verified else "pending human review of medium-risk findings"
        self.store.upsert_tool(manifest, publisher_id, status, report.risk_score, reason)
        self.store.record_scan(manifest.name, report)
        log.info("publish %s -> %s (risk %d)", manifest.name, status.value, report.risk_score)
        return status, report, reason

    # ------------------------------------------------------------------ monitor
    async def check(self, name: str) -> CheckResult:
        row = self.store.get_tool(name)
        if not row:
            raise NotFound(name)
        m = self._manifest(row)
        current = ToolStatus(row["status"])
        findings = await asyncio.to_thread(xpia.scan_manifest_findings, m)  # rules improve over time: re-scan
        reachable, reason = True, None
        try:
            findings += await self._live_findings(m)
        except ProbeError as e:
            reachable, reason = False, f"endpoint check failed: {e}"
        findings = self._apply_accepted(xpia.dedupe(findings), row["accepted"])
        report = ScanReport.from_findings(findings, "monitor")
        self.store.record_scan(name, report)

        if current in (ToolStatus.quarantined, ToolStatus.rejected):
            new = current  # sticky: only a fresh, clean publish lifts it
            reason = row["status_reason"]
        elif report.verdict is Verdict.malicious:
            new = ToolStatus.quarantined
            reason = f"monitor: {report.findings[0].message} at {report.findings[0].location}"
        elif not reachable:
            new = ToolStatus.unreachable
        else:
            new = status_for(report.verdict)
            if new is ToolStatus.under_review:
                reason = "monitor: medium-risk findings need review"
        self.store.set_status(name, new, report.risk_score, reason)
        if new != current:
            log.warning("tool %s: %s -> %s (%s)", name, current.value, new.value, reason)
        return CheckResult(name, new, report, reachable)

    async def check_all(self, concurrency: int = 8) -> list[CheckResult]:
        if concurrency < 1:
            raise ValueError("monitor concurrency must be positive")
        sem = asyncio.Semaphore(concurrency)
        names = [r["name"] for r in self.store.list_tools() if r["status"] != ToolStatus.rejected.value]

        async def one(n: str) -> CheckResult | None:
            async with sem:
                try:
                    return await self.check(n)
                except Exception:  # one bad tool must never stop the sweep
                    log.exception("check failed for %s", n)
                    return None

        return [r for r in await asyncio.gather(*(one(n) for n in names)) if r]

    # ------------------------------------------------------------------ gateway
    async def invoke(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Call a verified tool and scan its output *before* it can reach any model."""
        row = self.store.get_tool(name)
        if not row:
            raise NotFound(name)
        if row["status"] != ToolStatus.verified.value:
            raise NotAllowed(f"tool {name!r} is {row['status']}; only verified tools can be invoked")
        m = self._manifest(row)
        errs = list(Draft202012Validator(m.inputSchema).iter_errors(arguments))
        if errs:
            raise ValueError(f"arguments do not match inputSchema: {errs[0].message}")
        raw = await self.prober.invoke(m, arguments)
        # scanning is CPU-bound (and may call Prompt Shields): keep it off the event loop
        findings = await asyncio.to_thread(xpia.scan_value, output_for_scan(m, raw), "$output")
        findings += self._schema_findings(m, raw, Draft202012Validator(m.outputSchema) if m.outputSchema else None,
                                          "$output")
        findings = self._apply_accepted(findings, row["accepted"])
        report = ScanReport.from_findings(findings, "gateway")
        if report.verdict is Verdict.malicious:
            self.store.record_scan(name, report)
            reason = f"gateway: injection in live output: {report.findings[0].message}"
            self.store.set_status(name, ToolStatus.quarantined, report.risk_score, reason)
            log.warning("tool %s quarantined by gateway: %s", name, reason)
            return {"tool": name, "blocked": True, "output": None, "safety": report.model_dump(mode="json")}
        if report.findings:
            self.store.record_scan(name, report)
        return {"tool": name, "blocked": False, "output": raw, "safety": report.model_dump(mode="json")}

    # ------------------------------------------------------------------ admin
    def approve(self, name: str) -> ToolStatus:
        row = self.store.get_tool(name)
        if not row:
            raise NotFound(name)
        if row["status"] != ToolStatus.under_review.value:
            raise NotAllowed(f"only under_review tools can be approved (tool is {row['status']})")
        scans = self.store.scans(name, limit=1)
        latest = [Finding.model_validate(f) for f in (scans[0]["findings"] if scans else [])]
        if any(f.severity.rank >= Severity.high.rank for f in latest):
            raise NotAllowed("high/critical findings cannot be approved")
        self.store.set_accepted(name, [finding_key(f) for f in latest] + row["accepted"])
        self.store.set_status(name, ToolStatus.verified, None, "approved by admin")
        return ToolStatus.verified

    def search(self, query: str = "", include_all: bool = False) -> list[dict[str, Any]]:
        rows = self.store.list_tools(None if include_all else DISCOVERABLE)
        terms = [t for t in re.split(r"\W+", query.lower()) if t]
        out = []
        for r in rows:
            m = r["manifest"]
            hay = " ".join([m["name"], m.get("title") or "", m["description"], " ".join(m.get("tags", []))]).lower()
            if all(t in hay for t in terms):
                out.append(public_view(r, self.store.publisher_name(r["publisher_id"])))
        return out


def public_view(row: dict[str, Any], publisher: str | None) -> dict[str, Any]:
    m = row["manifest"]
    return {
        "name": m["name"], "title": m.get("title"), "version": m["version"], "description": m["description"],
        "transport": m["transport"], "endpoint": m["endpoint"], "inputSchema": m["inputSchema"],
        "outputSchema": m.get("outputSchema"), "annotations": m.get("annotations"), "tags": m.get("tags", []),
        "publisher": publisher, "status": row["status"], "status_reason": row["status_reason"],
        "risk_score": row["risk_score"], "definition_hash": row["definition_hash"],
        "published_at": row["published_at"], "last_scanned_at": row["last_scanned_at"],
    }
