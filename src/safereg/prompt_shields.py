"""Optional ML layer: Azure AI Content Safety **Prompt Shields** (document-attack detection).

Enable with:
    SAFEREG_PROMPT_SHIELDS_ENDPOINT=https://<resource>.cognitiveservices.azure.com
    SAFEREG_PROMPT_SHIELDS_KEY=<key>

Each scanned string (tool descriptions, schema text, tool outputs) is sent as a *document*:
Prompt Shields' "document attack" analysis targets exactly XPIA, i.e. injected instructions in
third-party content. A hit is reported as a high-severity finding, so it blocks.

It fails open: if the service is unreachable the deterministic layers still apply and a warning is
logged. Results are cached by content hash, so the monitor doesn't re-bill for unchanged text.
REST contract: POST {endpoint}/contentsafety/text:shieldPrompt?api-version=2024-09-01
"""

from __future__ import annotations

import hashlib
import logging
import threading
import time
from collections import OrderedDict

import httpx

from .models import Finding, Severity

log = logging.getLogger("safereg.prompt_shields")

API_VERSION = "2024-09-01"
MIN_CHARS = 24          # very short strings carry no instructions worth a network call
CHUNK = 10_000          # one document per request, within the service's input limit
MAX_CHUNKS = 20         # = the scanner's 200K-char budget per string
BACKOFF = 60.0          # seconds to skip calls after a failure (circuit breaker)


class PromptShieldsDetector:
    def __init__(self, endpoint: str, key: str, *, transport: httpx.BaseTransport | None = None,
                 timeout: float = 5.0, cache_size: int = 10_000):
        self.url = endpoint.rstrip("/") + f"/contentsafety/text:shieldPrompt?api-version={API_VERSION}"
        self._client = httpx.Client(transport=transport, timeout=timeout,
                                    headers={"Ocp-Apim-Subscription-Key": key})
        self._cache: OrderedDict[str, bool] = OrderedDict()
        self._cache_size = cache_size
        self._lock = threading.Lock()
        self._down_until = 0.0
        self.calls = 0

    def _detect(self, text: str) -> bool | None:
        h = hashlib.sha256(text.encode()).hexdigest()
        with self._lock:
            if h in self._cache:
                self._cache.move_to_end(h)
                return self._cache[h]
            if time.monotonic() < self._down_until:
                return None  # service recently failed: don't stall every scan on timeouts
        hit = False
        for i in range(0, min(len(text), CHUNK * MAX_CHUNKS), CHUNK):
            try:
                self.calls += 1
                r = self._client.post(self.url, json={"userPrompt": "", "documents": [text[i:i + CHUNK]]})
                r.raise_for_status()
                analyses = r.json().get("documentsAnalysis", [])
            except (httpx.HTTPError, ValueError, AttributeError) as e:
                log.warning("Prompt Shields unavailable (%s); rule layers only for %.0fs", e, BACKOFF)
                with self._lock:
                    self._down_until = time.monotonic() + BACKOFF
                return None
            if any(isinstance(d, dict) and d.get("attackDetected") for d in analyses):
                hit = True
                break
        with self._lock:
            self._cache[h] = hit
            if len(self._cache) > self._cache_size:
                self._cache.popitem(last=False)
        return hit

    def __call__(self, text: str, loc: str) -> list[Finding]:
        if len(text.strip()) < MIN_CHARS:
            return []
        if self._detect(text):
            return [Finding(rule="ml.prompt_shields", severity=Severity.high, location=loc,
                            message="Azure Prompt Shields detected a document (indirect) prompt attack",
                            evidence=text[:120])]
        return []
