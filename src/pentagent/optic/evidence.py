"""Bind OPTIC's captured HTTP evidence onto pentagent findings.

OPTIC's store (DB1) holds the ground truth of every request that actually
left the proxy and the response that came back — a flow. PoCs that the
sender replays are correlated to a ``result_flow_id``, so for any confirmed
vulnerability there is a flow that *proves* it. pentagent keeps its own
store (DB2) with a :class:`~pentagent.memory.models.Finding` per issue and a
nullable :class:`~pentagent.memory.models.Evidence` slot — but nothing, until
now, pulled the proving request/response out of OPTIC and into that slot.

The :class:`EvidenceBinder` closes that loop. Given a finding and either a
flow id or a PoC id, it fetches the captured exchange from OPTIC, parses the
request / response halves out of OPTIC's prose rendering, persists them as an
``Evidence`` row in DB2, and points the finding at it. The result: a
pentagent report or the live monitor can show the exact HTTP proof next to
each finding, and that proof is anchored to a flow id in OPTIC's receipt
trail — not reconstructed or paraphrased.

Everything here goes through the typed :class:`~pentagent.optic.client.OpticClient`,
so it is fully unit-testable with a fake transport; no live OPTIC server is
needed to exercise the parsing or binding logic.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from ..logging_setup import get_logger
from ..memory.models import Evidence, Finding, Observation, Severity
from ..memory.store import KnowledgeStore
from .client import OpticClient, OpticError

logger = get_logger(__name__)

# A section header in OPTIC's get_flow prose, e.g. "REQUEST", "=== REQUEST ===",
# "--- Response ---", "RESPONSE:". We anchor on the word on its own line (modulo
# decoration) so a "Request:" inside a header value is never mistaken for one.
_REQUEST_RE = re.compile(r"(?im)^[\s=\-#*]*REQUEST\b[\s=\-:]*$")
_RESPONSE_RE = re.compile(r"(?im)^[\s=\-#*]*RESPONSE\b[\s=\-:]*$")

# Candidate keys OPTIC may use for a response body inside a PoC ``result`` block.
_RESPONSE_KEYS = ("response", "response_text", "response_preview", "raw_response", "body")


@dataclass
class BoundEvidence:
    """What a bind produced: the evidence id, the finding it was attached to,
    and the OPTIC flow id it was sourced from (when known)."""

    finding_id: int
    evidence_id: int
    flow_id: int | None = None
    attached: bool = False


def split_flow_sections(prose: str) -> tuple[str | None, str | None]:
    """Split OPTIC's ``get_flow`` rendering into (request, response) text.

    The rendering carries a REQUEST section and a RESPONSE section, each
    introduced by a header line. We locate both headers and slice the body
    between them; the request runs from after the REQUEST header to the
    RESPONSE header, the response from after the RESPONSE header to the end.
    When neither header is present the whole text is returned as the request
    half (callers keep it as a raw excerpt rather than dropping it).
    """
    if not prose:
        return None, None
    req_m = _REQUEST_RE.search(prose)
    resp_m = _RESPONSE_RE.search(prose)

    if req_m is None and resp_m is None:
        return prose.strip() or None, None

    request = response = None
    if req_m is not None:
        end = resp_m.start() if (resp_m and resp_m.start() > req_m.end()) else len(prose)
        request = prose[req_m.end():end].strip() or None
    if resp_m is not None:
        response = prose[resp_m.end():].strip() or None
    # A RESPONSE header but no REQUEST header: everything before it is the request.
    if req_m is None and resp_m is not None:
        request = prose[:resp_m.start()].strip() or None
    return request, response


def _first_str(d: dict[str, Any], keys: tuple[str, ...]) -> str | None:
    for k in keys:
        v = d.get(k)
        if isinstance(v, str) and v.strip():
            return v
        if isinstance(v, dict):
            inner = _first_str(v, keys)
            if inner:
                return inner
    return None


class EvidenceBinder:
    """Pull captured HTTP evidence from OPTIC and attach it to findings in DB2."""

    def __init__(self, client: OpticClient, store: KnowledgeStore) -> None:
        self.client = client
        self.store = store

    # -- evidence construction ------------------------------------------
    def evidence_from_flow(self, flow_id: int, *, payload: str | None = None,
                           max_body_chars: int | None = None) -> Evidence:
        """Fetch a flow from OPTIC and build an (unsaved) Evidence from it.

        Raises :class:`OpticError` if OPTIC returns no usable rendering for
        the flow (e.g. the id does not exist).
        """
        prose = self.client.get_flow(flow_id, max_body_chars=max_body_chars)
        if not isinstance(prose, str) or not prose.strip():
            raise OpticError(f"get_flow #{flow_id} returned no renderable flow: {prose!r}")
        request, response = split_flow_sections(prose)
        return Evidence(
            request=request,
            response=response,
            payload=payload,
            raw_excerpt=prose.strip(),
        )

    def evidence_from_poc(self, poc_id: int) -> tuple[Evidence, int | None]:
        """Build an (unsaved) Evidence from a PoC and return (evidence, flow_id).

        When the PoC has been sent and correlated, OPTIC records a
        ``result.result_flow_id``; the captured flow is the best evidence, so
        we source the request/response from it and keep the PoC's technique /
        rationale as the payload. When there is no correlated flow yet, we
        fall back to the crafted ``ready_to_send_request`` and any response
        text carried in the ``result`` block.
        """
        poc = self.client.get_poc(poc_id)
        result = poc.get("result") if isinstance(poc.get("result"), dict) else {}
        flow_id = result.get("result_flow_id") if result else None
        payload = _poc_payload(poc)

        if isinstance(flow_id, int):
            ev = self.evidence_from_flow(flow_id, payload=payload)
            return ev, flow_id

        request = poc.get("ready_to_send_request") if isinstance(poc.get("ready_to_send_request"), str) else None
        response = _first_str(result, _RESPONSE_KEYS) if result else None
        ev = Evidence(
            request=(request.strip() if request else None),
            response=response,
            payload=payload,
            raw_excerpt=None,
        )
        return ev, None

    # -- binding --------------------------------------------------------
    def bind_flow(self, finding_id: int, flow_id: int, *, payload: str | None = None,
                  max_body_chars: int | None = None) -> BoundEvidence:
        """Persist the flow's request/response as evidence and attach it."""
        ev = self.evidence_from_flow(flow_id, payload=payload, max_body_chars=max_body_chars)
        return self._save_and_attach(finding_id, ev, flow_id)

    def bind_poc(self, finding_id: int, poc_id: int) -> BoundEvidence:
        """Persist a PoC's captured (or crafted) exchange and attach it."""
        ev, flow_id = self.evidence_from_poc(poc_id)
        return self._save_and_attach(finding_id, ev, flow_id)

    def record_confirmed(
        self,
        *,
        kind: str,
        severity: "str | Severity",
        entity_type: str,
        entity_id: int,
        title: str,
        description: str = "",
        recommendation: str = "",
        source_tool: str = "exploiter",
        confidence: float = 0.9,
        flow_id: int | None = None,
        poc_id: int | None = None,
        payload: str | None = None,
    ) -> BoundEvidence:
        """Record a confirmed vuln in the store *and* bind its OPTIC evidence.

        This is the auto-bind path: when a probe/PoC is confirmed, the proving
        request/response already exists in OPTIC (as ``flow_id``, or a sent PoC
        with a correlated flow). This upserts the :class:`Finding` into the
        knowledge store, then attaches the captured exchange to it — so a
        confirmed finding carries its proof the instant it is filed, with no
        separate distil pass.

        Exactly one of ``flow_id`` / ``poc_id`` must be given (a confirmed PoC
        always has a correlated flow). Idempotent on the finding's natural key,
        so re-confirming the same issue rebinds rather than duplicates.
        """
        if (flow_id is None) == (poc_id is None):
            raise ValueError("record_confirmed needs exactly one of flow_id / poc_id")

        sev = severity if isinstance(severity, Severity) else _coerce_severity(severity)
        finding = Finding(
            kind=kind, severity=sev, entity_type=entity_type, entity_id=int(entity_id),
            title=title, description=description, recommendation=recommendation,
            source_tool=source_tool, confidence=confidence,
        )
        self.store.commit(Observation(findings=[finding], source_tool=source_tool))
        finding_id = int(finding.id)  # set by commit's upsert

        if flow_id is not None:
            return self.bind_flow(finding_id, int(flow_id), payload=payload)
        return self.bind_poc(finding_id, int(poc_id))

    def _save_and_attach(self, finding_id: int, ev: Evidence, flow_id: int | None) -> BoundEvidence:
        evidence_id = self.store.add_evidence(ev)
        attached = self.store.attach_evidence(finding_id, evidence_id)
        if not attached:
            logger.warning(
                "evidence #%s stored but finding #%s not found to attach",
                evidence_id, finding_id,
            )
        else:
            logger.info(
                "bound evidence #%s to finding #%s%s",
                evidence_id, finding_id,
                f" (optic flow #{flow_id})" if flow_id is not None else "",
            )
        return BoundEvidence(
            finding_id=finding_id,
            evidence_id=evidence_id,
            flow_id=flow_id,
            attached=attached,
        )


def _coerce_severity(word: str) -> Severity:
    try:
        return Severity(str(word).lower())
    except ValueError:
        return Severity.info


def _poc_payload(poc: dict[str, Any]) -> str | None:
    """A short human label of what the PoC attempted, kept as the evidence
    payload: ``<technique>: <title>`` / rationale, whichever are present."""
    technique = poc.get("technique")
    title = poc.get("title")
    rationale = poc.get("rationale")
    head = ": ".join(p for p in (technique, title) if isinstance(p, str) and p.strip())
    parts = [p for p in (head, rationale if isinstance(rationale, str) else None) if p]
    return " — ".join(parts) or None


__all__ = ["EvidenceBinder", "BoundEvidence", "split_flow_sections"]
