from __future__ import annotations

import re
from collections import defaultdict, deque
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any


class RevocationGraphError(ValueError):
    """A revocation dependency graph is malformed or inconsistent."""


@dataclass(frozen=True)
class RevocationImpact:
    """One verified revocation event affecting a delegation node."""
    revocation_jti: str
    tenant_id: str
    authority_issuer: str
    subject_type: str
    subject_digest: str
    reason_code: str
    effective_at: int
    cascade_depth: int


def _digest(value: Any, field: str) -> str:
    if not isinstance(value, str):
        raise RevocationGraphError(f"{field} must be a SHA-256 digest")
    raw = value.removeprefix("sha256:")
    if not re.fullmatch(r"[a-f0-9]{64}", raw):
        raise RevocationGraphError(f"{field} must be a SHA-256 digest")
    return raw


def compute_revocation_cascade(
    delegation_parents: Mapping[str, str | None],
    dependency_index: Mapping[str, Iterable[str]],
    verified_revocations: Iterable[Mapping[str, Any]],
    *,
    tenant_id: str,
    now_epoch: int,
) -> dict[str, tuple[RevocationImpact, ...]]:
    """Compute effective revocation for delegation nodes and all descendants.

    delegation_parents maps each raw 64-hex delegation digest to its parent
    delegation digest (or None for a root). dependency_index maps a raw
    64-hex identity/key digest to the delegation digests that directly depend
    on it. Revocation inputs MUST be payloads returned by verify_revocation_jws;
    this graph function does not verify JWS signatures itself.

    The result is an evaluation view only. It never deletes or mutates signed
    historical records, and it does not claim that remote relying parties have
    received a revocation event.
    """
    if not isinstance(tenant_id, str) or not tenant_id:
        raise ValueError("tenant_id must be a non-empty string")
    if isinstance(now_epoch, bool) or not isinstance(now_epoch, int) or now_epoch < 0:
        raise ValueError("now_epoch must be a non-negative integer")
    if not isinstance(delegation_parents, Mapping) or not delegation_parents:
        raise RevocationGraphError("delegation_parents must be a non-empty mapping")

    parents: dict[str, str | None] = {}
    children: dict[str, list[str]] = defaultdict(list)
    for raw_digest, raw_parent in delegation_parents.items():
        node = _digest(raw_digest, "delegation digest")
        if node in parents:
            raise RevocationGraphError("duplicate delegation digest")
        parent = None if raw_parent is None else _digest(raw_parent, "parent digest")
        if parent == node:
            raise RevocationGraphError("delegation cannot be its own parent")
        parents[node] = parent
    for node, parent in parents.items():
        if parent is not None:
            if parent not in parents:
                raise RevocationGraphError("delegation parent is missing from graph")
            children[parent].append(node)

    # Validate acyclicity and reachability to a root using iterative parent walks.
    for start in parents:
        visited: set[str] = set()
        current: str | None = start
        while current is not None:
            if current in visited:
                raise RevocationGraphError("delegation dependency graph contains a cycle")
            visited.add(current)
            current = parents[current]

    normalized_dependencies: dict[str, set[str]] = {}
    for raw_dependency, raw_nodes in dependency_index.items():
        dependency = _digest(raw_dependency, "dependency digest")
        nodes = {_digest(item, "dependent delegation digest") for item in raw_nodes}
        if not nodes.issubset(parents):
            raise RevocationGraphError("dependency index references an unknown delegation")
        normalized_dependencies[dependency] = nodes

    impacts: dict[str, list[RevocationImpact]] = defaultdict(list)
    seen_jtis: set[str] = set()
    for event in verified_revocations:
        if not isinstance(event, Mapping):
            raise RevocationGraphError("revocation event must be a verified payload mapping")
        required = ("jti", "iss", "tenant_id", "subject_type", "subject_digest", "reason_code", "effective_at")
        if any(field not in event for field in required):
            raise RevocationGraphError("verified revocation payload is missing required fields")
        jti = event["jti"]
        subject_type = event["subject_type"]
        reason = event["reason_code"]
        effective = event["effective_at"]
        if not isinstance(jti, str) or not jti or jti in seen_jtis:
            raise RevocationGraphError("revocation jti must be unique and non-empty")
        if not isinstance(event["iss"], str) or not event["iss"]:
            raise RevocationGraphError("revocation issuer is invalid")
        if event["tenant_id"] != tenant_id:
            raise RevocationGraphError("revocation event belongs to a different tenant")
        if subject_type not in {
            "passport", "delegation", "agent_key", "issuer_key", "executor_key",
            "organization_key", "principal_approval_key", "authority_source_key",
            "workload_identity_issuer_key", "trust_anchor_key",
            "key", "principal", "issuer", "workload", "executor", "certificate",
        }:
            raise RevocationGraphError("revocation subject_type is invalid")
        if not isinstance(reason, str) or not reason:
            raise RevocationGraphError("revocation reason_code is invalid")
        if isinstance(effective, bool) or not isinstance(effective, int) or effective < 0:
            raise RevocationGraphError("revocation effective_at must be a non-negative integer")
        seen_jtis.add(jti)
        if effective > now_epoch:
            # L8: a signed future-effective revocation is not yet active. It must
            # not take down evaluation of the whole graph; it is simply ignored
            # until its effective time.
            continue
        target = _digest(event["subject_digest"], "revocation subject_digest")
        if subject_type == "delegation":
            directly_affected = {target} if target in parents else set()
        else:
            directly_affected = set(normalized_dependencies.get(target, set()))

        queue = deque((node, 0) for node in directly_affected)
        visited_nodes: set[str] = set()
        while queue:
            node, depth = queue.popleft()
            if node in visited_nodes:
                continue
            visited_nodes.add(node)
            impacts[node].append(RevocationImpact(
                revocation_jti=jti,
                tenant_id=tenant_id,
                authority_issuer=event["iss"],
                subject_type=subject_type,
                subject_digest="sha256:" + target,
                reason_code=reason,
                effective_at=effective,
                cascade_depth=depth,
            ))
            queue.extend((child, depth + 1) for child in children.get(node, ()))

    return {
        node: tuple(sorted(events, key=lambda item: (item.effective_at, item.revocation_jti)))
        for node, events in sorted(impacts.items())
    }

