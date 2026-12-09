"""DSSE / in-toto v1 cryptographic attestation producer and role-bound verifier (WP01 / R6.1).

Implements the official Dead Simple Signing Envelope (DSSEv1) Pre-Authentication
Encoding (PAE) with Ed25519 signatures over in-toto Statement v1 payloads, paired
with mandatory signer-to-evidence-role authorization bindings (`SignerRoleBinding`):
  - Separates cryptographic authentication (valid Ed25519 signature under a known keyid)
    from producer role authorization (which evidence channels, predicate types, and
    artifact-scope ceilings that keyid is permitted to issue).
  - Prevents cross-role forgery (e.g., a single peer-reviewer key forging a second
    reviewer's quorum approval, build provenance, vulnerability scan, or freeze blocker).
"""
from __future__ import annotations

import base64
from dataclasses import dataclass, field
import hashlib
import json
from typing import Dict, FrozenSet, Mapping, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .model import ArtifactScope, EvidenceRecord, GLOBAL_WILDCARD_SCOPE


IN_TOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json"


class AttestationVerificationError(Exception):
    """Raised when a DSSE envelope fails cryptographic signature, schema, or digest validation."""


class AttestationRoleAuthorizationError(AttestationVerificationError):
    """Raised when an authenticated signer is not authorized for the target evidence channel/role."""


@dataclass(frozen=True)
class SignerRoleBinding:
    """Explicit authorization policy binding a signer `key_id` to permitted evidence roles.

    Attributes:
        key_id: Unique cryptographic key identifier inside DSSE `signatures[].keyid`.
        public_key: Trusted Ed25519 public key for `key_id`.
        allowed_evidence_ids: Exact integer evidence channel IDs this signer may produce.
        allowed_evidence_kinds: Exact `evidence_kind` labels this signer may produce.
        allowed_predicate_types: Exact in-toto `predicateType` URIs this signer may emit.
        max_scope: Upper-bound `ArtifactScope` ceiling (`max_scope.covers(record.scope)` must hold).
        allow_wildcard_digest: If False, `commit_sha` and `artifact_digest` must be concrete
            non-wildcard identifiers (mandatory for artifact-bound reviews, builds, and scans).
    """

    key_id: str
    public_key: Ed25519PublicKey
    allowed_evidence_ids: FrozenSet[int]
    allowed_evidence_kinds: FrozenSet[str]
    allowed_predicate_types: FrozenSet[str]
    max_scope: ArtifactScope = GLOBAL_WILDCARD_SCOPE
    allow_wildcard_digest: bool = False

    def authorize_statement(
        self,
        *,
        evidence_id: int,
        evidence_kind: str,
        predicate_type: str,
        scope: ArtifactScope,
    ) -> Tuple_bool_str:
        if evidence_id not in self.allowed_evidence_ids:
            return (
                False,
                f"key_id={self.key_id!r} is not authorized for evidence_id={evidence_id}",
            )
        if evidence_kind not in self.allowed_evidence_kinds:
            return (
                False,
                f"key_id={self.key_id!r} is not authorized for evidence_kind={evidence_kind!r}",
            )
        if predicate_type not in self.allowed_predicate_types:
            return (
                False,
                f"key_id={self.key_id!r} is not authorized for predicateType={predicate_type!r}",
            )
        if not self.max_scope.covers(scope):
            return (
                False,
                f"key_id={self.key_id!r} scope ceiling {self.max_scope} does not cover {scope}",
            )
        if not self.allow_wildcard_digest and (
            scope.commit_sha == "*" or scope.artifact_digest == "*"
        ):
            return (
                False,
                f"key_id={self.key_id!r} requires concrete commit_sha and artifact_digest (wildcards forbidden)",
            )
        return True, ""


Tuple_bool_str = tuple[bool, str]


def dsse_pae(payload_type: str, payload_bytes: bytes) -> bytes:
    """Compute official DSSEv1 Pre-Authentication Encoding (PAE) byte string."""
    pt_bytes = payload_type.encode("utf-8")
    header = (
        f"DSSEv1 {len(pt_bytes)} ".encode("ascii")
        + pt_bytes
        + f" {len(payload_bytes)} ".encode("ascii")
    )
    return header + payload_bytes


def create_signed_dsse_statement(
    *,
    key_id: str,
    private_key: Ed25519PrivateKey,
    evidence_id: int,
    evidence_kind: str,
    predicate_type: str,
    scope: ArtifactScope,
    issued_at_ns: int,
    expires_at_ns: Optional[int] = None,
    source_ts_ns: Optional[int] = None,
    extra_predicate: Optional[dict] = None,
) -> dict:
    """Build and sign an in-toto v1 Statement wrapped in a DSSEv1 JSON envelope."""
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {
                "name": scope.pipeline_id,
                "digest": {
                    "sha256": scope.artifact_digest.replace("sha256:", ""),
                    "gitCommit": scope.commit_sha,
                },
            }
        ],
        "predicateType": predicate_type,
        "predicate": {
            "evidence_id": int(evidence_id),
            "evidence_kind": evidence_kind,
            "scope": scope.to_dict(),
            "issued_at_ns": int(issued_at_ns),
            "expires_at_ns": int(expires_at_ns) if expires_at_ns is not None else None,
            "source_ts_ns": int(issued_at_ns if source_ts_ns is None else source_ts_ns),
            "metadata": extra_predicate or {},
        },
    }
    payload_bytes = json.dumps(statement, sort_keys=True, separators=(",", ":")).encode("utf-8")
    pae = dsse_pae(IN_TOTO_PAYLOAD_TYPE, payload_bytes)
    sig = private_key.sign(pae)
    return {
        "payloadType": IN_TOTO_PAYLOAD_TYPE,
        "payload": base64.b64encode(payload_bytes).decode("ascii"),
        "signatures": [
            {
                "keyid": key_id,
                "sig": base64.b64encode(sig).decode("ascii"),
            }
        ],
    }


@dataclass
class DSSEAttestationVerifier:
    """Verifies DSSEv1 Ed25519 signatures, enforces role bindings, and extracts EvidenceRecords."""

    role_bindings: Dict[str, SignerRoleBinding]
    canonical_channels: Dict[str, int] = field(default_factory=dict)

    @classmethod
    def from_role_bindings(
        cls,
        bindings: Mapping[str, SignerRoleBinding] | list[SignerRoleBinding] | tuple[SignerRoleBinding, ...],
        *,
        canonical_channels: Optional[Mapping[str, int]] = None,
    ) -> "DSSEAttestationVerifier":
        if isinstance(bindings, Mapping):
            b_map = dict(bindings)
        else:
            b_map = {b.key_id: b for b in bindings}
        if not b_map:
            raise ValueError("DSSEAttestationVerifier requires at least one SignerRoleBinding")
        return cls(
            role_bindings=b_map,
            canonical_channels=dict(canonical_channels) if canonical_channels else {},
        )

    def verify_and_extract(self, envelope: dict) -> EvidenceRecord:
        if not isinstance(envelope, dict):
            raise AttestationVerificationError("Envelope must be a JSON object")
        payload_type = envelope.get("payloadType")
        if payload_type != IN_TOTO_PAYLOAD_TYPE:
            raise AttestationVerificationError(f"Unsupported payloadType: {payload_type!r}")

        b64_payload = envelope.get("payload")
        sigs = envelope.get("signatures")
        if not isinstance(b64_payload, str) or not isinstance(sigs, list) or not sigs:
            raise AttestationVerificationError("Missing payload or signatures in DSSE envelope")

        try:
            payload_bytes = base64.b64decode(b64_payload, validate=True)
        except Exception as exc:
            raise AttestationVerificationError("Malformed base64 payload") from exc

        pae = dsse_pae(payload_type, payload_bytes)
        authenticated_signers: list[SignerRoleBinding] = []
        for sig_entry in sigs:
            if not isinstance(sig_entry, dict):
                continue
            key_id = sig_entry.get("keyid", "")
            binding = self.role_bindings.get(key_id)
            if binding is None:
                continue
            try:
                sig_bytes = base64.b64decode(sig_entry.get("sig", ""), validate=True)
                binding.public_key.verify(sig_bytes, pae)
                authenticated_signers.append(binding)
            except (ValueError, InvalidSignature, Exception):
                continue

        if not authenticated_signers:
            raise AttestationVerificationError("No valid Ed25519 signature from a trusted keyid")

        try:
            stmt = json.loads(payload_bytes.decode("utf-8"))
            if stmt.get("_type") != "https://in-toto.io/Statement/v1":
                raise AttestationVerificationError("Invalid in-toto Statement _type")
            predicate_type = str(stmt["predicateType"])
            pred = stmt["predicate"]
            evidence_id = int(pred["evidence_id"])
            evidence_kind = str(pred["evidence_kind"])
            scope = ArtifactScope.from_dict(pred["scope"])

            # Verify canonical evidence_kind <-> evidence_id mapping when configured
            if self.canonical_channels:
                expected_id = self.canonical_channels.get(evidence_kind)
                if expected_id is None or expected_id != evidence_id:
                    raise AttestationRoleAuthorizationError(
                        f"Evidence channel mismatch: kind={evidence_kind!r} does not map to evidence_id={evidence_id}"
                    )

            subjects = stmt.get("subject")
            if not isinstance(subjects, list) or not subjects:
                raise AttestationVerificationError("Missing in-toto subject array")
            subj = subjects[0]
            subj_digest = subj.get("digest", {})
            expected_digest = scope.artifact_digest.replace("sha256:", "")
            if subj.get("name") != scope.pipeline_id:
                raise AttestationVerificationError(
                    "Subject name does not match predicate ArtifactScope.pipeline_id"
                )
            if subj_digest.get("gitCommit") != scope.commit_sha:
                raise AttestationVerificationError(
                    "Subject gitCommit does not match predicate ArtifactScope.commit_sha"
                )
            if subj_digest.get("sha256") != expected_digest:
                raise AttestationVerificationError(
                    "Subject sha256 digest does not match predicate ArtifactScope.artifact_digest"
                )

            issued_at_ns = int(pred["issued_at_ns"])
            expires_at_ns = (
                int(pred["expires_at_ns"]) if pred.get("expires_at_ns") is not None else None
            )
            if expires_at_ns is not None and expires_at_ns <= issued_at_ns:
                raise AttestationVerificationError(
                    f"Malformed TTL window: expires_at_ns ({expires_at_ns}) <= issued_at_ns ({issued_at_ns})"
                )
            source_ts_ns = int(pred["source_ts_ns"])
        except AttestationVerificationError:
            raise
        except Exception as exc:
            raise AttestationVerificationError(f"Malformed in-toto statement: {exc}") from exc

        # Enforce mandatory signer -> evidence channel -> predicateType -> scope authorization!
        role_rejection_reasons: list[str] = []
        authorized_signer: Optional[str] = None
        for binding in authenticated_signers:
            ok, reason = binding.authorize_statement(
                evidence_id=evidence_id,
                evidence_kind=evidence_kind,
                predicate_type=predicate_type,
                scope=scope,
            )
            if ok:
                authorized_signer = binding.key_id
                break
            role_rejection_reasons.append(reason)

        if authorized_signer is None:
            raise AttestationRoleAuthorizationError(
                "Authenticated signer unauthorized for requested evidence role: "
                + "; ".join(role_rejection_reasons)
            )

        payload_sha256 = hashlib.sha256(payload_bytes).hexdigest()
        return EvidenceRecord(
            evidence_id=evidence_id,
            kind=evidence_kind,
            scope=scope,
            issued_at_ns=issued_at_ns,
            expires_at_ns=expires_at_ns,
            source_ts_ns=source_ts_ns,
            payload_digest=payload_sha256,
        )
