"""DSSE / in-toto v1 cryptographic attestation producer and verifier for WP01.

Implements the official Dead Simple Signing Envelope (DSSEv1) Pre-Authentication
Encoding (PAE) with Ed25519 signatures over in-toto Statement v1 payloads for:
  - SLSA v1 build provenance (`https://slsa.dev/provenance/v1`)
  - Test suite attestations (`https://in-toto.io/attestation/test-result/v0.1`)
  - Vulnerability scan attestations with TTL (`https://cosign.sigstore.dev/attestation/vuln/v1`)
  - Code-review quorum approvals (`https://eda.cicd/attestation/review-approval/v1`)
  - Negative incident/freeze blockers (`https://eda.cicd/attestation/incident-blocker/v1`)
  - Rollback readiness attestations (`https://eda.cicd/attestation/rollback-readiness/v1`)
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import json
from typing import Dict, Mapping, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .model import ArtifactScope, EvidenceRecord


IN_TOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json"


class AttestationVerificationError(Exception):
    """Raised when a DSSE envelope fails signature, schema, or digest validation."""


def dsse_pae(payload_type: str, payload_bytes: bytes) -> bytes:
    """Compute official DSSEv1 Pre-Authentication Encoding (PAE) byte string."""
    pt_bytes = payload_type.encode("utf-8")
    header = f"DSSEv1 {len(pt_bytes)} ".encode("ascii") + pt_bytes + f" {len(payload_bytes)} ".encode("ascii")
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
    """Verifies DSSEv1 Ed25519 signatures and extracts scoped EvidenceRecords."""
    trusted_keys: Dict[str, Ed25519PublicKey]

    @classmethod
    def from_mapping(cls, keys: Mapping[str, Ed25519PublicKey]) -> "DSSEAttestationVerifier":
        return cls(trusted_keys=dict(keys))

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
        verified_signer: Optional[str] = None
        for sig_entry in sigs:
            key_id = sig_entry.get("keyid", "")
            pub = self.trusted_keys.get(key_id)
            if pub is None:
                continue
            try:
                sig_bytes = base64.b64decode(sig_entry.get("sig", ""), validate=True)
                pub.verify(sig_bytes, pae)
                verified_signer = key_id
                break
            except (ValueError, InvalidSignature):
                continue

        if verified_signer is None:
            raise AttestationVerificationError("No valid Ed25519 signature from a trusted keyid")

        try:
            stmt = json.loads(payload_bytes.decode("utf-8"))
            if stmt.get("_type") != "https://in-toto.io/Statement/v1":
                raise AttestationVerificationError("Invalid in-toto Statement _type")
            pred = stmt["predicate"]
            scope = ArtifactScope.from_dict(pred["scope"])
            subj = stmt["subject"][0]
            expected_digest = scope.artifact_digest.replace("sha256:", "")
            if subj["digest"]["sha256"] != expected_digest:
                raise AttestationVerificationError(
                    "Subject digest does not match predicate ArtifactScope"
                )
            payload_sha256 = hashlib.sha256(payload_bytes).hexdigest()
            return EvidenceRecord(
                evidence_id=int(pred["evidence_id"]),
                kind=str(pred["evidence_kind"]),
                scope=scope,
                issued_at_ns=int(pred["issued_at_ns"]),
                expires_at_ns=(
                    int(pred["expires_at_ns"])
                    if pred.get("expires_at_ns") is not None
                    else None
                ),
                source_ts_ns=int(pred["source_ts_ns"]),
                payload_digest=payload_sha256,
            )
        except AttestationVerificationError:
            raise
        except Exception as exc:
            raise AttestationVerificationError(f"Malformed in-toto statement: {exc}") from exc
