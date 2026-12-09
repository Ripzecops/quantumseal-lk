"""Minimal CycloneDX 1.6 CBOM (Cryptography Bill of Materials) builder."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

from qs.scanner import QV, SAFE, WEAK, Finding

# NIST post-quantum security level (0 = none) used in algorithmProperties.
_PQ_LEVEL = {"ML-KEM": 3, "ML-DSA": 3, "SLH-DSA": 1, "AES-256": 5, "SHA-2/SHA-3": 2}


def _algorithm_component(alg: str, findings: list[Finding], ref: str) -> dict:
    first = findings[0]
    props = [
        {"name": "quantumseal:category", "value": first.category},
        {"name": "quantumseal:recommendation", "value": first.recommendation},
    ] + [
        {"name": "quantumseal:occurrence", "value": f"{f.source} {f.location}"}
        for f in findings[:20]
    ]
    if first.primitive == "protocol":
        crypto = {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": alg}}
    else:
        crypto = {
            "assetType": "algorithm",
            "algorithmProperties": {
                "primitive": first.primitive if first.primitive != "other" else "unknown",
                "nistQuantumSecurityLevel": _PQ_LEVEL.get(alg, 0) if first.category == SAFE else 0,
            },
        }
        size = alg.rsplit("-", 1)[-1]
        if size.isdigit():
            crypto["algorithmProperties"]["parameterSetIdentifier"] = size
    return {
        "type": "cryptographic-asset",
        "bom-ref": ref,
        "name": alg,
        "cryptoProperties": crypto,
        "properties": props,
    }


def build_cbom(findings: list[Finding], certificates: list[dict], target: str) -> dict:
    by_alg: dict[str, list[Finding]] = {}
    for f in findings:
        by_alg.setdefault(f.algorithm, []).append(f)

    components = []
    refs = {}
    for i, (alg, fs) in enumerate(sorted(by_alg.items()), start=1):
        ref = f"crypto-alg-{i}"
        refs[alg] = ref
        components.append(_algorithm_component(alg, fs, ref))

    for i, c in enumerate(certificates, start=1):
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"crypto-cert-{i}",
            "name": c["subject"] or f"certificate-{i}",
            "cryptoProperties": {
                "assetType": "certificate",
                "certificateProperties": {
                    "subjectName": c["subject"],
                    "issuerName": c["issuer"],
                    "notValidBefore": c["not_before"],
                    "notValidAfter": c["not_after"],
                    "certificateFormat": "X.509",
                    **({"subjectPublicKeyRef": refs[c["public_key_algorithm"]]}
                       if c["public_key_algorithm"] in refs else {}),
                },
                "oid": c["signature_algorithm_oid"],
            },
        })

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "tools": {"components": [{"type": "application", "name": "QuantumSeal LK", "version": "0.1.0"}]},
            "component": {"type": "application", "bom-ref": "target", "name": target or "scanned-input"},
            "properties": [
                {"name": "quantumseal:quantum_vulnerable", "value": str(sum(f.category == QV for f in findings))},
                {"name": "quantumseal:classically_weak", "value": str(sum(f.category == WEAK for f in findings))},
            ],
        },
        "components": components,
    }


def cbom_json(findings: list[Finding], certificates: list[dict], target: str) -> str:
    return json.dumps(build_cbom(findings, certificates, target), indent=2, ensure_ascii=False)
