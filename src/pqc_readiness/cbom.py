"""Write findings as a CycloneDX 1.7 cryptography bill of materials (CBOM)."""

from cyclonedx.model import Property
from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component, ComponentType
from cyclonedx.model.component_evidence import ComponentEvidence, Occurrence
from cyclonedx.model.crypto import (
    AlgorithmProperties,
    CryptoAssetType,
    CryptoPrimitive,
    CryptoProperties,
)
from cyclonedx.output.json import JsonV1Dot7
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

from .algorithms import is_quantum_vulnerable
from .model import HASH, KEY_ESTABLISHMENT, SIGNATURE, Finding
from .scan import Scan

PREFIX = "pqc-readiness-kit:"


def primitive(algorithm: str, uses: set[str]) -> CryptoPrimitive:
    """Choose a CycloneDX primitive. An algorithm with several uses is 'other'."""
    if algorithm.startswith("HMAC-"):
        return CryptoPrimitive.MAC
    if algorithm.startswith(("AES-", "ChaCha20-")):
        block = algorithm.endswith("-CBC")
        return CryptoPrimitive.BLOCK_CIPHER if block else CryptoPrimitive.AE
    if algorithm.startswith("ML-KEM-"):
        return CryptoPrimitive.KEM
    if "MLKEM" in algorithm or "SNTRUP" in algorithm:
        return CryptoPrimitive.COMBINER
    if len(uses) != 1:
        return CryptoPrimitive.OTHER
    if uses == {KEY_ESTABLISHMENT}:
        rsa = algorithm.startswith("RSA")
        return CryptoPrimitive.PKE if rsa else CryptoPrimitive.KEY_AGREE
    return {SIGNATURE: CryptoPrimitive.SIGNATURE, HASH: CryptoPrimitive.HASH}.get(
        *uses, CryptoPrimitive.UNKNOWN
    )


def _component(name: str, kind: CryptoPrimitive, vulnerable: str, items: list[Finding]):
    return Component(
        type=ComponentType.CRYPTOGRAPHIC_ASSET,
        name=name,
        bom_ref=f"crypto:{name}",
        crypto_properties=CryptoProperties(
            asset_type=CryptoAssetType.ALGORITHM,
            algorithm_properties=AlgorithmProperties(primitive=kind),
        ),
        evidence=ComponentEvidence(
            occurrences=[
                Occurrence(
                    bom_ref=f"crypto:{name}:{number}",
                    location=item.file,
                    line=item.line,
                    additional_context=f"kind={item.kind}; use={item.use}; "
                    f"confidence={item.confidence}" + (f"; {item.detail}" if item.detail else ""),
                )
                for number, item in enumerate(items, 1)
            ]
        ),
        properties=[Property(name=f"{PREFIX}quantum-vulnerable", value=vulnerable)],
    )


def build(result: Scan) -> Bom:
    by_name: dict[str, list[Finding]] = {}
    for finding in result.findings:
        by_name.setdefault(finding.algorithm or "", []).append(finding)
    unknown = by_name.pop("", [])
    components = [
        _component(
            name,
            primitive(name, {item.use for item in items}),
            str(is_quantum_vulnerable(name)).lower(),
            items,
        )
        for name, items in sorted(by_name.items())
    ]
    if unknown:
        components.append(_component("unidentified", CryptoPrimitive.UNKNOWN, "unknown", unknown))
    bom = Bom(components=components)
    bom.properties.add(Property(name=f"{PREFIX}complete", value="false"))
    bom.properties.add(
        Property(name=f"{PREFIX}files-not-analysed", value=str(len(not_analysed(result))))
    )
    return bom


def not_analysed(result: Scan) -> list[str]:
    return sorted({*result.no_detector, *(file for file, _ in result.skipped)})


def to_json(result: Scan) -> str:
    """Serialise and validate. An invalid document is an error, never an output."""
    text = JsonV1Dot7(build(result)).output_as_string(indent=2)
    error = JsonStrictValidator(SchemaVersion.V1_7).validate_str(text)
    if error:
        raise ValueError(f"CBOM does not match the CycloneDX 1.7 schema: {error}")
    return text + "\n"
