import json
from pathlib import Path

import jsonschema
import pytest
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7

from pqdocket.cbom import CbomError, import_cboms, load_cbom, report_to_cbom
from pqdocket.cli import main
from pqdocket.scanner import scan_path

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "cbom"
CDX = ROOT / "tests" / "fixtures" / "cyclonedx-schema"
ALL_CBOMS = sorted(FIXTURES.glob("*/*.json"))
CBOMKIT = sorted((FIXTURES / "cbomkit").glob("*.json"))


def _cdx17_validator() -> jsonschema.Draft7Validator:
    def load(name: str) -> dict:  # type: ignore[type-arg]
        return json.loads((CDX / name).read_text("utf-8"))
    bom = load("bom-1.7.schema.json")
    registry: Registry = Registry()  # type: ignore[type-arg]
    for name in ("cryptography-defs.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"):
        resource = Resource.from_contents(load(name), default_specification=DRAFT7)
        registry = registry.with_resource(f"http://cyclonedx.org/schema/{name}", resource)
    return jsonschema.Draft7Validator(bom, registry=registry,
                                      format_checker=jsonschema.FormatChecker())


def _crypto_count(path: Path) -> int:
    def walk(items: list) -> int:  # type: ignore[type-arg]
        return sum((c.get("type") == "cryptographic-asset") + walk(c.get("components", []))
                   for c in items)
    return walk(json.loads(path.read_text("utf-8")).get("components", []))


def test_fixture_set_covers_two_sources_and_both_spec_versions() -> None:
    assert len(CBOMKIT) == 3
    assert {load_cbom(p)[0].source_format for p in ALL_CBOMS} == {"CycloneDX 1.6", "CycloneDX 1.7"}


@pytest.mark.parametrize("path", ALL_CBOMS, ids=lambda p: p.name)
def test_imports_every_crypto_asset(path: Path) -> None:
    source, records = load_cbom(path)
    assert len(records) == source.crypto_assets == _crypto_count(path) > 0


@pytest.mark.parametrize("path", ALL_CBOMS, ids=lambda p: p.name)
def test_every_record_has_provenance_and_keeps_its_source(path: Path) -> None:
    source, records = load_cbom(path)
    originals = json.loads(path.read_text("utf-8"))["components"]
    for record in records:
        p = record.provenance
        assert p.method == "imported" and p.source_sha256 == source.sha256
        assert p.source_format == source.source_format and p.source_file == str(path)
        assert record.source_component in originals or record.source_component.get("bom-ref")
    assert len({r.record_id for r in records}) == len(records)


def test_cbomkit_occurrences_and_dependency_links() -> None:
    _, records = load_cbom(FIXTURES / "cbomkit" / "kafka-cbom.json")
    assert all(r.occurrences for r in records)
    keys = [r for r in records if r.asset_type == "related-crypto-material"]
    linked = [k for k in keys if k.related_refs]
    assert linked and all(k.classification_basis.startswith("derived from") or
                          k.quantum_relevance == "unknown" for k in linked)


def test_classification_from_algorithm_family() -> None:
    _, records = load_cbom(FIXTURES / "cyclonedx-examples" / "algorithm.json")
    by_family = {r.algorithm_family: r.quantum_relevance for r in records if r.algorithm_family}
    assert by_family == {
        "AES": "quantum_security_margin_assessment",
        "RSASSA-PKCS1": "vulnerable_to_large_scale_shor",
        "ECDH": "vulnerable_to_large_scale_shor",
        "ML-KEM": "standardized_pqc_candidate",
    }


def test_composite_assets_inherit_from_referenced_algorithms() -> None:
    _, records = load_cbom(FIXTURES / "cyclonedx-examples" / "protocol.json")
    tls = next(r for r in records if r.asset_type == "protocol")
    cert = next(r for r in records if r.asset_type == "certificate")
    assert tls.quantum_relevance == cert.quantum_relevance == "vulnerable_to_large_scale_shor"
    assert tls.related_refs and tls.classification_basis.startswith("derived from")


def test_pqc_is_never_classed_as_vulnerable_and_unknown_is_kept() -> None:
    inventory = import_cboms(ALL_CBOMS)
    for record in inventory.records:
        if record.algorithm_family in {"ML-KEM", "ML-DSA", "SLH-DSA"}:
            assert record.quantum_relevance == "standardized_pqc_candidate"
    data = inventory.to_dict()
    assert data["summary"]["unknown"] > 0  # e.g. bare "TLS" or unlinked keys stay unknown
    assert data["summary"]["records"] == sum(_crypto_count(p) for p in ALL_CBOMS)


def test_inventory_validates_against_schema() -> None:
    schema = json.loads((ROOT / "schemas" / "inventory.schema.json").read_text("utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    data = import_cboms(ALL_CBOMS).to_dict()
    jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker()).validate(data)


def _sample_scan(tmp_path: Path):  # type: ignore[no-untyped-def]
    (tmp_path / "crypto.py").write_text(
        'k = RSA.generate(3072)\nalg = "ML-KEM-768"\ngroup = "X25519MLKEM768"\n'
        'sig = Signature.getInstance("SHA256withECDSA")\nc = AES.new(key, AES.MODE_GCM)\n',
        encoding="utf-8")
    (tmp_path / "Dockerfile").write_text("FROM x\n", encoding="utf-8")
    return scan_path(tmp_path)


def test_exported_cbom_validates_against_official_cyclonedx_17(tmp_path: Path) -> None:
    cbom = report_to_cbom(_sample_scan(tmp_path))
    _cdx17_validator().validate(cbom)
    assert cbom["specVersion"] == "1.7"
    assert all(c["type"] == "cryptographic-asset" for c in cbom["components"])


def test_export_is_deterministic_for_the_same_scan(tmp_path: Path) -> None:
    report = _sample_scan(tmp_path)
    assert report_to_cbom(report) == report_to_cbom(report)


def test_round_trip_keeps_every_finding(tmp_path: Path) -> None:
    report = _sample_scan(tmp_path)
    out = tmp_path / "out.cdx.json"
    out.write_text(json.dumps(report_to_cbom(report)), encoding="utf-8")
    _, records = load_cbom(out)
    exported = {(o.location, o.line, r.name, r.quantum_relevance)
                for r in records for o in r.occurrences}
    original = {(f.evidence.path, f.evidence.line_start, f.algorithm_family, f.quantum_relevance)
                for f in report.findings}
    assert exported == original
    assert all(r.classification_basis == "pqdocket:quantum_relevance property" for r in records)


@pytest.mark.parametrize("content,message", [
    (b"\xff\xfenot json", "not valid JSON"),
    (b"[1, 2]", "not a CycloneDX document"),
    (b'{"bomFormat": "SPDX"}', "not a CycloneDX document"),
    (b'{"bomFormat": "CycloneDX", "specVersion": "1.4"}', "1.4 not supported"),
    (b'{"bomFormat": "CycloneDX", "specVersion": "1.7", "components": {}}', "must be a list"),
])
def test_malformed_input_fails_clearly(tmp_path: Path, content: bytes, message: str) -> None:
    bad = tmp_path / "bad.json"
    bad.write_bytes(content)
    with pytest.raises(CbomError, match=message):
        load_cbom(bad)


def test_odd_but_valid_shapes_do_not_crash(tmp_path: Path) -> None:
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.7", "components": [
        {"type": "cryptographic-asset", "name": "x", "cryptoProperties": "oops"},
        {"type": "cryptographic-asset", "evidence": {"occurrences": [{"line": 3}, "bad"]}},
        {"type": "library", "name": "lib", "components": [
            {"type": "cryptographic-asset", "name": "ML-DSA-65",
             "cryptoProperties": {"assetType": "algorithm"}}]},
    ], "dependencies": "nope", "metadata": {"tools": [{"name": "legacy", "version": "1"}]}}
    path = tmp_path / "odd.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    source, records = load_cbom(path)
    assert source.tools == ("legacy 1",)
    assert [r.quantum_relevance for r in records] == ["unknown", "unknown",
                                                      "standardized_pqc_candidate"]


def test_cli_import_and_cbom_export(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _sample_scan(tmp_path)
    cbom_path, inv_path = tmp_path / "scan.cdx.json", tmp_path / "inventory.json"
    assert main(["scan", str(tmp_path), "--format", "cbom", "--output", str(cbom_path)]) == 0
    assert main(["import", str(cbom_path), str(CBOMKIT[0]), "--output", str(inv_path)]) == 0
    inventory = json.loads(inv_path.read_text("utf-8"))
    assert len(inventory["sources"]) == 2
    bad = tmp_path / "bad.json"
    bad.write_text("{}", encoding="utf-8")
    assert main(["import", str(bad)]) == 2
    assert "pqdocket: import:" in capsys.readouterr().err
