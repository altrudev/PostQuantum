import json
from pathlib import Path

import jsonschema
import pytest

from pqdocket.rules import RULES
from pqdocket.scanner import SCHEMA_VERSION, scan_path

SCHEMA = json.loads(
    (Path(__file__).resolve().parents[1] / "schemas" / "scan-report.schema.json").read_text("utf-8")
)
FINDING = SCHEMA["$defs"]["finding"]["properties"]


def _report(tmp_path: Path) -> dict:  # type: ignore[type-arg]
    (tmp_path / "a.py").write_text("RSA ML-KEM-768 Kyber768 FN-DSA-512 AES SHA-256\n", "utf-8")
    (tmp_path / "Dockerfile").write_text("FROM x\n", "utf-8")
    return scan_path(tmp_path).to_dict()


def test_schema_is_valid_draft_2020_12() -> None:
    jsonschema.Draft202012Validator.check_schema(SCHEMA)


def test_report_validates_against_schema(tmp_path: Path) -> None:
    report = _report(tmp_path)
    jsonschema.Draft202012Validator(SCHEMA, format_checker=jsonschema.FormatChecker()).validate(report)
    assert report["schema_version"] == SCHEMA_VERSION


def test_schema_rejects_unknown_severity(tmp_path: Path) -> None:
    report = _report(tmp_path)
    report["findings"][0]["severity"] = "critical"
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(report, SCHEMA)


@pytest.mark.parametrize("field", ["category", "quantum_relevance", "severity"])
def test_every_rule_value_is_allowed_by_schema(field: str) -> None:
    allowed = set(FINDING[field]["enum"])
    assert {getattr(rule, field) for rule in RULES} <= allowed


def test_rule_ids_are_unique() -> None:
    ids = [rule.rule_id for rule in RULES]
    assert len(ids) == len(set(ids))
