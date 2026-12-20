"""Hostile single-line files must not make a scan or check take super-linear time (DDC audit 2026-12-20)."""
import time

import pytest

from pqdocket.evidence import BUILD_PATTERNS
from pqdocket.rules import rules_for_line
from pqdocket.scanner import MAX_FILE_BYTES

HOSTILE = ["genpkey ", "ssh-keygen ", "openssl req ", "openssl genpkey -algorithm "]


@pytest.mark.parametrize("unit", HOSTILE)
def test_scan_rules_linear_on_hostile_line(unit: str) -> None:
    line = unit * (MAX_FILE_BYTES // len(unit))
    start = time.perf_counter()
    list(rules_for_line(line))
    assert time.perf_counter() - start < 5, "rule matching is not linear for " + repr(unit)


@pytest.mark.parametrize("unit", HOSTILE)
def test_check_build_patterns_linear_on_hostile_line(unit: str) -> None:
    line = unit * (MAX_FILE_BYTES // len(unit))
    start = time.perf_counter()
    for pattern, _label, _certain in BUILD_PATTERNS:
        pattern.search(line)
    assert time.perf_counter() - start < 5, "build-file check is not linear for " + repr(unit)


@pytest.mark.parametrize("line,rule", [
    ("openssl genpkey -algorithm RSA -out k.pem", "PQC-GEN-001"),
    ("ssh-keygen -q -N '' -t rsa -b 4096 -f id", "PQC-GEN-001"),
    ("openssl genpkey -out k.pem -algorithm ED25519", "PQC-GEN-002"),
    ("ssh-keygen -t ed25519", "PQC-GEN-002"),
    ("openssl genpkey -genparam -algorithm DHX -out p.pem", "PQC-GEN-003"),
])
def test_real_command_lines_still_match(line: str, rule: str) -> None:
    assert rule in {r.rule_id for r in rules_for_line(line)}


def test_window_is_512_characters() -> None:
    assert "PQC-GEN-001" in {r.rule_id for r in rules_for_line("genpkey " + "x" * 500 + " -algorithm RSA")}
    assert "PQC-GEN-001" not in {r.rule_id for r in rules_for_line("genpkey " + "x" * 600 + " -algorithm RSA")}
