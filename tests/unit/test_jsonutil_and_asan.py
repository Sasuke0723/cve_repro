"""Unit tests for jsonutil and ASan parser/matcher."""

from __future__ import annotations

import pytest

from cve_repro import jsonutil
from cve_repro.verify.asan import (
    has_asan_diagnostic,
    parse_asan,
    parse_asan_frames,
    signature_matches,
)


def test_loads_strict_rejects_duplicate_keys_and_nan():
    with pytest.raises(jsonutil.StrictJsonError, match="duplicate"):
        jsonutil.loads_strict('{"a": 1, "a": 2}')
    with pytest.raises(jsonutil.StrictJsonError, match="non-finite"):
        jsonutil.loads_strict('{"a": NaN}')
    assert jsonutil.loads_strict('{"a": 1}') == {"a": 1}


def test_resolve_inside_rejects_traversal_and_symlinks(tmp_path):
    (tmp_path / "good.txt").write_text("ok\n", encoding="utf-8")
    assert jsonutil.resolve_inside(tmp_path, "good.txt") == (tmp_path / "good.txt").resolve()

    with pytest.raises(ValueError, match="stay inside"):
        jsonutil.resolve_inside(tmp_path, "../escape.txt")

    link = tmp_path / "link.txt"
    link.symlink_to(tmp_path / "good.txt")
    with pytest.raises(ValueError, match="symlink"):
        jsonutil.resolve_inside(tmp_path, "link.txt")


def test_parse_asan_and_strict_source_matching():
    log = (
        "==1234==ERROR: AddressSanitizer: heap-use-after-free on address 0x602000000010\n"
        "READ of size 4 at 0x602000000010 thread T0\n"
        "    #0 0x555555 in onig_new_deluxe /work/src/regparse.c:412\n"
        "    #1 0x555566 in main /work/harness.c:28\n"
    )
    assert has_asan_diagnostic(log) is True
    sig = parse_asan(log)
    assert sig is not None
    assert sig.error == "heap-use-after-free"
    assert sig.operation == "READ"
    assert sig.access_size == 4
    assert sig.function == "onig_new_deluxe"
    assert sig.source == "/work/src/regparse.c"

    frames = parse_asan_frames(log)
    assert len(frames) == 2
    assert frames[0].line == 412
    assert frames[1].function == "main"

    assert signature_matches(
        sig,
        {
            "error": "heap-use-after-free",
            "function": "onig_new_deluxe",
            "source": "src/regparse.c",
            "operation": "READ",
            "access_size": 4,
        },
    )
    assert not signature_matches(
        sig,
        {
            "error": "heap-use-after-free",
            "function": "onig_new_deluxe",
            "source": "src/regparse.c",
            "operation": "WRITE",
        },
    )
    # Forged relative directory prefix must not match a bare expected basename.
    forged = parse_asan(
        "ERROR: AddressSanitizer: heap-buffer-overflow\n"
        "    #0 0x1 in parse totally/elsewhere/parser.c:10\n"
    )
    assert not signature_matches(
        forged,
        {"error": "heap-buffer-overflow", "function": "parse", "source": "parser.c"},
    )
