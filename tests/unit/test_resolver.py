"""Unit tests for Phase 2 CVE auto-resolution (OSV -> GHSA -> CVEListV5 -> NVD) and SSRF guard."""

from __future__ import annotations

from collections.abc import Mapping
import json
from pathlib import Path
import socket
from typing import Any

import pytest

from cve_repro import cli
from cve_repro.intake import (
    AmbiguousResolutionError,
    ResolutionError,
    SSRFError,
    extract_commit_from_url,
    resolve_cve,
    validate_public_https_url,
)


def _fake_dns(ip: str):
    def _resolve(host: str, port: int, type: int = 0) -> list[Any]:  # noqa: A002, ARG001
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        return [(family, socket.SOCK_STREAM, 6, "", (ip, port))]

    return _resolve


def test_ssrf_guard_blocks_private_loopback_metadata_and_non_https():
    for bad_url, ip in (
        ("http://api.osv.dev/v1/vulns/CVE-2019-13224", "93.184.216.34"),
        ("https://user:pass@api.osv.dev/v1/vulns/CVE-2019-13224", "93.184.216.34"),
        ("https://api.osv.dev:8443/v1/vulns/CVE-2019-13224", "93.184.216.34"),
        ("https://127.0.0.1/secret", "127.0.0.1"),
        ("https://169.254.169.254/latest/meta-data/", "169.254.169.254"),
        ("https://internal.corp/api", "10.0.0.5"),
        ("https://lan.local/api", "192.168.1.10"),
        ("https://ipv6-loop.test/api", "::1"),
        ("https://mapped.test/api", "::ffff:127.0.0.1"),
    ):
        with pytest.raises(SSRFError):
            validate_public_https_url(bad_url, resolver=_fake_dns(ip))

    host, port, path_q, chosen = validate_public_https_url(
        "https://api.osv.dev/v1/vulns/CVE-2019-13224?x=1",
        resolver=_fake_dns("93.184.216.34"),
    )
    assert (host, port, path_q, chosen) == (
        "api.osv.dev",
        443,
        "/v1/vulns/CVE-2019-13224?x=1",
        "93.184.216.34",
    )


def test_extract_commit_from_forge_urls():
    c1 = extract_commit_from_url(
        "https://github.com/kkos/oniguruma/commit/0f7f61ed1b7b697e283e37bd2d731d0bd57adb55",
        source="osv",
    )
    assert c1 is not None
    assert c1.repo_url == "https://github.com/kkos/oniguruma"
    assert c1.fix_commit == "0f7f61ed1b7b697e283e37bd2d731d0bd57adb55"

    c2 = extract_commit_from_url(
        "https://gitlab.gnome.org/GNOME/libxml2/-/commit/abcdef1234567890abcdef1234567890abcdef12",
        source="nvd",
    )
    assert c2 is not None
    assert c2.repo_url == "https://gitlab.gnome.org/GNOME/libxml2"

    c3 = extract_commit_from_url(
        "https://git.savannah.gnu.org/cgit/libtasn1.git/commit/?id=1234567890abcdef",
        source="cvelistv5",
    )
    assert c3 is not None
    assert c3.fix_commit == "1234567890abcdef"


def test_resolve_cve_priority_osv_then_ghsa_then_pr_fallback():
    full_sha = "0f7f61ed1b7b697e283e37bd2d731d0bd57adb55"
    osv_doc = {
        "id": "CVE-2019-13224",
        "affected": [
            {
                "ranges": [
                    {
                        "type": "GIT",
                        "repo": "https://github.com/kkos/oniguruma.git",
                        "events": [{"introduced": "0"}, {"fixed": full_sha}],
                    }
                ]
            }
        ],
        "references": [
            {"url": f"https://github.com/kkos/oniguruma/commit/{full_sha[:10]}"}
        ],
    }

    def fetch_osv(url: str, _hdrs: Mapping[str, str] | None) -> Any:
        if "api.osv.dev" in url:
            return osv_doc
        return None

    resolved = resolve_cve("CVE-2019-13224", fetcher=fetch_osv)
    assert resolved.repo_url == "https://github.com/kkos/oniguruma"
    assert resolved.fix_commit == full_sha
    assert resolved.source_name == "osv"

    # Fallback to GHSA PR merge_commit_sha when OSV has no commit.
    pr_sha = "a" * 40

    def fetch_ghsa_pr(url: str, _hdrs: Mapping[str, str] | None) -> Any:
        if "api.osv.dev" in url:
            return None
        if "api.github.com/advisories" in url:
            return [
                {
                    "ghsa_id": "GHSA-1111-2222-3333",
                    "html_url": "https://github.com/advisories/GHSA-1111-2222-3333",
                    "references": ["https://github.com/org/lib/pull/42"],
                }
            ]
        if "api.github.com/repos/org/lib/pulls/42" in url:
            return {"merged": True, "merge_commit_sha": pr_sha}
        return None

    res_pr = resolve_cve("CVE-2024-11111", fetcher=fetch_ghsa_pr)
    assert res_pr.repo_url == "https://github.com/org/lib"
    assert res_pr.fix_commit == pr_sha

    # OSV FIX PR reference must take priority over cve-osv-conversion release-tag commits.
    release_sha = "9" * 40
    fix_pr_sha = "c" * 40

    def fetch_osv_release_vs_pr(url: str, _hdrs: Mapping[str, str] | None) -> Any:
        if "api.osv.dev" in url:
            return {
                "id": "CVE-2022-23852",
                "references": [
                    {"type": "FIX", "url": "https://github.com/libexpat/libexpat/pull/550"}
                ],
                "affected": [
                    {
                        "ranges": [
                            {
                                "type": "GIT",
                                "repo": "https://github.com/libexpat/libexpat",
                                "events": [{"introduced": "0"}, {"fixed": release_sha}],
                                "database_specific": {
                                    "extracted_events": [
                                        {"source": "CPE_RANGE", "range": [{"fixed": "2.4.4"}]}
                                    ]
                                },
                            }
                        ]
                    }
                ],
            }
        if "api.github.com/repos/libexpat/libexpat/pulls/550" in url:
            return {"merged": True, "merge_commit_sha": fix_pr_sha}
        return None

    res_expat = resolve_cve("CVE-2022-23852", fetcher=fetch_osv_release_vs_pr)
    assert res_expat.fix_commit == fix_pr_sha


def test_resolve_cve_fail_closed_on_missing_or_ambiguous(tmp_path: Path, capsys, monkeypatch):
    def fetch_ambiguous(url: str, _hdrs: Mapping[str, str] | None) -> Any:
        if "api.osv.dev" in url:
            return {
                "id": "CVE-2024-22222",
                "references": [
                    {"url": f"https://github.com/org/a/commit/{'1'*40}"},
                    {"url": f"https://github.com/org/b/commit/{'2'*40}"},
                ],
            }
        return None

    with pytest.raises(AmbiguousResolutionError) as exc_info:
        resolve_cve("CVE-2024-22222", fetcher=fetch_ambiguous)
    assert len(exc_info.value.candidates) == 2

    # Explicit --repo override disambiguates cleanly.
    disamb = resolve_cve(
        "CVE-2024-22222",
        repo_override="https://github.com/org/b",
        fetcher=fetch_ambiguous,
    )
    assert disamb.fix_commit == "2" * 40

    # No candidates -> fail-closed ResolutionError.
    with pytest.raises(ResolutionError):
        resolve_cve("CVE-2024-33333", fetcher=lambda _u, _h: None)

    # CLI `repro intake --cve ...` emits structured candidates JSON on ambiguity.
    monkeypatch.setattr(
        "cve_repro.intake.resolver.safe_https_get_json", fetch_ambiguous
    )
    rc = cli.main(["intake", "--cve", "CVE-2024-22222", "--out", str(tmp_path / "out")])
    assert rc == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert len(payload["candidates"]) == 2
