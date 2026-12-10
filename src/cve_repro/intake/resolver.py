"""Auto-resolve ``--cve CVE-XXXX-YYYY`` to ``(repo_url, fix_commit)`` with SSRF protection.

Resolution priority (§6 Phase 2):
1. OSV.dev (``https://api.osv.dev/v1/vulns/<CVE>``)
2. GitHub Security Advisories / GHSA (``https://api.github.com/advisories?cve_id=<CVE>``)
3. CVEListV5 (official CVEProject JSON) and NVD 2.0 API

Fail-closed policy:
- Missing fix commit or multiple ambiguous ``(repo, fix_commit)`` candidates raise
  ``ResolutionError`` / ``AmbiguousResolutionError`` with the candidate list so the
  caller can confirm explicitly via ``--repo`` / ``--fix-commit`` / ``--vuln-commit``.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
import http.client
import ipaddress
import os
import re
import socket
import ssl
from typing import Any, Final
from urllib.parse import urljoin, urlparse

from cve_repro import jsonutil

MAX_REDIRECTS: Final[int] = 5
MAX_RESPONSE_BYTES: Final[int] = 4 * 1024 * 1024
HTTP_TIMEOUT_SECONDS: Final[float] = 15.0
USER_AGENT: Final[str] = "cve-repro/0.1 (+https://github.com/Sasuke0723/cve_repro)"

_CVE_RE: Final[re.Pattern[str]] = re.compile(r"CVE-([0-9]{4})-([0-9]{4,})")
_HEX_SHA_RE: Final[re.Pattern[str]] = re.compile(r"[0-9a-fA-F]{7,64}")

# Known forge commit URL patterns (GitHub, GitLab, Bitbucket, cgit/gitweb).
_GITHUB_COMMIT_RE: Final[re.Pattern[str]] = re.compile(
    r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/commit/([0-9a-fA-F]{7,40})(?:[/?#].*)?$"
)
_GITHUB_PR_RE: Final[re.Pattern[str]] = re.compile(
    r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/pull/([0-9]+)(?:/commits/([0-9a-fA-F]{7,40}))?(?:[/?#].*)?$"
)
_GITLAB_COMMIT_RE: Final[re.Pattern[str]] = re.compile(
    r"^https://([A-Za-z0-9.-]*gitlab[A-Za-z0-9.-]*)/(.+?)/-/commit/([0-9a-fA-F]{7,40})(?:[/?#].*)?$"
)
_CGIT_COMMIT_RE: Final[re.Pattern[str]] = re.compile(
    r"^(https://[^/]+(?:/[^?#]+)?)/commit/\?.*?\bid=([0-9a-fA-F]{7,40})\b"
)


class SSRFError(ValueError):
    """Outbound HTTPS request was rejected by SSRF guard."""


class ResolutionError(ValueError):
    """CVE auto-resolution could not determine a unique (repo, fix_commit)."""

    def __init__(
        self,
        message: str,
        *,
        candidates: tuple[CommitCandidate, ...] = (),
        references: tuple[str, ...] = (),
    ) -> None:
        super().__init__(message)
        self.candidates = candidates
        self.references = references


class AmbiguousResolutionError(ResolutionError):
    """Multiple distinct (repo, fix_commit) candidates matched; manual override required."""


@dataclass(frozen=True)
class CommitCandidate:
    repo_url: str
    fix_commit: str
    source: str
    reference_url: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "repo_url": self.repo_url,
            "fix_commit": self.fix_commit,
            "source": self.source,
            "reference_url": self.reference_url,
        }


@dataclass(frozen=True)
class ResolvedCVE:
    cve_id: str
    repo_url: str
    fix_commit: str
    source_name: str
    source_url: str
    advisory_license: str
    advisory_doc: dict[str, Any]
    candidates: tuple[CommitCandidate, ...]


JsonFetcher = Callable[[str, Mapping[str, str] | None], Any]


_FORBIDDEN_HOSTNAMES: Final[frozenset[str]] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata",
    }
)
_FORBIDDEN_HOST_SUFFIXES: Final[tuple[str, ...]] = (
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
)


def _check_ip_public(raw_ip: str) -> None:
    ip = ipaddress.ip_address(raw_ip)
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        raise SSRFError(f"blocked non-public destination IP: {ip}")


def _validate_https_url_syntax(url: str) -> tuple[str, int, str]:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise SSRFError(f"only https:// URLs are allowed, got {url!r}")
    if parsed.username or parsed.password:
        raise SSRFError("URL credentials are not allowed")
    host = parsed.hostname
    if not host:
        raise SSRFError(f"URL has no hostname: {url!r}")
    lower_host = host.rstrip(".").lower()
    if lower_host in _FORBIDDEN_HOSTNAMES or lower_host.endswith(
        _FORBIDDEN_HOST_SUFFIXES
    ):
        raise SSRFError(f"blocked non-public destination host: {host!r}")
    port = parsed.port or 443
    if port != 443:
        raise SSRFError(f"only port 443 is allowed for HTTPS resolution, got {port}")

    # Direct IP literal check before any DNS or proxy tunnel.
    try:
        _check_ip_public(host)
    except ValueError:
        pass

    path_query = parsed.path or "/"
    if parsed.query:
        path_query = f"{path_query}?{parsed.query}"
    return host, port, path_query


def validate_public_https_url(
    url: str,
    *,
    resolver: Callable[..., list[Any]] | None = None,
) -> tuple[str, int, str, str]:
    """Validate HTTPS-only URL and verify all DNS A/AAAA answers are globally routable."""
    host, port, path_query = _validate_https_url_syntax(url)

    dns_fn = resolver if resolver is not None else socket.getaddrinfo
    try:
        infos = dns_fn(host, port, type=socket.SOCK_STREAM)
    except OSError as error:
        raise SSRFError(f"DNS resolution failed for {host!r}: {error}") from error
    if not infos:
        raise SSRFError(f"DNS returned no addresses for {host!r}")

    chosen_ip: str | None = None
    for info in infos:
        sockaddr = info[4]
        raw_ip = str(sockaddr[0])
        _check_ip_public(raw_ip)
        if chosen_ip is None:
            chosen_ip = raw_ip
    assert chosen_ip is not None
    return host, port, path_query, chosen_ip


def _configured_https_proxy(host: str) -> tuple[str, int] | None:
    proxy_url = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
    if not proxy_url:
        return None
    no_proxy = os.environ.get("NO_PROXY") or os.environ.get("no_proxy") or ""
    lower_host = host.lower()
    for entry in (item.strip().lower() for item in no_proxy.split(",") if item.strip()):
        if entry == "*" or lower_host == entry or lower_host.endswith("." + entry.lstrip(".")):
            return None
    parsed = urlparse(proxy_url if "://" in proxy_url else f"http://{proxy_url}")
    if parsed.hostname:
        return parsed.hostname, parsed.port or 8080
    return None


def _connect_pinned_https(
    host: str, port: int, pinned_ip: str, timeout: float
) -> http.client.HTTPSConnection:
    """Connect directly to the already-validated IP with SNI & cert verification for ``host``."""
    ctx = ssl.create_default_context()

    class _PinnedHTTPSConnection(http.client.HTTPSConnection):
        def connect(self) -> None:
            sock = socket.create_connection((pinned_ip, self.port), self.timeout)
            self.sock = ctx.wrap_socket(sock, server_hostname=host)

    return _PinnedHTTPSConnection(host, port=port, timeout=timeout, context=ctx)


def _connect_proxied_https(
    proxy_host: str, proxy_port: int, target_host: str, target_port: int, timeout: float
) -> http.client.HTTPSConnection:
    ctx = ssl.create_default_context()
    conn = http.client.HTTPSConnection(
        proxy_host, port=proxy_port, timeout=timeout, context=ctx
    )
    conn.set_tunnel(target_host, target_port)
    return conn


def safe_https_get_json(
    url: str,
    headers: Mapping[str, str] | None = None,
    *,
    timeout: float = HTTP_TIMEOUT_SECONDS,
    max_bytes: int = MAX_RESPONSE_BYTES,
    max_redirects: int = MAX_REDIRECTS,
) -> Any:
    """Fetch a JSON document over HTTPS with strict per-hop SSRF, redirect, and size caps."""
    current = url
    req_headers: dict[str, str] = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json",
    }
    if headers:
        req_headers.update(headers)

    for _hop in range(max_redirects + 1):
        host, port, path_query = _validate_https_url_syntax(current)
        proxy = _configured_https_proxy(host)
        if proxy is not None:
            conn = _connect_proxied_https(proxy[0], proxy[1], host, port, timeout)
        else:
            host, port, path_query, pinned_ip = validate_public_https_url(current)
            conn = _connect_pinned_https(host, port, pinned_ip, timeout)
        try:
            conn.request("GET", path_query, headers=req_headers)
            resp = conn.getresponse()
            if resp.status in (301, 302, 303, 307, 308):
                location = resp.getheader("Location")
                resp.read(1024)
                if not location:
                    raise ResolutionError(f"redirect without Location from {current}")
                current = urljoin(current, location)
                continue
            if resp.status == 404:
                return None
            if resp.status != 200:
                raise ResolutionError(
                    f"HTTP {resp.status} while fetching {current}"
                )
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ResolutionError(
                        f"response from {current} exceeded {max_bytes} byte cap"
                    )
                chunks.append(chunk)
            payload = b"".join(chunks)
            return jsonutil.loads_strict(payload)
        finally:
            conn.close()
    raise ResolutionError(f"exceeded maximum {max_redirects} redirects for {url}")


def normalize_repo_url(url: str) -> str:
    """Normalize a Git repository HTTPS URL for deduplication."""
    cleaned = url.strip().rstrip("/")
    if cleaned.endswith(".git"):
        cleaned = cleaned[:-4]
    parsed = urlparse(cleaned)
    if parsed.scheme == "https" and parsed.hostname:
        host = parsed.hostname.lower()
        path = parsed.path.rstrip("/")
        if host == "github.com":
            parts = [p for p in path.split("/") if p]
            if len(parts) >= 2:
                return f"https://github.com/{parts[0]}/{parts[1]}"
        return f"https://{host}{path}"
    return cleaned


def _repo_key(url: str) -> str:
    return normalize_repo_url(url).lower()


def extract_commit_from_url(url: str, *, source: str) -> CommitCandidate | None:
    """Extract ``(repo_url, fix_commit)`` from a known Git forge commit URL."""
    text = url.strip()
    m = _GITHUB_COMMIT_RE.fullmatch(text)
    if m:
        owner, repo, sha = m.group(1), m.group(2), m.group(3).lower()
        if repo.endswith(".git"):
            repo = repo[:-4]
        return CommitCandidate(
            repo_url=f"https://github.com/{owner}/{repo}",
            fix_commit=sha,
            source=source,
            reference_url=text,
        )
    m = _GITHUB_PR_RE.fullmatch(text)
    if m and m.group(4):
        owner, repo, sha = m.group(1), m.group(2), m.group(4).lower()
        return CommitCandidate(
            repo_url=f"https://github.com/{owner}/{repo}",
            fix_commit=sha,
            source=source,
            reference_url=text,
        )
    m = _GITLAB_COMMIT_RE.fullmatch(text)
    if m:
        host, proj, sha = m.group(1).lower(), m.group(2).strip("/"), m.group(3).lower()
        return CommitCandidate(
            repo_url=f"https://{host}/{proj}",
            fix_commit=sha,
            source=source,
            reference_url=text,
        )
    m = _CGIT_COMMIT_RE.search(text)
    if m:
        repo_base, sha = m.group(1).rstrip("/"), m.group(2).lower()
        return CommitCandidate(
            repo_url=repo_base,
            fix_commit=sha,
            source=source,
            reference_url=text,
        )
    return None


def _extract_github_pr_urls(urls: list[str]) -> list[tuple[str, str, str, str]]:
    prs: list[tuple[str, str, str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for url in urls:
        m = _GITHUB_PR_RE.fullmatch(url.strip())
        if m and not m.group(4):
            key = (m.group(1).lower(), m.group(2).lower(), m.group(3))
            if key not in seen:
                seen.add(key)
                prs.append((m.group(1), m.group(2), m.group(3), url.strip()))
    return prs


def _parse_osv(
    doc: Mapping[str, Any],
) -> tuple[list[CommitCandidate], list[CommitCandidate], list[str], list[str]]:
    """Return ``(exact_candidates, release_tag_candidates, fix_refs, all_refs)``."""
    exact_candidates: list[CommitCandidate] = []
    release_candidates: list[CommitCandidate] = []
    fix_refs: list[str] = []
    refs: list[str] = []

    for aff in doc.get("affected", []) or []:
        if not isinstance(aff, Mapping):
            continue
        for rng in aff.get("ranges", []) or []:
            if not isinstance(rng, Mapping) or rng.get("type") != "GIT":
                continue
            repo = rng.get("repo")
            if not isinstance(repo, str) or not repo.startswith("https://"):
                continue
            norm_repo = normalize_repo_url(repo)
            db_spec = rng.get("database_specific")
            # Google's cve-osv-conversion maps CPE/description version ranges (e.g.
            # "before 2.4.4") to release-tag commits and annotates `extracted_events`.
            # Those commits are often version-bump/release merges whose parent already
            # contains the actual security fix, so exact FIX commits/PRs take priority.
            is_release_converted = isinstance(db_spec, Mapping) and bool(
                db_spec.get("extracted_events")
            )
            bucket = release_candidates if is_release_converted else exact_candidates
            for event in rng.get("events", []) or []:
                if isinstance(event, Mapping):
                    fixed = event.get("fixed")
                    if isinstance(fixed, str) and _HEX_SHA_RE.fullmatch(fixed.strip()):
                        bucket.append(
                            CommitCandidate(
                                repo_url=norm_repo,
                                fix_commit=fixed.strip().lower(),
                                source="osv-release" if is_release_converted else "osv",
                                reference_url=f"{norm_repo}/commit/{fixed.strip().lower()}",
                            )
                        )

    for ref in doc.get("references", []) or []:
        if isinstance(ref, Mapping) and isinstance(ref.get("url"), str):
            url = ref["url"].strip()
            refs.append(url)
            if str(ref.get("type", "")).upper() == "FIX":
                fix_refs.append(url)
            cand = extract_commit_from_url(url, source="osv")
            if cand is not None:
                exact_candidates.append(cand)

    return exact_candidates, release_candidates, fix_refs, refs


def _parse_ghsa(docs: Any) -> tuple[list[CommitCandidate], list[str], dict[str, Any] | None, str | None]:
    items = docs if isinstance(docs, list) else ([docs] if isinstance(docs, dict) else [])
    candidates: list[CommitCandidate] = []
    refs: list[str] = []
    primary_doc: dict[str, Any] | None = None
    primary_url: str | None = None
    for item in items:
        if not isinstance(item, Mapping):
            continue
        if primary_doc is None:
            primary_doc = dict(item)
            html_url = item.get("html_url")
            if isinstance(html_url, str) and html_url.startswith("https://"):
                primary_url = html_url
        for ref in item.get("references", []) or []:
            url: str | None = None
            if isinstance(ref, str):
                url = ref.strip()
            elif isinstance(ref, Mapping) and isinstance(ref.get("url"), str):
                url = ref["url"].strip()
            if url:
                refs.append(url)
                cand = extract_commit_from_url(url, source="ghsa")
                if cand is not None:
                    candidates.append(cand)
    return candidates, refs, primary_doc, primary_url


def _parse_cvelist_v5(doc: Mapping[str, Any]) -> tuple[list[CommitCandidate], list[str]]:
    candidates: list[CommitCandidate] = []
    refs: list[str] = []
    containers = doc.get("containers")
    if not isinstance(containers, Mapping):
        return candidates, refs
    sections: list[Mapping[str, Any]] = []
    cna = containers.get("cna")
    if isinstance(cna, Mapping):
        sections.append(cna)
    for adp in containers.get("adp", []) or []:
        if isinstance(adp, Mapping):
            sections.append(adp)
    for sec in sections:
        for ref in sec.get("references", []) or []:
            if isinstance(ref, Mapping) and isinstance(ref.get("url"), str):
                url = ref["url"].strip()
                refs.append(url)
                cand = extract_commit_from_url(url, source="cvelistv5")
                if cand is not None:
                    candidates.append(cand)
    return candidates, refs


def _parse_nvd(doc: Mapping[str, Any]) -> tuple[list[CommitCandidate], list[str]]:
    candidates: list[CommitCandidate] = []
    refs: list[str] = []
    for vuln in doc.get("vulnerabilities", []) or []:
        if not isinstance(vuln, Mapping):
            continue
        cve = vuln.get("cve")
        if not isinstance(cve, Mapping):
            continue
        for ref in cve.get("references", []) or []:
            if isinstance(ref, Mapping) and isinstance(ref.get("url"), str):
                url = ref["url"].strip()
                refs.append(url)
                cand = extract_commit_from_url(url, source="nvd")
                if cand is not None:
                    candidates.append(cand)
    return candidates, refs


def deduplicate_candidates(
    candidates: list[CommitCandidate],
) -> tuple[CommitCandidate, ...]:
    """Deduplicate ``(repo, commit)`` pairs, collapsing short SHAs into matching full SHAs."""
    by_repo: dict[str, list[CommitCandidate]] = {}
    for cand in candidates:
        by_repo.setdefault(_repo_key(cand.repo_url), []).append(cand)

    result: list[CommitCandidate] = []
    for _rkey, group in sorted(by_repo.items()):
        # Sort longest SHA first so short prefixes collapse cleanly into full 40-char SHAs.
        ordered = sorted(group, key=lambda c: (-len(c.fix_commit), c.fix_commit))
        kept: list[CommitCandidate] = []
        for item in ordered:
            if any(
                existing.fix_commit.startswith(item.fix_commit)
                or item.fix_commit.startswith(existing.fix_commit)
                for existing in kept
            ):
                continue
            kept.append(item)
        result.extend(kept)
    return tuple(result)


def _github_headers() -> dict[str, str]:
    headers = {"Accept": "application/vnd.github+json"}
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _cvelist_v5_url(cve_id: str) -> str:
    m = _CVE_RE.fullmatch(cve_id)
    assert m is not None
    year, seq = m.group(1), m.group(2)
    bucket = f"{seq[:-3]}xxx" if len(seq) > 3 else "0xxx"
    return (
        f"https://raw.githubusercontent.com/CVEProject/cvelistV5/main/"
        f"cves/{year}/{bucket}/{cve_id}.json"
    )


def resolve_cve(
    cve_id: str,
    *,
    repo_override: str | None = None,
    fix_commit_override: str | None = None,
    fetcher: JsonFetcher | None = None,
) -> ResolvedCVE:
    """Resolve ``cve_id`` across OSV -> GHSA -> CVEListV5 -> NVD (fail-closed)."""
    cve = jsonutil.require_text(cve_id, "cve_id").upper()
    if not _CVE_RE.fullmatch(cve):
        raise ResolutionError(f"invalid CVE ID: {cve!r}")

    fetch = fetcher if fetcher is not None else safe_https_get_json
    all_refs: list[str] = []
    gh_headers = _github_headers()

    sources: list[tuple[str, str, str, dict[str, str] | None]] = [
        ("osv", f"https://api.osv.dev/v1/vulns/{cve}", "CC-BY-4.0", None),
        (
            "ghsa",
            f"https://api.github.com/advisories?cve_id={cve}",
            "CC-BY-4.0",
            gh_headers,
        ),
        ("cvelistv5", _cvelist_v5_url(cve), "CC0-1.0", None),
        (
            "nvd",
            f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}",
            "Public-Domain",
            None,
        ),
    ]

    primary_advisory: dict[str, Any] | None = None
    primary_source_name = "osv"
    primary_source_url = f"https://osv.dev/vulnerability/{cve}"
    primary_license = "CC-BY-4.0"
    found_candidates: list[CommitCandidate] = []
    release_fallback_candidates: list[CommitCandidate] = []
    priority_fix_refs: list[str] = []

    def _resolve_pr_refs(ref_urls: list[str]) -> list[CommitCandidate]:
        pr_cands: list[CommitCandidate] = []
        for owner, repo, pr_num, pr_url in _extract_github_pr_urls(ref_urls)[:3]:
            api_url = f"https://api.github.com/repos/{owner}/{repo}/pulls/{pr_num}"
            try:
                pr_doc = fetch(api_url, gh_headers)
            except (SSRFError, ResolutionError, jsonutil.StrictJsonError, OSError):
                continue
            if isinstance(pr_doc, Mapping):
                merge_sha = pr_doc.get("merge_commit_sha")
                if (
                    pr_doc.get("merged") is True
                    and isinstance(merge_sha, str)
                    and _HEX_SHA_RE.fullmatch(merge_sha)
                ):
                    pr_cands.append(
                        CommitCandidate(
                            repo_url=f"https://github.com/{owner}/{repo}",
                            fix_commit=merge_sha.lower(),
                            source="github-pr",
                            reference_url=pr_url,
                        )
                    )
        return pr_cands

    for name, url, license_name, headers in sources:
        try:
            doc = fetch(url, headers)
        except (SSRFError, ResolutionError, jsonutil.StrictJsonError, OSError):
            continue
        if doc is None:
            continue

        cands: list[CommitCandidate] = []
        refs: list[str] = []
        source_advisory: dict[str, Any] | None = None
        source_html_url = url

        if name == "osv" and isinstance(doc, Mapping):
            exact_cands, rel_cands, fix_refs, refs = _parse_osv(doc)
            cands = exact_cands
            release_fallback_candidates.extend(rel_cands)
            priority_fix_refs.extend(fix_refs)
            if not cands and fix_refs:
                cands = _resolve_pr_refs(fix_refs)
            source_advisory = dict(doc)
            source_html_url = f"https://osv.dev/vulnerability/{cve}"
        elif name == "ghsa":
            cands, refs, ghsa_doc, ghsa_url = _parse_ghsa(doc)
            source_advisory = ghsa_doc
            if ghsa_url:
                source_html_url = ghsa_url
        elif name == "cvelistv5" and isinstance(doc, Mapping):
            cands, refs = _parse_cvelist_v5(doc)
            source_advisory = dict(doc)
            source_html_url = url
        elif name == "nvd" and isinstance(doc, Mapping):
            cands, refs = _parse_nvd(doc)
            source_advisory = dict(doc)
            source_html_url = f"https://nvd.nist.gov/vuln/detail/{cve}"

        all_refs.extend(refs)
        if primary_advisory is None and source_advisory is not None:
            primary_advisory = source_advisory
            primary_source_name = name
            primary_source_url = source_html_url
            primary_license = license_name

        if cands:
            found_candidates.extend(cands)
            # Priority order: once a higher-priority authoritative source yields exact fix
            # commits/PRs, prefer its advisory snapshot and stop querying lower-priority APIs.
            if source_advisory is not None:
                primary_advisory = source_advisory
                primary_source_name = name
                primary_source_url = source_html_url
                primary_license = license_name
            break

    # PR fallback across all collected references when no direct commit URL was found.
    if not found_candidates and all_refs:
        found_candidates.extend(_resolve_pr_refs(priority_fix_refs or all_refs))

    # Last-resort fallback to OSV version-converted release tag commit if no exact fix commit/PR exists.
    if not found_candidates and release_fallback_candidates:
        found_candidates.extend(release_fallback_candidates)

    unique = deduplicate_candidates(found_candidates)

    # Apply manual overrides / filters when caller supplies --repo or --fix-commit.
    if repo_override and fix_commit_override:
        advisory_payload = primary_advisory or {
            "cve_id": cve,
            "source_url": primary_source_url,
            "repository": repo_override,
            "fixed_commit": fix_commit_override,
        }
        return ResolvedCVE(
            cve_id=cve,
            repo_url=repo_override,
            fix_commit=fix_commit_override,
            source_name=primary_source_name,
            source_url=primary_source_url,
            advisory_license=primary_license,
            advisory_doc=advisory_payload,
            candidates=unique,
        )

    filtered = list(unique)
    if repo_override:
        target_key = _repo_key(repo_override)
        filtered = [c for c in filtered if _repo_key(c.repo_url) == target_key]
    if fix_commit_override:
        prefix = fix_commit_override.strip().lower()
        filtered = [
            c
            for c in filtered
            if c.fix_commit.startswith(prefix) or prefix.startswith(c.fix_commit)
        ]

    if not filtered:
        raise ResolutionError(
            f"could not auto-resolve a unique fix commit for {cve}; "
            "specify --repo and --fix-commit explicitly",
            candidates=unique,
            references=tuple(sorted(set(all_refs))[:20]),
        )

    if len(filtered) > 1:
        summary = "; ".join(f"{c.repo_url} @ {c.fix_commit} ({c.source})" for c in filtered)
        raise AmbiguousResolutionError(
            f"multiple fix commit candidates found for {cve}: {summary}. "
            "Confirm explicitly with --repo and --fix-commit.",
            candidates=tuple(filtered),
            references=tuple(sorted(set(all_refs))[:20]),
        )

    chosen = filtered[0]
    advisory_payload = primary_advisory or {
        "cve_id": cve,
        "source_url": primary_source_url,
        "repository": chosen.repo_url,
        "fixed_commit": chosen.fix_commit,
    }
    return ResolvedCVE(
        cve_id=cve,
        repo_url=repo_override or chosen.repo_url,
        fix_commit=fix_commit_override or chosen.fix_commit,
        source_name=primary_source_name,
        source_url=primary_source_url,
        advisory_license=primary_license,
        advisory_doc=advisory_payload,
        candidates=unique,
    )
