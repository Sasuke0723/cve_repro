"""Unit tests for constrained Git bundle loading and full-tree export."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess

import pytest

from cve_repro.git_bundle import (
    GitBundleError,
    GitRepository,
    write_exported_tree,
)


def _git(cwd: Path, *args: str) -> str:
    env = os.environ.copy()
    env.update(
        {
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.invalid",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.invalid",
        }
    )
    proc = subprocess.run(
        ["git", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    return proc.stdout.strip()


def _create_sample_bundle(tmp_path: Path) -> tuple[Path, str, str]:
    src = tmp_path / "upstream"
    src.mkdir()
    _git(src, "init", "-b", "vulnerable")
    (src / "src").mkdir()
    (src / "src" / "lib.c").write_text("int bug(void) { return 1; }\n", encoding="utf-8")
    script = src / "configure"
    script.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    script.chmod(0o755)
    _git(src, "add", ".")
    _git(src, "commit", "-m", "vulnerable")
    vuln_oid = _git(src, "rev-parse", "HEAD")

    _git(src, "checkout", "-b", "fixed")
    (src / "src" / "lib.c").write_text("int bug(void) { return 0; }\n", encoding="utf-8")
    _git(src, "add", "src/lib.c")
    _git(src, "commit", "-m", "fixed")
    fix_oid = _git(src, "rev-parse", "HEAD")

    bundle = tmp_path / "repo.bundle"
    _git(src, "bundle", "create", str(bundle), "refs/heads/vulnerable", "refs/heads/fixed")
    return bundle, vuln_oid, fix_oid


def test_from_bundle_export_tree_diff_and_materialize(tmp_path):
    bundle, vuln_oid, fix_oid = _create_sample_bundle(tmp_path)
    repo = GitRepository.from_bundle(bundle, tmp_path / "bare.git")

    assert repo.resolve_commit("refs/heads/vulnerable", vuln_oid) == vuln_oid
    assert repo.resolve_commit("refs/heads/fixed", fix_oid) == fix_oid

    diff = repo.diff(vuln_oid, fix_oid)
    assert diff.changed_paths == ("src/lib.c",)
    assert b"-int bug(void) { return 1; }" in diff.patch
    assert b"+int bug(void) { return 0; }" in diff.patch

    tree = repo.export_tree(vuln_oid)
    assert set(tree.files) == {"configure", "src/lib.c"}
    assert tree.files["configure"][1] is True
    assert tree.files["src/lib.c"][1] is False

    out_dir = write_exported_tree(tree, tmp_path / "exported", read_only=True)
    assert (out_dir / "src" / "lib.c").read_text(encoding="utf-8") == "int bug(void) { return 1; }\n"
    assert os.access(out_dir / "configure", os.X_OK)


def test_export_tree_rejects_symlinks_inside_repo(tmp_path):
    src = tmp_path / "symrepo"
    src.mkdir()
    _git(src, "init", "-b", "vulnerable")
    (src / "real.c").write_text("int x;\n", encoding="utf-8")
    (src / "link.c").symlink_to("real.c")
    _git(src, "add", ".")
    _git(src, "commit", "-m", "add symlink")
    oid = _git(src, "rev-parse", "HEAD")

    bundle = tmp_path / "sym.bundle"
    _git(src, "bundle", "create", str(bundle), "refs/heads/vulnerable")
    repo = GitRepository.from_bundle(bundle, tmp_path / "bare.git", refs=("refs/heads/vulnerable",))

    with pytest.raises(GitBundleError, match="symlink"):
        repo.export_tree(oid)

    # With resolve_internal_symlinks=True, safe in-repo symlinks materialize as copies.
    resolved_tree = repo.export_tree(oid, resolve_internal_symlinks=True)
    assert resolved_tree.files["link.c"] == resolved_tree.files["real.c"]

    # Escaping symlinks must STILL be rejected even with resolve_internal_symlinks=True.
    (src / "escape.c").symlink_to("../../etc/passwd")
    _git(src, "add", "escape.c")
    _git(src, "commit", "-m", "add escaping symlink")
    bad_oid = _git(src, "rev-parse", "HEAD")
    bad_bundle = tmp_path / "bad_sym.bundle"
    _git(src, "bundle", "create", str(bad_bundle), "refs/heads/vulnerable")
    bad_repo = GitRepository.from_bundle(
        bad_bundle, tmp_path / "bare_bad.git", refs=("refs/heads/vulnerable",)
    )
    with pytest.raises(GitBundleError, match="escapes root"):
        bad_repo.export_tree(bad_oid, resolve_internal_symlinks=True)
