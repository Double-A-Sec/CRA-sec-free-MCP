"""Coverage for packaged-content fallback and version PackageNotFoundError."""

from __future__ import annotations

import importlib
import importlib.metadata
from pathlib import Path

import pytest

import cra_mcp
import cra_mcp._content_paths as content_paths


def test_content_root_dev_layout_uses_parents_two(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Dev checkout: content lives at parents[2]/content relative to this module."""
    fake_module = tmp_path / "src" / "cra_mcp" / "_content_paths.py"
    fake_module.parent.mkdir(parents=True)
    fake_module.write_text("#", encoding="utf-8")
    monkeypatch.setattr(content_paths, "__file__", str(fake_module))

    # parents[2] == tmp_path; parents[3] == tmp_path.parent
    expected = tmp_path / "content"
    expected.mkdir()
    # Ensure parents[3]/content is absent so parents[2]→[3] mutants miss.
    assert not (tmp_path.parent / "content").is_dir()

    class _Missing:
        def joinpath(self, name: str) -> Path:
            return tmp_path / "missing_packaged_content"

    monkeypatch.setattr(content_paths, "files", lambda _pkg: _Missing())
    assert content_paths.content_root() == expected


def test_content_root_packaged_fallback(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    fake_module = tmp_path / "src" / "cra_mcp" / "_content_paths.py"
    fake_module.parent.mkdir(parents=True)
    fake_module.write_text("#", encoding="utf-8")
    monkeypatch.setattr(content_paths, "__file__", str(fake_module))

    packaged = tmp_path / "installed_content"
    packaged.mkdir()
    seen_packages: list[object] = []

    class _Traversable:
        def joinpath(self, name: str) -> Path:
            assert name == "content"
            return packaged

    def _files(pkg: object) -> _Traversable:
        seen_packages.append(pkg)
        return _Traversable()

    monkeypatch.setattr(content_paths, "files", _files)
    assert content_paths.content_root() == packaged
    assert seen_packages == ["cra_mcp"]


def test_content_root_missing_raises(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    fake_module = tmp_path / "src" / "cra_mcp" / "_content_paths.py"
    fake_module.parent.mkdir(parents=True)
    fake_module.write_text("#", encoding="utf-8")
    monkeypatch.setattr(content_paths, "__file__", str(fake_module))

    class _Traversable:
        def joinpath(self, name: str) -> Path:
            return tmp_path / "missing_content"

    monkeypatch.setattr(content_paths, "files", lambda _pkg: _Traversable())
    with pytest.raises(FileNotFoundError) as exc:
        content_paths.content_root()
    assert str(exc.value) == "CRA MCP bundled content directory not found"


def test_version_package_not_found_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    def _boom(_name: str) -> str:
        raise importlib.metadata.PackageNotFoundError("cra-mcp")

    monkeypatch.setattr(importlib.metadata, "version", _boom)
    reloaded = importlib.reload(cra_mcp)
    assert reloaded.__version__ == "0.1.0-dev"
    monkeypatch.undo()
    importlib.reload(cra_mcp)
