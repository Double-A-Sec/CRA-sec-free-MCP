"""Generate ~500-file quality fixture for perf testing."""

from __future__ import annotations

from pathlib import Path

FIXTURE_ROOT = Path(__file__).resolve().parent / "quality_500"
TARGET_SCANNABLE = 500


def generate_fixture():
    root = FIXTURE_ROOT
    if (root / ".fixture_meta.yaml").exists():
        return root

    root.mkdir(parents=True, exist_ok=True)

    (root / "README.md").write_text("# Quality fixture\n~500 scannable files for perf testing.\n")
    (root / "SECURITY.md").write_text("Contact: security@example.com\n")

    for i in range(200):
        d = root / f"src/pkg{i // 20}"
        d.mkdir(parents=True, exist_ok=True)
        (d / f"mod_{i}.py").write_text(f"# module {i}\ndef func_{i}(): pass\n")

    for i in range(150):
        d = root / f"lib/sub{i // 15}"
        d.mkdir(parents=True, exist_ok=True)
        (d / f"helper_{i}.js").write_text(f"// helper {i}\nmodule.exports = {{}}\n")

    for i in range(100):
        d = root / f"docs/section{i // 10}"
        d.mkdir(parents=True, exist_ok=True)
        (d / f"doc_{i}.md").write_text(f"# Document {i}\nContent here.\n")

    for i in range(48):
        d = root / f"config/tier{i // 12}"
        d.mkdir(parents=True, exist_ok=True)
        (d / f"conf_{i}.txt").write_text(f"key_{i}=value\n")

    nm = root / "node_modules" / "fake_pkg"
    nm.mkdir(parents=True, exist_ok=True)
    for i in range(20):
        (nm / f"ignored_{i}.js").write_text(f"// ignored {i}\n")

    import yaml

    meta = {
        "expected_scannable_files": TARGET_SCANNABLE,
        "note": "node_modules excluded by scan policy",
    }
    (root / ".fixture_meta.yaml").write_text(yaml.dump(meta))

    return root


if __name__ == "__main__":
    p = generate_fixture()
    count = sum(1 for _ in p.rglob("*") if _.is_file() and "node_modules" not in str(_))
    print(f"Generated {count} scannable files at {p}")
