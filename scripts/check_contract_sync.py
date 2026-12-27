#!/usr/bin/env python3
"""Verify the bwssh contract schema copies and CI pin against contract-vX.Y.Z."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TAG_RE = re.compile(r"\|\s*契约 tag(?:（文档发布）)?\s*\|\s*`?(contract-v[0-9]+\.[0-9]+\.[0-9]+)`?[^|\n]*\|")
REF_RE = re.compile(
    r"repository:\s*wuyuzaddd/ssh-ca-center\b[\s\S]{0,220}?\bref:\s*([A-Za-z0-9._:-]+)"
)
BASELINE_RE = re.compile(r"Contract baseline:\s*`?(contract-v[0-9]+\.[0-9]+\.[0-9]+)`?")
GOLDEN_KEYS = (
    "break_glass_activation_succeeded_fields",
    "break_glass_activation_failed_fields",
)


def read(path: Path) -> bytes:
    return path.read_bytes()


def compare_flat(failures: list[str], label: str, expected: dict[str, bytes], actual_root: Path, allow_extra: set[str], recursive: bool = False) -> None:
    if not actual_root.is_dir():
        failures.append(f"{label}: missing directory {actual_root}")
        return
    if recursive:
        actual = {
            p.relative_to(actual_root).as_posix(): read(p)
            for p in actual_root.rglob("*")
            if p.is_file()
        }
    else:
        actual = {p.name: read(p) for p in sorted(actual_root.iterdir()) if p.is_file()}
    for rel, data in sorted(expected.items()):
        if rel not in actual:
            failures.append(f"{label}: missing {rel}")
        elif actual[rel] != data:
            failures.append(f"{label}: content differs for {rel}")
    for rel in sorted(set(actual) - set(expected) - allow_extra):
        failures.append(f"{label}: unexpected extra file {rel}")
    if not any(f.startswith(label) for f in failures):
        print(f"PASS  {label} ({len(expected)} files)")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--contract-dir", type=Path, required=True)
    args = parser.parse_args()

    failures: list[str] = []
    agents = ROOT / "AGENTS.md"
    baseline = BASELINE_RE.search(agents.read_text(encoding="utf-8")) if agents.is_file() else None
    if not baseline:
        print("FAILED: AGENTS.md missing Contract baseline", file=sys.stderr)
        return 1
    baseline_tag = baseline.group(1)

    refs: list[tuple[str, str]] = []
    for path in sorted((ROOT / ".github/workflows").glob("*.y*ml")):
        for ref in REF_RE.findall(path.read_text(encoding="utf-8")):
            refs.append((path.name, ref))
    if not refs:
        failures.append("no workflow contract checkout pin found")
    for name, ref in refs:
        if ref != baseline_tag:
            failures.append(f"{name}: contract ref {ref!r} != AGENTS baseline {baseline_tag!r}")

    version_file = args.contract_dir / "docs/CONTRACT-VERSION.md"
    if not version_file.is_file():
        failures.append(f"contract checkout missing at {args.contract_dir}")
    else:
        tag_match = TAG_RE.search(version_file.read_text(encoding="utf-8"))
        if not tag_match:
            failures.append("cannot read 契约 tag from contract docs/CONTRACT-VERSION.md")
        elif tag_match.group(1) != baseline_tag:
            failures.append(f"contract checkout tag {tag_match.group(1)!r} != AGENTS baseline {baseline_tag!r}")

        schemas_dir = args.contract_dir / "schemas"
        examples_dir = schemas_dir / "examples"
        schemas = {p.name: read(p) for p in sorted(schemas_dir.glob("*.schema.json"))}
        examples = {
            p.relative_to(examples_dir).as_posix(): read(p)
            for p in sorted(examples_dir.rglob("*"))
            if p.is_file()
        }
        compare_flat(
            failures,
            "bwssh schemas copy",
            schemas,
            ROOT / "tests/BwSshAgent.Core.Tests/contract-schemas",
            allow_extra={"README.md"},
            recursive=False,
        )
        compare_flat(
            failures,
            "bwssh examples copy",
            examples,
            ROOT / "tests/BwSshAgent.Core.Tests/contract-schemas/examples",
            allow_extra=set(),
            recursive=True,
        )

    readme = ROOT / "tests/BwSshAgent.Core.Tests/contract-schemas/README.md"
    if not readme.is_file() or baseline_tag not in readme.read_text(encoding="utf-8"):
        failures.append(f"contract-schemas/README.md missing or does not mention {baseline_tag}")

    golden = ROOT / "tests/BwSshAgent.Core.Tests/golden/client-audit-fields.json"
    schema_path = args.contract_dir / "schemas/audit-event.schema.json"
    if not golden.is_file():
        failures.append(f"golden missing at {golden}")
    else:
        data = json.loads(golden.read_text(encoding="utf-8"))
        props = set()
        if schema_path.is_file():
            props = set(json.loads(schema_path.read_text(encoding="utf-8")).get("properties", {}))
        for key in GOLDEN_KEYS:
            values = data.get(key)
            if not isinstance(values, list) or not values:
                failures.append(f"golden missing/empty {key}")
                continue
            if values != sorted(values) or len(values) != len(set(values)):
                failures.append(f"golden {key} is not strictly sorted/unique")
            if props:
                unknown = sorted(set(values) - props)
                if unknown:
                    failures.append(f"golden {key} has fields absent from AuditEvent schema: {unknown}")
        if props:
            for key, values in data.items():
                if isinstance(values, list):
                    unknown = sorted(set(values) - props)
                    if unknown:
                        failures.append(f"golden {key} has fields absent from AuditEvent schema: {unknown}")

    if failures:
        print("FAILED", file=sys.stderr)
        for failure in failures:
            print(f"  {failure}", file=sys.stderr)
        return 1
    print(f"PASS  contract sync checks against {baseline_tag}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
