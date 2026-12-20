#!/usr/bin/env python3
"""Regression tests for scripts/check_contract_sync.py."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts/check_contract_sync.py"
GOLDEN = {
    "break_glass_activation_succeeded_fields": ["alpha", "beta"],
    "break_glass_activation_failed_fields": ["alpha"],
}


class CheckContractSyncTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.repo = base / "bwssh"
        self.contract = base / "contract"
        (self.repo / "scripts").mkdir(parents=True)
        (self.repo / ".github/workflows").mkdir(parents=True)
        self.schemas = self.repo / "tests/BwSshAgent.Core.Tests/contract-schemas"
        self.examples = self.schemas / "examples"
        self.golden_dir = self.repo / "tests/BwSshAgent.Core.Tests/golden"
        self.examples.mkdir(parents=True)
        self.golden_dir.mkdir(parents=True)
        shutil.copy2(SCRIPT, self.repo / "scripts/check_contract_sync.py")
        self.write_baseline("contract-v1.5.3")
        self.write_workflow("contract-v1.5.3")
        self.write_contract("contract-v1.5.3")
        self.write_readme("contract-v1.5.3")
        self.write_copies_and_golden(GOLDEN)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def write_baseline(self, tag: str) -> None:
        (self.repo / "AGENTS.md").write_text(
            f"- Contract baseline: `{tag}` (docs-only tag; wire contract remains `contract-v1.5.0`).\n",
            encoding="utf-8",
        )

    def write_workflow(self, ref: str) -> None:
        (self.repo / ".github/workflows/ci.yml").write_text(
            "steps:\n"
            "  - uses: actions/checkout@v7\n"
            "    with:\n"
            "      repository: wuyuzaddd/ssh-ca-center\n"
            f"      ref: {ref}\n"
            "      path: sshCA-center\n",
            encoding="utf-8",
        )

    def write_readme(self, tag: str) -> None:
        (self.schemas / "README.md").write_text(
            f"Copied contract schemas at `{tag}` (wire frozen at `contract-v1.5.0`).\n",
            encoding="utf-8",
        )

    def write_contract(self, tag: str) -> None:
        self.contract.mkdir(parents=True, exist_ok=True)
        (self.contract / "docs").mkdir(exist_ok=True)
        (self.contract / "docs/CONTRACT-VERSION.md").write_text(
            "# 契约版本\n\n"
            "| 项目 | 值 |\n"
            "|---|---|\n"
            f"| 契约 tag（文档发布） | `{tag}`（docs-only） |\n"
            "| wire 契约基线 | `contract-v1.5.0` |\n",
            encoding="utf-8",
        )
        schemas = self.contract / "schemas"
        examples = schemas / "examples"
        examples.mkdir(parents=True, exist_ok=True)
        schema = '{"type":"object","properties":{"alpha":{},"beta":{}}}\n'
        (schemas / "audit-event.schema.json").write_text(schema, encoding="utf-8")
        (schemas / "common.schema.json").write_text('{"type":"object"}\n', encoding="utf-8")
        (examples / "sample.json").write_text('{"alpha":true}\n', encoding="utf-8")

    def write_copies_and_golden(self, golden: dict[str, list[str]]) -> None:
        schemas = self.contract / "schemas"
        examples = schemas / "examples"
        shutil.copy2(schemas / "audit-event.schema.json", self.schemas / "audit-event.schema.json")
        shutil.copy2(schemas / "common.schema.json", self.schemas / "common.schema.json")
        shutil.copy2(examples / "sample.json", self.examples / "sample.json")
        (self.golden_dir / "client-audit-fields.json").write_text(
            json.dumps(golden, sort_keys=True) + "\n", encoding="utf-8"
        )

    def run_checker(self) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                str(self.repo / "scripts/check_contract_sync.py"),
                "--contract-dir",
                str(self.contract),
            ],
            cwd=self.repo,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_matching_pin_and_copies_pass(self) -> None:
        result = self.run_checker()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("PASS  contract sync checks against contract-v1.5.3", result.stdout)

    def test_stale_workflow_pin_v152_fails(self) -> None:
        self.write_workflow("contract-v1.5.2")
        result = self.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("ci.yml: contract ref 'contract-v1.5.2' != AGENTS baseline 'contract-v1.5.3'", result.stderr)

    def test_old_contract_checkout_v152_fails(self) -> None:
        self.write_contract("contract-v1.5.2")
        result = self.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("contract checkout tag 'contract-v1.5.2' != AGENTS baseline 'contract-v1.5.3'", result.stderr)

    def test_drifted_schema_copy_fails(self) -> None:
        copy = self.schemas / "audit-event.schema.json"
        copy.write_text(copy.read_text(encoding="utf-8") + " ", encoding="utf-8")
        result = self.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("bwssh schemas copy: content differs for audit-event.schema.json", result.stderr)

    def test_drifted_example_copy_fails(self) -> None:
        copy = self.examples / "sample.json"
        copy.write_text(copy.read_text(encoding="utf-8") + " ", encoding="utf-8")
        result = self.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("bwssh examples copy: content differs for sample.json", result.stderr)

    def test_drifted_golden_fields_fail(self) -> None:
        golden = {"break_glass_activation_succeeded_fields": ["alpha", "gamma"], "break_glass_activation_failed_fields": ["alpha"]}
        (self.golden_dir / "client-audit-fields.json").write_text(
            json.dumps(golden) + "\n", encoding="utf-8"
        )
        result = self.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("golden break_glass_activation_succeeded_fields has fields absent from AuditEvent schema: ['gamma']", result.stderr)

    def test_missing_golden_fails(self) -> None:
        (self.golden_dir / "client-audit-fields.json").unlink()
        result = self.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("golden missing at", result.stderr)

    def test_readme_missing_baseline_tag_fails(self) -> None:
        self.write_readme("contract-v1.5.2")
        result = self.run_checker()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("contract-schemas/README.md missing or does not mention contract-v1.5.3", result.stderr)


if __name__ == "__main__":
    unittest.main()
