#!/usr/bin/env python3
"""Validate bwssh release/deployment docs, CA-mode config samples and CI packaging coverage.

This is a docs/packaging gate (no .NET/dotnet execution). It checks:
  - Windows installer/CA-mode deployment, upgrade and rollback docs (zh + en),
    including retained Bitwarden non-CA mode and honest macOS/manual-gate status;
  - non-secret JSON samples under docs/ca-mode-samples/ match manifest/targets/
    settings fields and contain no tokens/private keys;
  - docs index / README links point at the new docs;
  - CI builds and smoke-installs Windows installers (Inno Setup), uploads the
    installer artifact and runs this docs check;
  - installer/bwssh.iss keeps least-privilege install, data-preserving upgrade
    and explicit-uninstall purge behavior referenced by the docs.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
SECRET_ASSIGN_RE = re.compile(
    r"(?i)(?:token|secret|password|private[_-]?key)\s*[:=]\s*[\"']?([A-Za-z0-9+/=_-]{24,})"
)


def fail(failures: list[str], message: str) -> None:
    failures.append(message)


def require_text(failures: list[str], rel: str, text: str, needles: list[str]) -> None:
    for needle in needles:
        if needle not in text:
            fail(failures, f"{rel}: missing required content {needle!r}")


def check_docs(failures: list[str]) -> None:
    zh_path = ROOT / "docs/ca-mode-deployment.md"
    en_path = ROOT / "docs/ca-mode-deployment.en.md"
    for path in (zh_path, en_path):
        rel = path.relative_to(ROOT).as_posix()
        if not path.is_file():
            fail(failures, f"missing release deployment doc: {rel}")
            continue
        text = path.read_text(encoding="utf-8")
        if PRIVATE_KEY_RE.search(text):
            fail(failures, f"{rel}: contains a private key marker")
    if zh_path.is_file():
        require_text(
            failures,
            "docs/ca-mode-deployment.md",
            zh_path.read_text(encoding="utf-8"),
            [
                "Bitwarden", "非 CA", "CA 模式", "bwssh-setup", "x64", "arm64",
                "manifest", "targets.json", "ca-mode-samples", "docs/ca-mode.md",
                "升级", "回滚", "不声称", "自动回滚", "不丢失", "DPAPI",
                "Windows Hello", "macOS", "deferred", "未执行", "真实目标机 sshd",
                "BreakGlass", "离线激活", "uninstall-cleanup", "--purge",
                "SmartScreen", "bwssh.iss", "PrivilegesRequired", "AppMutex",
                "%LOCALAPPDATA%\\BwSshAgent", "unins000.exe", "run_macos",
                "platform=all|macos",
            ],
        )
    if en_path.is_file():
        require_text(
            failures,
            "docs/ca-mode-deployment.en.md",
            en_path.read_text(encoding="utf-8"),
            [
                "Bitwarden", "non-CA", "CA mode", "bwssh-setup", "x64", "arm64",
                "manifest", "targets.json", "ca-mode-samples", "docs/ca-mode.en.md",
                "Upgrade", "Rollback", "no automatic rollback", "preserve", "DPAPI",
                "Windows Hello", "macOS", "deferred", "not executed",
                "real target-host sshd", "BreakGlass", "offline activation",
                "uninstall-cleanup", "--purge", "SmartScreen", "bwssh.iss",
                "PrivilegesRequired", "AppMutex",
                "%LOCALAPPDATA%\\BwSshAgent", "unins000.exe", "run_macos",
                "platform=all|macos",
            ],
        )

    docs_index = ROOT / "docs/README.md"
    if not docs_index.is_file():
        fail(failures, "missing docs/README.md")
    else:
        text = docs_index.read_text(encoding="utf-8")
        for needle in ("ca-mode-deployment.md", "ca-mode-deployment.en.md", "ca-mode-samples"):
            if needle not in text:
                fail(failures, f"docs/README.md: missing {needle!r}")
    for rel, needle in (
        ("README.md", "docs/ca-mode-deployment.md"),
        ("README.en.md", "docs/ca-mode-deployment.en.md"),
    ):
        path = ROOT / rel
        if not path.is_file():
            fail(failures, f"missing {rel}")
        elif needle not in path.read_text(encoding="utf-8"):
            fail(failures, f"{rel}: missing link/text {needle!r}")


def load_json_object(failures: list[str], rel: str) -> dict | None:
    path = ROOT / rel
    if not path.is_file():
        fail(failures, f"missing CA-mode sample: {rel}")
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001 - report parse failure
        fail(failures, f"{rel}: invalid JSON: {exc}")
        return None
    if not isinstance(data, dict):
        fail(failures, f"{rel}: top-level JSON must be an object")
        return None
    return data


def check_samples(failures: list[str]) -> None:
    sample_dir = ROOT / "docs/ca-mode-samples"
    if not sample_dir.is_dir():
        fail(failures, "missing docs/ca-mode-samples directory")
        return
    for path in sorted(sample_dir.iterdir()):
        if path.is_file():
            text = path.read_text(encoding="utf-8")
            if PRIVATE_KEY_RE.search(text):
                fail(failures, f"{path.relative_to(ROOT)}: contains a private key marker")
            for match in SECRET_ASSIGN_RE.finditer(text):
                value = match.group(1)
                if value.startswith(("C:", "/", "0", "<")) or "example" in value.lower():
                    continue
                fail(failures, f"{path.relative_to(ROOT)}: secret-looking literal {match.group(0)!r}")

    manifest = load_json_object(failures, "docs/ca-mode-samples/manifest.example.json")
    if manifest is not None:
        for key in (
            "ca_base_url", "tls_ca_bundle", "tls_ca_bundle_sha256", "targets",
            "enrollment_token_file", "hostname", "device_uuid", "profile",
        ):
            if key not in manifest:
                fail(failures, f"manifest.example.json missing {key!r}")
        if not str(manifest.get("ca_base_url", "")).startswith("https://"):
            fail(failures, "manifest.example.json ca_base_url must be https://")
        for key in ("tls_ca_bundle_sha256", "targets_sha256"):
            value = manifest.get(key)
            if value is not None and not (isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value)):
                fail(failures, f"manifest.example.json {key} must be 64 lowercase hex")
        for key in ("enrollment_token_file", "approver_token_file"):
            if key in manifest and "token" in str(manifest[key]).lower() and not str(manifest[key]).endswith(
                (".token", "token", "token-file")
            ):
                fail(failures, f"manifest.example.json {key} should reference a file path")
        if "enrollment_token_env" in manifest and "enrollment_token_file" in manifest:
            fail(failures, "manifest.example.json must not set both enrollment_token_file and enrollment_token_env")
        profile = manifest.get("profile")
        if not isinstance(profile, dict):
            fail(failures, "manifest.example.json profile must be an object")
        else:
            for key in ("subject_uuid", "subject_account", "subject_type", "initiator_ip"):
                if key not in profile:
                    fail(failures, f"manifest.example.json profile missing {key!r}")
            if profile.get("subject_type") not in ("HUMAN", "SERVICE"):
                fail(failures, "manifest.example.json profile.subject_type must be HUMAN or SERVICE")

    targets = load_json_object(failures, "docs/ca-mode-samples/targets.example.json")
    if targets is not None:
        if targets.get("version") != 1:
            fail(failures, "targets.example.json version must be 1")
        items = targets.get("targets")
        if not isinstance(items, list) or not items:
            fail(failures, "targets.example.json targets must be a non-empty list")
        else:
            for target in items:
                if not isinstance(target, dict):
                    fail(failures, "targets.example.json target entries must be objects")
                    continue
                for key in ("target_uuid", "hostname", "ip"):
                    if key not in target:
                        fail(failures, f"targets.example.json target missing {key!r}")

    settings = load_json_object(failures, "docs/ca-mode-samples/settings.ca.example.json")
    if settings is not None:
        if settings.get("Mode") != "CA":
            fail(failures, "settings.ca.example.json Mode must be CA")
        if "CaManifestPath" not in settings:
            fail(failures, "settings.ca.example.json missing CaManifestPath")
        minutes = settings.get("LocalGrantMinutes")
        if not isinstance(minutes, int) or not (1 <= minutes <= 1440):
            fail(failures, "settings.ca.example.json LocalGrantMinutes must be 1..1440")
    bitwarden = load_json_object(failures, "docs/ca-mode-samples/settings.bitwarden.example.json")
    if bitwarden is not None and bitwarden.get("Mode") != "Bitwarden":
        fail(failures, "settings.bitwarden.example.json Mode must be Bitwarden")


def check_ci_and_installer(failures: list[str]) -> None:
    ci_path = ROOT / ".github/workflows/ci.yml"
    if not ci_path.is_file():
        fail(failures, "missing .github/workflows/ci.yml")
    else:
        ci = ci_path.read_text(encoding="utf-8")
        for needle in (
            "scripts/check_release_docs.py",
            "innosetup",
            "Inno Setup",
            "build.ps1 -Version 0.0.0",
            "bwssh-setup-0.0.0",
            "Start-Process",
            "unins000.exe",
            "ci-silent-uninstall-sentinel.txt",
            "preserve-across-uninstall",
            "silent uninstall deleted %LOCALAPPDATA%",
            "silent uninstall left bwssh.exe behind",
            "bwssh-win-${{ matrix.arch }}-installer",
            "actions/upload-artifact",
        ):
            if needle not in ci:
                fail(failures, f".github/workflows/ci.yml: missing installer/docs CI content {needle!r}")
    release_path = ROOT / ".github/workflows/release.yml"
    if not release_path.is_file():
        fail(failures, "missing .github/workflows/release.yml")
    else:
        release = release_path.read_text(encoding="utf-8")
        for needle in ("innosetup", "./build.ps1 -Version", "artifacts/installer/*.exe"):
            if needle not in release:
                fail(failures, f".github/workflows/release.yml: missing {needle!r}")
    iss_path = ROOT / "installer/bwssh.iss"
    if not iss_path.is_file():
        fail(failures, "missing installer/bwssh.iss")
    else:
        iss = iss_path.read_text(encoding="utf-8")
        for needle in (
            "PrivilegesRequired=lowest",
            "AppMutex=BwSshAgent-AppMutex",
            "--uninstall-cleanup",
            "--purge",
            "PurgeData",
            "DefaultDirName={localappdata}",
        ):
            if needle not in iss:
                fail(failures, f"installer/bwssh.iss: missing {needle!r}")


def main() -> int:
    failures: list[str] = []
    check_docs(failures)
    check_samples(failures)
    check_ci_and_installer(failures)
    if failures:
        print("FAILED", file=sys.stderr)
        for message in failures:
            print(f"  {message}", file=sys.stderr)
        return 1
    print("PASS  bwssh release deployment docs, CA-mode samples, installer and CI checks")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
