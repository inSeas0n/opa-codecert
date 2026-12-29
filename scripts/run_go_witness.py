#!/usr/bin/env python3
"""Anti-mirage Pure-Go witness runner with COMPILE_ERROR_NOT_WITNESS guard and proxy scrubbing."""

from __future__ import annotations

import argparse
import os
import pathlib
import re
import subprocess
import sys

BUILD_FAIL_PATTERNS = (
    "[build failed]",
    "[setup failed]",
    "cannot find package",
    "build constraints exclude all Go files",
    "syntax error:",
    "imported and not used",
    "undefined:",
    "cannot use ",
    "not enough arguments",
    "too many arguments",
    "redeclared in this block",
)

WITNESS_TOKEN_RE = re.compile(r"WITNESS_[A-Z0-9_]+")


def classify_go_test_output(rc: int, combined: str) -> tuple[int, str, bool]:
    """Detect build/setup failures and scrub WITNESS_* tokens to prevent compile-error mirages."""
    is_build_fail = any(pat in combined for pat in BUILD_FAIL_PATTERNS)
    if is_build_fail:
        scrubbed = WITNESS_TOKEN_RE.sub("<SCRUBBED_ON_BUILD_FAIL>", combined)
        return 2, f"COMPILE_ERROR_NOT_WITNESS\n{scrubbed}", True
    return rc, combined, False


def build_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    for proxy_key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        env.pop(proxy_key, None)
    env.update(
        {
            "CGO_ENABLED": "0",
            "GOTOOLCHAIN": "local",
            "GOPROXY": "off",
            "GOWORK": "off",
            "GOMAXPROCS": "4",
            "NO_PROXY": "127.0.0.1,localhost",
            "CUDA_VISIBLE_DEVICES": "-1",
            "CONNECTOME_DISABLE_LEDGER": "1",
            "HIPPO_TELEMETRY": "0",
            "PYTHONUTF8": "1",
            "ELAN_NO_UPDATE": "1",
        }
    )
    if extra:
        env.update(extra)
    return env


def run_witness(
    repo_root: pathlib.Path,
    test_regex: str,
    golden_json: str = "",
    parity_out: str = "",
    timeout: int = 600,
) -> tuple[int, str, bool]:
    extra_env: dict[str, str] = {}
    if golden_json:
        gp = pathlib.Path(golden_json)
        if not gp.is_absolute():
            gp = (repo_root / gp).resolve()
        extra_env["OPA_GOLDEN_JSON"] = str(gp)
    if parity_out:
        po = pathlib.Path(parity_out)
        if not po.is_absolute():
            po = (repo_root / po).resolve()
        extra_env["OPA_PARITY_REPORT"] = str(po)

    env = build_env(extra_env)
    cwd = repo_root / "harness"
    cmd = ["go", "test", "-mod=readonly", "-v", "-count=1", ".", "-run", test_regex]
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    combined = (proc.stdout or "") + (proc.stderr or "")
    return classify_go_test_output(proc.returncode, combined)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Anti-mirage Pure-Go witness runner for OpaCodeCert")
    parser.add_argument("--repo-root", default=".", help="Repository root directory")
    parser.add_argument("--test-regex", required=True)
    parser.add_argument("--golden-json", default="")
    parser.add_argument("--parity-out", default="")
    parser.add_argument("--timeout", type=int, default=600)
    args = parser.parse_args(argv)

    rc, out, _is_bf = run_witness(
        repo_root=pathlib.Path(args.repo_root).resolve(),
        test_regex=args.test_regex,
        golden_json=args.golden_json,
        parity_out=args.parity_out,
        timeout=args.timeout,
    )
    sys.stdout.write(out)
    if out and not out.endswith("\n"):
        sys.stdout.write("\n")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
