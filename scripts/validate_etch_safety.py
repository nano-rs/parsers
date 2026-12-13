#!/usr/bin/env python3
"""nano/etch Gate 1 VRL safety check for OCSF parsers (nano v2.6+ / nano/spool).

Mirrors `BLOCKED_VRL_FUNCTIONS` and `vrl_ast_contains_abort` from nanosiem's
`ocsf-forge/src/verifier.rs` and `nano-spool/src/ingest/registry.rs`:

- `nano/spool` compiles every OCSF parser against `ocsf_forge::safe_vrl_functions()`,
  which strips host/env/network/decompression/logging/assert primitives from the
  VRL stdlib. A parser calling any of them will fail to load in `nano/spool`.
- `nano/etch` Gate 1 forbids `abort` statements so malformed events route safely to
  Unknown Quarantine (`class_uid=0` with full `raw_data`) instead of dropping.

Legacy ClickHouse/Vector enrichment normalizers (`enrichments/**/parser.yaml`
that carry only `normalize_vrl` and no `parser_vrl`) are skipped because they
target Vector's `_enrichment.toml` runtime (on `nano/spool`, built-in Rust
normalizers replace them).
"""

import argparse
import pathlib
import re
import sys

# Keep in lockstep with nanosiem `ocsf-forge/src/verifier.rs::BLOCKED_VRL_FUNCTIONS`.
BLOCKED_VRL_FUNCTIONS = (
    "get_env_var",
    "get_hostname",
    "get_timezone_name",
    "http_request",
    "dns_lookup",
    "reverse_dns",
    "log",
    "parse_proto",
    "encode_proto",
    "validate_json_schema",
    "parse_etld",
    "decode_gzip",
    "decode_zlib",
    "decode_zstd",
    "decode_snappy",
    "decode_lz4",
    "assert",
    "assert_eq",
)

_BLOCKED_FN_RE = re.compile(
    r"(?<![A-Za-z0-9_.@])("
    + "|".join(re.escape(fn) for fn in BLOCKED_VRL_FUNCTIONS)
    + r")!?\s*\("
)
# Standalone `abort` keyword (excludes `.abort`, `%abort`, `.@abort`, and named arg `abort:`).
_ABORT_RE = re.compile(r"(?<![A-Za-z0-9_.%@])abort(?![A-Za-z0-9_@])(?!\s*:)")


def strip_vrl_literals_and_comments(source: str) -> str:
    """Replace VRL comments and string/regex/timestamp literals with spaces, preserving line numbers."""
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        # Line comment: `# ...` until newline.
        if ch == "#":
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
            continue
        # Double-quoted string literal: `"..."` with backslash escapes.
        if ch == '"':
            out.append(" ")
            i += 1
            while i < n:
                c = source[i]
                if c == "\\" and i + 1 < n:
                    out.append(" ")
                    out.append("\n" if source[i + 1] == "\n" else " ")
                    i += 2
                    continue
                out.append("\n" if c == "\n" else " ")
                i += 1
                if c == '"':
                    break
            continue
        # Prefixed single-quoted literals: `s'...'`, `r'...'`, `t'...'`.
        if ch in ("s", "r", "t") and i + 1 < n and source[i + 1] == "'" and (
            i == 0 or not (source[i - 1].isalnum() or source[i - 1] in ("_", ".", "@"))
        ):
            out.append("  ")
            i += 2
            while i < n:
                c = source[i]
                if c == "\\" and i + 1 < n:
                    out.append(" ")
                    out.append("\n" if source[i + 1] == "\n" else " ")
                    i += 2
                    continue
                out.append("\n" if c == "\n" else " ")
                i += 1
                if c == "'":
                    break
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def check_vrl_source(vrl: str) -> list[str]:
    """Return a list of Gate 1 violation messages for a VRL program."""
    cleaned = strip_vrl_literals_and_comments(vrl)
    violations: list[str] = []
    for lineno, line in enumerate(cleaned.splitlines(), start=1):
        for m in _BLOCKED_FN_RE.finditer(line):
            fn = m.group(1)
            violations.append(
                f"line {lineno}: blocked nano/etch VRL function `{fn}()` "
                "(stripped from nano/spool safe_vrl_functions)"
            )
        for _ in _ABORT_RE.finditer(line):
            violations.append(
                f"line {lineno}: forbidden `abort` statement "
                "(nano/etch Gate 1 requires returning a fallback event instead of aborting)"
            )
    return violations


def check_parser_file(path: pathlib.Path) -> list[str]:
    import yaml

    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    if doc is None:
        return ["empty parser YAML"]
    if not isinstance(doc, dict):
        return ["parser YAML root must be a mapping"]
    # Only exempt pure Vector enrichment normalizers (no `parser_vrl` present).
    # Any file carrying `parser_vrl` (especially under `parsers-ocsf/`) is always checked.
    has_parser_vrl = doc.get("parser_vrl") is not None
    if not has_parser_vrl and (doc.get("kind") == "enrichment" or doc.get("normalize_vrl")):
        return []
    vrl = doc.get("parser_vrl") or ""
    if not isinstance(vrl, str) or not vrl.strip():
        return ["missing `parser_vrl`"]
    return check_vrl_source(vrl)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("parsers", nargs="*", help="parser.yaml file(s) to check")
    ap.add_argument("--all", action="store_true", help="check all parsers-ocsf/*/parser.yaml")
    ap.add_argument("--vrl-file", help="check a raw VRL file directly (no PyYAML required)")
    args = ap.parse_args()

    if args.vrl_file:
        issues = check_vrl_source(pathlib.Path(args.vrl_file).read_text(encoding="utf-8"))
        if issues:
            for issue in issues:
                print(f"    FAIL etch-safety: {issue}")
            return 1
        return 0

    repo_root = pathlib.Path(__file__).resolve().parent.parent
    paths = [pathlib.Path(p) for p in args.parsers]
    if args.all:
        paths = sorted((repo_root / "parsers-ocsf").glob("*/parser.yaml"))
    if not paths:
        ap.error("specify parser.yaml path(s), --all, or --vrl-file")

    failed = 0
    for p in paths:
        issues = check_parser_file(p)
        if issues:
            failed += 1
            print(f"FAIL {p}:")
            for issue in issues:
                print(f"  - {issue}")
    if failed:
        print(f"etch-safety: {failed} of {len(paths)} parser(s) failed Gate 1 safety checks", file=sys.stderr)
        return 1
    if args.all:
        print(f"etch-safety: {len(paths)}/{len(paths)} OCSF parsers passed nano/etch Gate 1 safety checks")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
