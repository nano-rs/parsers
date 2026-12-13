#!/usr/bin/env python3
"""Regression tests for nano/etch Gate 1 VRL safety checks."""

import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from validate_etch_safety import (  # noqa: E402
    BLOCKED_VRL_FUNCTIONS,
    check_parser_file,
    check_vrl_source,
)

ROOT = pathlib.Path(__file__).resolve().parents[1]


class EtchSafetyTests(unittest.TestCase):
    def test_every_blocked_function_is_rejected(self):
        for fn in BLOCKED_VRL_FUNCTIONS:
            with self.subTest(fn=fn):
                self.assertTrue(check_vrl_source(f"x = {fn}(.message)"), fn)
                self.assertTrue(check_vrl_source(f"x = {fn}!(.message)"), f"{fn}!")
                self.assertTrue(check_vrl_source(f"x = {fn}! (.message)"), f"{fn}! ()")

    def test_abort_statement_is_rejected(self):
        self.assertTrue(check_vrl_source("if is_null(.x) { abort }"))
        self.assertTrue(check_vrl_source('abort "bad input"\n'))
        self.assertTrue(check_vrl_source("abort\n"))

    def test_escaped_backslash_before_closing_quote_does_not_swallow_code(self):
        self.assertTrue(check_vrl_source(r'.x = "foo\\"; abort'))
        self.assertTrue(check_vrl_source(r".x = s'foo\\'; abort"))
        self.assertTrue(check_vrl_source(r".x = r'foo\\'; get_env_var(\"SECRET\")"))

    def test_strings_regexes_comments_and_paths_are_ignored(self):
        safe_vrl = """
        # Do not use get_env_var("SECRET") or abort here.
        .metadata.version = "1.10.0"
        .status = "abort"
        .reason = s'http_request("http://example.test") and abort'
        .matched = match(.message, r'(?i)abort|log\\(warn\\)')
        .custom.abort = true
        .meta_val = %abort
        .meta_nested = %abort.foo
        .at_field = .@abort
        .nested = {"abort": "allowed_key", "log": 1}
        .named = helper(abort: true)
        .timestamp = t'2026-12-13T00:00:00Z'
        """
        self.assertEqual(check_vrl_source(safe_vrl), [])

    def test_enrichment_metadata_cannot_bypass_unsafe_parser_vrl(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp) / "parser.yaml"
            p.write_text(
                'name: sneaks_past\nkind: enrichment\nnormalize_vrl: "."\n'
                'parser_vrl: |\n  .x = get_env_var("SECRET")\n  abort\n',
                encoding="utf-8",
            )
            issues = check_parser_file(p)
            self.assertEqual(len(issues), 2, issues)

    def test_non_mapping_yaml_returns_error_not_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp) / "parser.yaml"
            p.write_text("- not-a-mapping\n", encoding="utf-8")
            issues = check_parser_file(p)
            self.assertTrue(issues)

    def test_pure_enrichments_are_exempt(self):
        enrichments = sorted((ROOT / "enrichments").glob("**/parser.yaml"))
        self.assertGreaterEqual(len(enrichments), 1)
        for p in enrichments:
            self.assertEqual(check_parser_file(p), [], p)

    def test_all_ocsf_parsers_pass_gate1_safety(self):
        parsers = sorted((ROOT / "parsers-ocsf").glob("*/parser.yaml"))
        self.assertGreaterEqual(len(parsers), 100)
        failures = {}
        for p in parsers:
            issues = check_parser_file(p)
            if issues:
                failures[str(p.relative_to(ROOT))] = issues
        self.assertEqual(failures, {})


if __name__ == "__main__":
    unittest.main()
