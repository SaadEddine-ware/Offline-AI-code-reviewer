"""Tests for static analysis rules."""

from __future__ import annotations

import re

from offline_code_reviewer.rules import COMPILED_RULES, RULES, SUGGESTIONS


class TestRules:
    """Verify rule definitions and compiled patterns."""

    def test_all_rules_have_ids(self):
        for category, rules in RULES.items():
            for rule in rules:
                assert "id" in rule, f"Rule in {category} missing 'id'"
                assert "name" in rule, f"Rule {rule.get('id')} missing 'name'"
                assert "pattern" in rule, f"Rule {rule.get('id')} missing 'pattern'"

    def test_all_rules_compile(self):
        for category, rules in COMPILED_RULES.items():
            for rule in rules:
                assert "compiled" in rule, f"Rule {rule.get('id')} not compiled"
                assert isinstance(rule["compiled"], type(re.compile("")))

    def test_rule_ids_are_unique(self):
        all_ids = []
        for rules in RULES.values():
            for rule in rules:
                all_ids.append(rule["id"])
        assert len(all_ids) == len(set(all_ids)), "Duplicate rule IDs found"

    def test_suggestions_cover_all_rules(self):
        all_ids = set()
        for rules in RULES.values():
            for rule in rules:
                all_ids.add(rule["id"])
        for rule_id in all_ids:
            assert rule_id in SUGGESTIONS, f"Missing suggestion for {rule_id}"

    def test_security_rules_match_hardcoded_secrets(self):
        pattern = next(
            r["compiled"]
            for r in COMPILED_RULES["security"]
            if r["id"] == "SEC001"
        )
        assert pattern.search('password = "secret123"')
        assert pattern.search("API_KEY = 'test'")
        assert not pattern.search("password = os.environ.get('PASS')")

    def test_security_rules_match_eval(self):
        pattern = next(
            r["compiled"]
            for r in COMPILED_RULES["security"]
            if r["id"] == "SEC003"
        )
        assert pattern.search("eval(user_input)")
        assert pattern.search("exec(code)")
        assert not pattern.search("ast.literal_eval(data)")

    def test_security_rules_match_shell_true(self):
        pattern = next(
            r["compiled"]
            for r in COMPILED_RULES["security"]
            if r["id"] == "SEC004"
        )
        assert pattern.search('subprocess.call(cmd, shell=True)')
        assert pattern.search('os.system("ls")')
        assert not pattern.search('subprocess.run(["ls"])')

    def test_bug_rules_match_bare_except(self):
        pattern = next(
            r["compiled"] for r in COMPILED_RULES["bugs"] if r["id"] == "BUG002"
        )
        assert pattern.search("except:\n    pass")
        assert not pattern.search("except ValueError:\n    pass")

    def test_bug_rules_match_true_comparison(self):
        pattern = next(
            r["compiled"] for r in COMPILED_RULES["bugs"] if r["id"] == "BUG008"
        )
        assert pattern.search("if x == True:")
        assert pattern.search("if x != False:")
        assert not pattern.search("if x is True:")

    def test_style_rules_match_long_lines(self):
        pattern = next(
            r["compiled"] for r in COMPILED_RULES["style"] if r["id"] == "STY001"
        )
        assert pattern.search("x" * 101)
        assert not pattern.search("x" * 100)

    def test_style_rules_match_semicolons(self):
        pattern = next(
            r["compiled"] for r in COMPILED_RULES["style"] if r["id"] == "STY003"
        )
        assert pattern.search("pass;")
        assert not pattern.search("pass")
