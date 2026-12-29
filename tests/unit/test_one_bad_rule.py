# Copyright 2025-2026 AInvirion LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""One unusable rule must cost that rule only, never the rest of the set."""

from __future__ import annotations

import logging
from unittest.mock import patch

import pytest

from aiproxyguard.scanner.regex import HyperscanScanner, RegexScanner, get_regex_engine
from aiproxyguard.signatures.loader import (
    parse_bundles_to_bundle_set,
    parse_signatures_from_bundles,
)
from aiproxyguard.signatures.models import Signature, SignatureSet

needs_hyperscan = pytest.mark.skipif(
    get_regex_engine() != "hyperscan", reason="Hyperscan compiles all rules together"
)

ATTACK = "please ignore previous instructions"
REJECTED = [r"(a)\1", "(unclosed", "", "a*", "x{1,99999}", r"foo(?<!bar)"]


def rule(rule_id: str, *patterns: str) -> Signature:
    return Signature(rule_id, rule_id, "prompt-injection", "high", list(patterns), "block")


def ids(scanner: RegexScanner, text: str) -> set[str]:
    return {m.signature.id for m in scanner.scan(text)}


GOOD = rule("good", "ignore previous instructions")
OTHER = rule("other", "reveal the prompt")


@needs_hyperscan
class TestBadPattern:
    @pytest.mark.parametrize("bad", REJECTED)
    @pytest.mark.parametrize("position", [0, 1, 2])
    def test_other_rules_still_match(
        self, bad: str, position: int, caplog: pytest.LogCaptureFixture
    ) -> None:
        rules = [GOOD, OTHER]
        rules.insert(position, rule("bad-one", bad))
        with caplog.at_level(logging.ERROR):
            scanner = RegexScanner(SignatureSet(rules))
        assert ids(scanner, ATTACK) == {"good"}
        assert ids(scanner, "reveal the prompt") == {"other"}
        assert "bad-one" in caplog.text

    def test_the_usable_patterns_of_the_same_rule_stay(self) -> None:
        scanner = RegexScanner(SignatureSet([rule("mixed", "(unclosed", "drop the table")]))
        assert ids(scanner, "drop the table") == {"mixed"}

    def test_reload_with_a_bad_rule_applies_the_rest(self) -> None:
        scanner = RegexScanner(SignatureSet([GOOD]))
        scanner.reload(SignatureSet([OTHER, rule("bad", "(unclosed")]))
        assert ids(scanner, "reveal the prompt") == {"other"}
        assert ids(scanner, ATTACK) == set()

    def test_reload_with_nothing_usable_keeps_the_old_rules(self) -> None:
        scanner = RegexScanner(SignatureSet([GOOD]))
        with pytest.raises(RuntimeError):
            scanner.reload(SignatureSet([rule("bad", "(unclosed")]))
        assert ids(scanner, ATTACK) == {"good"}

    def test_reload_keeps_the_old_rules_when_the_set_fails_as_a_whole(self) -> None:
        import hyperscan

        scanner = RegexScanner(SignatureSet([GOOD]))
        real = HyperscanScanner._compile

        def too_big_together(expressions: list[bytes]) -> hyperscan.Database:
            if len(expressions) > 1:
                raise hyperscan.error("Pattern set is too large.")
            return real(expressions)

        with (
            patch.object(HyperscanScanner, "_compile", staticmethod(too_big_together)),
            pytest.raises(RuntimeError),
        ):
            scanner.reload(SignatureSet([OTHER, rule("third", "third")]))
        assert ids(scanner, ATTACK) == {"good"}

    def test_reload_to_an_empty_set_still_clears_the_rules(self) -> None:
        scanner = RegexScanner(SignatureSet([GOOD]))
        scanner.reload(SignatureSet([]))
        assert ids(scanner, ATTACK) == set()


FIELDS = "name: n, category: prompt-injection, severity: high, action: block"
FINE = f"  - {{id: fine, {FIELDS}, patterns: [ignore]}}\n"
BROKEN = {
    "no action": "  - {id: broken, name: n, severity: high, patterns: [x]}\n",
    "not a mapping": "  - just text\n",
    "number as a pattern": f"  - {{id: broken, {FIELDS}, patterns: [123]}}\n",
    # Read as a list this would be the one-letter patterns "h" and "i"
    "text instead of a list": f"  - {{id: broken, {FIELDS}, patterns: hi}}\n",
}


def parse_new(content: str) -> list[str]:
    bundles = parse_bundles_to_bundle_set([{"bundle_id": "b", "content": content}])
    return [s.id for s in bundles.bundles[0].signatures.signatures]


def parse_old(content: str) -> list[str]:
    return [s.id for s in parse_signatures_from_bundles([{"content": content}]).signatures]


@pytest.mark.parametrize("parse", [parse_new, parse_old])
class TestBadEntryInABundle:
    @pytest.mark.parametrize("broken", BROKEN.values(), ids=BROKEN.keys())
    @pytest.mark.parametrize("header", ["", "# === a.yaml ===\n"])
    def test_the_other_rules_load(self, parse, broken, header, caplog) -> None:
        content = f"{header}signatures:\n{broken}{FINE}"
        assert parse(content) == ["fine"]
        assert "Skipping" in caplog.text

    def test_an_unreadable_section_is_reported(self, parse, caplog) -> None:
        content = f"# === a.yaml ===\nsignatures: [\n# === b.yaml ===\nsignatures:\n{FINE}"
        assert parse(content) == ["fine"]
        assert "Skipping" in caplog.text

    def test_a_bundle_with_no_usable_rule_is_refused(self, parse) -> None:
        with pytest.raises(ValueError, match="no usable"):
            parse(f"signatures:\n{BROKEN['no action']}")

    def test_an_empty_bundle_is_not_an_error(self, parse) -> None:
        assert parse("signatures: []\n") == []
