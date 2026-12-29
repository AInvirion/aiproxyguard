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

from __future__ import annotations

import logging
import re
import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from aiproxyguard.signatures.models import Signature, SignatureSet

logger = logging.getLogger(__name__)

# Detects Unicode character class ranges that are unsafe for Hyperscan.
# Hyperscan operates in byte-level mode by default, so Unicode ranges like
# [Ⓐ-ⓩ] or [\u24b6-\u24e9] are miscompiled and produce false positives on
# non-English text (e.g. Spanish ¡/¿, accented Latin, CJK characters).
#
# This pattern matches character classes containing:
# 1. Literal non-ASCII char adjacent to `-` (e.g., [Ⓐ-ⓩ])
# 2. Unicode escape sequences adjacent to `-` (e.g., [\u24b6-\u24e9])
#
# The pattern handles escaped characters inside classes (e.g., [\]Ⓐ-ⓩ]).
_UNICODE_ESCAPE = r"\\u[0-9a-fA-F]{4}|\\U[0-9a-fA-F]{8}|\\x[0-9a-fA-F]{2}"
_NON_ASCII_LITERAL = r"[^\x00-\x7f]"
_UNICODE_CHAR = rf"(?:{_UNICODE_ESCAPE}|{_NON_ASCII_LITERAL})"
_CLASS_CONTENT = r"(?:[^\]\\]|\\.)*"  # Match class content, handling escapes
_UNICODE_RANGE_IN_CLASS_RE = re.compile(
    rf"\[{_CLASS_CONTENT}(?:{_UNICODE_CHAR}-|-{_UNICODE_CHAR}){_CLASS_CONTENT}\]"
)


def _needs_unicode_fallback(pattern: str) -> bool:
    """Return True if pattern contains a Unicode character class range unsafe for Hyperscan.

    Patterns like ``[Ⓐ-ⓩ]`` or ``[\\u24b6-\\u24e9]`` are miscompiled by
    Hyperscan operating in byte-level mode, causing false positives on
    benign non-English text. Such patterns are routed to Python ``re``
    (Unicode-aware) instead.
    """
    return bool(_UNICODE_RANGE_IN_CLASS_RE.search(pattern))


# Detect available regex engine with fallback chain:
# 1. Hyperscan (x86_64, ~100x faster)
# 2. google-re2 (ARM64 or when hyperscan unavailable)
# 3. Python re (fallback)

_REGEX_ENGINE: str = "re"

try:
    import hyperscan

    # Verify hyperscan is actually functional (not just stub bindings)
    # Database class must exist and have compile/scan methods
    if hasattr(hyperscan, "Database"):
        _test_db = hyperscan.Database()
        if hasattr(_test_db, "compile") and hasattr(_test_db, "scan"):
            _REGEX_ENGINE = "hyperscan"
            logger.info("Using Hyperscan for high-performance regex matching")
        else:
            raise ImportError("Hyperscan Database missing compile/scan methods")
        del _test_db
    else:
        raise ImportError("Hyperscan bindings incomplete - missing Database")
except ImportError:
    try:
        import re2

        _REGEX_ENGINE = "re2"
        logger.info("Using google-re2 for regex matching")
    except ImportError:
        logger.warning("Neither hyperscan nor re2 available, falling back to Python re")


def get_regex_engine() -> str:
    """Return the name of the active regex engine."""
    return _REGEX_ENGINE


@dataclass
class ScanMatch:
    signature: Signature
    matched_pattern: str
    matched_text: str
    start: int
    end: int


class BaseRegexScanner(ABC):
    """Abstract base class for regex scanners."""

    def __init__(self, signatures: SignatureSet) -> None:
        self._signatures = signatures

    @abstractmethod
    def scan(self, text: str) -> list[ScanMatch]:
        """Scan text for pattern matches."""
        ...

    @abstractmethod
    def reload(self, signatures: SignatureSet) -> None:
        """Reload patterns from new signature set."""
        ...


class HyperscanScanner(BaseRegexScanner):
    """High-performance regex scanner using Intel Hyperscan."""

    def __init__(self, signatures: SignatureSet) -> None:
        super().__init__(signatures)
        self._db: hyperscan.Database | None = None
        self._pattern_map: list[tuple[str, Signature]] = []
        # Thread-local storage for scratch spaces to avoid HS_SCRATCH_IN_USE (-10) errors
        self._scratch_local = threading.local()
        # Patterns with Unicode character class ranges are compiled here with
        # Python re (Unicode-aware) instead of Hyperscan to avoid false positives
        # caused by Hyperscan's byte-level range miscompilation (see issue #53).
        self._unicode_fallback: list[tuple[re.Pattern[str], str, Signature]] = []
        # Lock to protect _db, _pattern_map, and _unicode_fallback during reload.
        # scan() runs in thread pool workers while reload() is called from the
        # event loop, so we need synchronization to avoid corrupted state.
        self._lock = threading.RLock()
        try:
            self._compile_database()
        except RuntimeError as e:
            logger.error(f"Starting without regex rules: {e}")

    @staticmethod
    def _compile(expressions: list[bytes]) -> hyperscan.Database:
        """Compile expressions into one database; match ids are list positions."""
        import hyperscan

        db = hyperscan.Database()
        # HS_FLAG_CASELESS only - SOM_LEFTMOST removed to allow larger patterns
        # Trade-off: We only get match end position, not start
        db.compile(
            expressions=expressions,
            ids=list(range(len(expressions))),
            flags=[hyperscan.HS_FLAG_CASELESS] * len(expressions),
        )
        return db

    def _drop_rejected(self, patterns: list[tuple[str, Signature]]) -> list[tuple[str, Signature]]:
        """Return the patterns Hyperscan accepts on their own, logging the others."""
        import hyperscan

        # Bundles of different tiers repeat rules, so try each pattern once
        errors: dict[str, str | None] = {}
        usable: list[tuple[str, Signature]] = []
        for pattern, sig in patterns:
            if pattern not in errors:
                try:
                    self._compile([pattern.encode("utf-8")])
                    errors[pattern] = None
                except hyperscan.error as e:
                    errors[pattern] = str(e)
            if errors[pattern] is None:
                usable.append((pattern, sig))
            else:
                logger.error(f"Skipping a pattern of rule {sig.id}: {errors[pattern]}")
        return usable

    def _compile_database(self) -> None:
        """Compile all patterns into a Hyperscan database.

        Hyperscan compiles the whole set or nothing, so when it refuses the set,
        the patterns it can't use are found and left out. The new state is only
        swapped in once it is complete.

        Raises:
            RuntimeError: There were patterns but no usable database could be built.
                The previous rules stay active.
        """
        import hyperscan

        patterns = self._signatures.all_patterns()
        pattern_map: list[tuple[str, Signature]] = []
        unicode_fallback: list[tuple[re.Pattern[str], str, Signature]] = []

        for pattern, sig in patterns:
            if _needs_unicode_fallback(pattern):
                # Route to Python re to avoid Hyperscan byte-level miscompilation
                try:
                    compiled = re.compile(pattern, re.IGNORECASE | re.UNICODE)
                    unicode_fallback.append((compiled, pattern, sig))
                except re.error as e:
                    logger.error(f"Skipping a pattern of rule {sig.id}: {e}")
            else:
                pattern_map.append((pattern, sig))

        db: hyperscan.Database | None = None
        if pattern_map:
            try:
                db = self._compile([p.encode("utf-8") for p, _ in pattern_map])
            except hyperscan.error:
                pattern_map = self._drop_rejected(pattern_map)
                if pattern_map:
                    try:
                        db = self._compile([p.encode("utf-8") for p, _ in pattern_map])
                    except hyperscan.error as e:
                        raise RuntimeError(f"Hyperscan refused the rule set: {e}") from e

        if patterns and not pattern_map and not unicode_fallback:
            raise RuntimeError(f"None of the {len(patterns)} patterns could be used")

        with self._lock:
            self._db = db
            self._pattern_map = pattern_map
            self._unicode_fallback = unicode_fallback
        logger.debug(
            f"Compiled {len(pattern_map)} patterns into Hyperscan database, "
            f"{len(unicode_fallback)} patterns using Unicode fallback"
        )

    def _get_scratch(self) -> hyperscan.Scratch | None:
        """Get or create a thread-local scratch space for the current database."""
        import hyperscan

        if self._db is None:
            return None

        # Check if this thread already has a scratch for the current db
        scratch = getattr(self._scratch_local, "scratch", None)
        db_id = getattr(self._scratch_local, "db_id", None)

        # Create new scratch if none exists or if db was recompiled
        current_db_id = id(self._db)
        if scratch is None or db_id != current_db_id:
            try:
                scratch = hyperscan.Scratch(self._db)
                self._scratch_local.scratch = scratch
                self._scratch_local.db_id = current_db_id
            except hyperscan.error as e:
                logger.error(f"Failed to allocate Hyperscan scratch: {e}")
                return None

        return scratch

    def scan(self, text: str) -> list[ScanMatch]:
        """Scan text using Hyperscan batch matching plus Unicode-safe fallback."""
        import hyperscan

        matches: list[ScanMatch] = []

        # Take a snapshot of the current state under lock to avoid races with reload()
        with self._lock:
            db = self._db
            pattern_map = self._pattern_map
            unicode_fallback = self._unicode_fallback

        # --- Hyperscan scan (byte-level, safe patterns only) ---
        if db is not None and pattern_map:
            scratch = self._get_scratch()
            if scratch is not None:
                text_bytes = text.encode("utf-8")

                def on_match(
                    pattern_id: int,
                    start: int,
                    end: int,
                    flags: int,
                    context: object,
                ) -> bool | None:
                    """Callback for each Hyperscan match.

                    Note: Without SOM_LEFTMOST, start is always 0 (scan offset).
                    We estimate matched text by taking up to 100 chars before end.
                    """
                    if pattern_id < len(pattern_map):
                        pattern, signature = pattern_map[pattern_id]
                        # Estimate start since SOM_LEFTMOST is disabled
                        estimated_start = max(0, end - 100)
                        matched_text = text_bytes[estimated_start:end].decode(
                            "utf-8", errors="replace"
                        )
                        matches.append(
                            ScanMatch(
                                signature=signature,
                                matched_pattern=pattern,
                                matched_text=matched_text,
                                start=estimated_start,
                                end=end,
                            )
                        )
                    # Falsy return keeps Hyperscan scanning; truthy would halt it.
                    return None

                try:
                    # Use thread-local scratch to avoid HS_SCRATCH_IN_USE errors
                    db.scan(text_bytes, on_match, scratch=scratch, context=matches)
                except hyperscan.error as e:
                    logger.error(f"Hyperscan scan error: {e}")

        # --- Unicode fallback scan (Python re, codepoint-aware) ---
        for compiled, pattern, signature in unicode_fallback:
            for match in compiled.finditer(text):
                matches.append(
                    ScanMatch(
                        signature=signature,
                        matched_pattern=pattern,
                        matched_text=match.group(),
                        start=match.start(),
                        end=match.end(),
                    )
                )

        return matches

    def reload(self, signatures: SignatureSet) -> None:
        """Recompile database with new signatures.

        Raises RuntimeError and keeps the previous rules if none can be used.
        """
        self._signatures = signatures
        self._compile_database()


class Re2Scanner(BaseRegexScanner):
    """Regex scanner using google-re2."""

    def __init__(self, signatures: SignatureSet) -> None:
        super().__init__(signatures)
        self._compiled: list[tuple[re2._Regexp, str, Signature]] = []
        self._compile_patterns()

    def _compile_patterns(self) -> None:
        """Compile patterns using re2."""
        import re2

        self._compiled = []
        # Create options for case-insensitive matching
        options = re2.Options()
        options.case_sensitive = False

        for pattern, signature in self._signatures.all_patterns():
            try:
                # re2.compile takes pattern and optional Options
                compiled = re2.compile(pattern, options)
                self._compiled.append((compiled, pattern, signature))
            except re2.error as e:
                logger.warning(f"Failed to compile re2 pattern {pattern!r}: {e}")

    def scan(self, text: str) -> list[ScanMatch]:
        """Scan text using re2."""
        matches: list[ScanMatch] = []
        for compiled, pattern, signature in self._compiled:
            for match in compiled.finditer(text):
                matches.append(
                    ScanMatch(
                        signature=signature,
                        matched_pattern=pattern,
                        matched_text=match.group(),
                        start=match.start(),
                        end=match.end(),
                    )
                )
        return matches

    def reload(self, signatures: SignatureSet) -> None:
        """Recompile patterns with new signatures."""
        self._signatures = signatures
        self._compiled = []
        self._compile_patterns()


class PythonReScanner(BaseRegexScanner):
    """Fallback regex scanner using Python's re module."""

    def __init__(self, signatures: SignatureSet) -> None:
        super().__init__(signatures)
        self._compiled: list[tuple[re.Pattern[str], str, Signature]] = []
        self._compile_patterns()

    def _compile_patterns(self) -> None:
        """Compile patterns using Python re."""
        self._compiled = []
        for pattern, signature in self._signatures.all_patterns():
            try:
                compiled = re.compile(pattern, re.IGNORECASE)
                self._compiled.append((compiled, pattern, signature))
            except re.error as e:
                logger.warning(f"Failed to compile re pattern {pattern!r}: {e}")

    def scan(self, text: str) -> list[ScanMatch]:
        """Scan text using Python re."""
        matches: list[ScanMatch] = []
        for compiled, pattern, signature in self._compiled:
            for match in compiled.finditer(text):
                matches.append(
                    ScanMatch(
                        signature=signature,
                        matched_pattern=pattern,
                        matched_text=match.group(),
                        start=match.start(),
                        end=match.end(),
                    )
                )
        return matches

    def reload(self, signatures: SignatureSet) -> None:
        """Recompile patterns with new signatures."""
        self._signatures = signatures
        self._compiled = []
        self._compile_patterns()


class RegexScanner(BaseRegexScanner):
    """
    Regex scanner with automatic engine selection.

    Selects the best available engine:
    1. Hyperscan (x86_64) - ~100x faster batch matching
    2. google-re2 (ARM64) - safer and faster than Python re
    3. Python re - fallback when nothing else is available
    """

    def __init__(self, signatures: SignatureSet) -> None:
        super().__init__(signatures)
        self._engine: BaseRegexScanner = self._create_engine(signatures)

    def _create_engine(self, signatures: SignatureSet) -> BaseRegexScanner:
        """Create the best available regex engine."""
        if _REGEX_ENGINE == "hyperscan":
            return HyperscanScanner(signatures)
        elif _REGEX_ENGINE == "re2":
            return Re2Scanner(signatures)
        else:
            return PythonReScanner(signatures)

    @property
    def engine_name(self) -> str:
        """Return the name of the underlying engine."""
        return _REGEX_ENGINE

    def scan(self, text: str) -> list[ScanMatch]:
        """Scan text for pattern matches using the selected engine."""
        return self._engine.scan(text)

    def reload(self, signatures: SignatureSet) -> None:
        """Reload patterns - recompiles the engine database."""
        self._signatures = signatures
        self._engine.reload(signatures)
