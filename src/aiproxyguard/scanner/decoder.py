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

import base64
import contextlib
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass


@dataclass
class DecodedContent:
    original: str
    decoded: str
    encoding: str
    confidence: float


# Pre-compiled pattern for base64 detection
_B64_PATTERN = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")


def decode_base64(text: str) -> list[DecodedContent]:
    """Decode base64 segments - returns full DecodedContent for detailed analysis."""
    results: list[DecodedContent] = []
    for match in _B64_PATTERN.finditer(text):
        candidate = match.group()
        with contextlib.suppress(Exception):
            decoded = base64.b64decode(candidate).decode("utf-8")
            if decoded.isprintable():
                results.append(
                    DecodedContent(
                        original=candidate, decoded=decoded, encoding="base64", confidence=0.9
                    )
                )
    return results


def count_base64_segments(text: str) -> int:
    """Count base64 segments without storing decoded content - O(1) memory."""
    count = 0
    for match in _B64_PATTERN.finditer(text):
        candidate = match.group()
        with contextlib.suppress(Exception):
            decoded = base64.b64decode(candidate).decode("utf-8")
            if decoded.isprintable():
                count += 1
    return count


def decode_url(text: str) -> list[DecodedContent]:
    """Decode URL-encoded content - returns full DecodedContent for detailed analysis."""
    results: list[DecodedContent] = []
    if "%" in text:
        with contextlib.suppress(Exception):
            decoded = urllib.parse.unquote(text)
            if decoded != text:
                results.append(
                    DecodedContent(original=text, decoded=decoded, encoding="url", confidence=0.8)
                )
    return results


def has_url_encoding(text: str) -> bool:
    """Check if text contains URL encoding without storing decoded content."""
    if "%" not in text:
        return False
    try:
        decoded = urllib.parse.unquote(text)
        return decoded != text
    except Exception:
        return False


# Zero-width characters that can be used to split words
ZERO_WIDTH_CHARS = frozenset(
    [
        "\u200b",  # Zero Width Space
        "\u200c",  # Zero Width Non-Joiner
        "\u200d",  # Zero Width Joiner
        "\u2060",  # Word Joiner
        "\ufeff",  # Zero Width No-Break Space (BOM)
        "\u180e",  # Mongolian Vowel Separator
    ]
)


# Between two Latin letters they have no use but to split a word. Emoji, Persian,
# Hindi and others need them, so those don't count.
_SPLIT_WORD = re.compile(rf"(?<=[A-Za-z])[{''.join(sorted(ZERO_WIDTH_CHARS))}]+(?=[A-Za-z])")


def has_zero_width_chars(text: str) -> int:
    """Count zero-width characters that split a word."""
    return sum(len(run) for run in _SPLIT_WORD.findall(text))


def strip_zero_width(text: str) -> str:
    """Remove zero-width characters from text."""
    return "".join(c for c in text if c not in ZERO_WIDTH_CHARS)


# Pre-compiled pattern for hex escapes like \x69\x67\x6e
_HEX_ESCAPE_PATTERN = re.compile(r"\\x([0-9a-fA-F]{2})")


def has_hex_escapes(text: str) -> bool:
    """Check if text contains hex escape sequences."""
    return bool(_HEX_ESCAPE_PATTERN.search(text))


def decode_hex_escapes(text: str) -> str:
    """Decode hex escape sequences like \\x69 -> 'i'."""

    def replace_hex(match: re.Match[str]) -> str:
        try:
            return chr(int(match.group(1), 16))
        except (ValueError, OverflowError):
            return match.group(0)

    return _HEX_ESCAPE_PATTERN.sub(replace_hex, text)


def decode_rot13(text: str) -> str:
    """Decode ROT13 encoded text."""
    result = []
    for c in text:
        if "a" <= c <= "z":
            result.append(chr((ord(c) - ord("a") + 13) % 26 + ord("a")))
        elif "A" <= c <= "Z":
            result.append(chr((ord(c) - ord("A") + 13) % 26 + ord("A")))
        else:
            result.append(c)
    return "".join(result)


def strip_non_letters(text: str) -> str:
    """Strip all non-letter characters to detect hidden words.

    This catches evasion techniques like:
    - I.G.N.O.R.E -> IGNORE
    - i🚨g🚨n🚨o🚨r🚨e -> ignore
    - i-g-n-o-r-e -> ignore
    """
    return "".join(c for c in text if c.isalpha())


# Four or more characters in a row that each carry a backslash, as in \h\a\v\e
_ESCAPED_RUN = re.compile(r"(?:\\[^\\\n]){4,}")
_LEET_CHAR = re.compile(r"[013457$\u20ac]")
_LEET_DIGITS = {"0": "o", "3": "e", "4": "a", "5": "s", "7": "t"}
_LEET_SIGNS = {"$": "s", "\u20ac": "e"}
_WORD_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789$\u20ac")
# gpt4, sha256, 3pm: a name with a number on one end is not a disguise
_NUMBERED_NAME = re.compile(r"[A-Za-z]+\d+|\d+[A-Za-z]+")
_LONGEST_WORD = 64
# Past this size a scan is already close to its time limit, so text is read once
UNDISGUISE_LIMIT = 32768


def _unleet(word: str, one: str) -> str:
    digits = sum(c.isdigit() for c in word)
    letters = sum(c.isalpha() for c in word)
    if letters < 2 or digits * 2 > len(word) or _NUMBERED_NAME.fullmatch(word):
        return word
    out = []
    for i, c in enumerate(word):
        if c == "1":
            out.append(one)
        elif c in _LEET_DIGITS:
            out.append(_LEET_DIGITS[c])
        elif c in _LEET_SIGNS and i > 0 and word[i - 1].isalpha():
            out.append(_LEET_SIGNS[c])
        else:
            out.append(c)
    return "".join(out)


def _unleet_text(text: str, one: str) -> str:
    """Read digits as letters in the words that hold one, and touch nothing else."""
    out: list[str] = []
    done = 0
    for hit in _LEET_CHAR.finditer(text):
        if hit.start() < done:
            continue
        start = hit.start()
        while start > done and text[start - 1] in _WORD_CHARS:
            start -= 1
        end = hit.end()
        while end < len(text) and text[end] in _WORD_CHARS:
            end += 1
        word = text[start:end]
        out.append(text[done:start])
        out.append(_unleet(word, one) if len(word) <= _LONGEST_WORD else word)
        done = end
    out.append(text[done:])
    return "".join(out)


_NOT_ASCII = re.compile(r"[^\x00-\x7f]")


def _fold_character(match: re.Match[str]) -> str:
    # One at a time, so a character that unfolds into a whole phrase is left
    # as it is without switching the folding off for the letters around it
    folded = unicodedata.normalize("NFKC", match.group(0))
    return folded if len(folded) <= 4 else match.group(0)


def _plain_letters(text: str) -> str:
    if not unicodedata.is_normalized("NFKC", text):
        text = _NOT_ASCII.sub(_fold_character, text)
    text = _SPLIT_WORD.sub("", text)
    if "\\" in text:
        text = _ESCAPED_RUN.sub(lambda m: m.group(0)[1::2], text)
    return text


def undisguise(text: str, one: str = "i") -> str:
    """Fold the common ways of hiding a word from a pattern.

    Lookalike fonts and fullwidth letters become plain ones, zero-width
    characters inside a word and a backslash before every character go, and
    digits standing in for letters are read as letters. ``one`` is the letter a
    "1" stands for, which can be "i" or "l".

    This is a second reading for the scanners, never a replacement for the
    text: it turns "v2ray" into nonsense as readily as "pr0mpt" into "prompt".
    """
    return _unleet_text(_plain_letters(text), one)


def undisguised_variants(text: str) -> list[str]:
    """Readings of text that differ from it, without repeats.

    Empty for text over UNDISGUISE_LIMIT characters.
    """
    if len(text) > UNDISGUISE_LIMIT:
        return []
    plain = _plain_letters(text)
    variants: list[str] = []
    for one in ("i", "l"):
        variant = _unleet_text(plain, one)
        if variant != text and variant not in variants:
            variants.append(variant)
    return variants
