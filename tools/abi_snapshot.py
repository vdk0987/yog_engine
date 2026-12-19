"""Snapshot and check the public C ABI declared in ``yog/include/api/yog.h``.

The 1.0 release freezes the C ABI: the enum values, the layout of the structs
callers allocate, and the set of exported ``yog_*`` functions.  A binding or an
embedder compiled against 1.0 must keep working against every 1.x library.

This tool turns the header into a small JSON manifest (``abi/yog-1.0.json``).
CI compares the header with the manifest, so an accidental ABI change fails the
build instead of shipping.  A deliberate change requires ``--update`` and a
versioning decision; see ``docs/ABI_POLICY.md``.

Usage::

    python tools/abi_snapshot.py            # print the snapshot
    python tools/abi_snapshot.py --check    # exit 1 when the header drifted
    python tools/abi_snapshot.py --update   # rewrite abi/yog-1.0.json

The parser is deliberately small: it reads the one public header, not arbitrary
C.  Layout values (sizes and offsets) are asserted by ``yog/tests/api/test_v2.c``
on every platform; this manifest freezes the declarations themselves.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HEADER = ROOT / "yog" / "include" / "api" / "yog.h"
MANIFEST = ROOT / "abi" / "yog-1.0.json"


def _strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    return re.sub(r"//[^\n]*", " ", text)


def _block_end(text: str, open_brace: int) -> int:
    depth = 0
    for index in range(open_brace, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return index
    raise ValueError("unbalanced braces in yog.h")


def _normalise(declaration: str) -> str:
    return re.sub(r"\s+", " ", declaration).strip()


def _enums(text: str) -> dict[str, dict[str, int]]:
    found: dict[str, dict[str, int]] = {}
    for match in re.finditer(r"typedef\s+enum\s*\{", text):
        end = _block_end(text, match.end() - 1)
        name_match = re.match(r"\s*([A-Za-z_]\w*)\s*;", text[end + 1 :])
        if not name_match:
            continue
        members: dict[str, int] = {}
        next_value = 0
        for item in text[match.end() : end].split(","):
            item = _normalise(item)
            if not item:
                continue
            if "=" in item:
                member, value = (part.strip() for part in item.split("=", 1))
                next_value = int(value, 0)
            else:
                member = item
            members[member] = next_value
            next_value += 1
        found[name_match.group(1)] = members
    return found


def _structs(text: str) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for match in re.finditer(r"typedef\s+struct\s*\{", text):
        end = _block_end(text, match.end() - 1)
        name_match = re.match(r"\s*([A-Za-z_]\w*)\s*;", text[end + 1 :])
        if not name_match:
            continue
        fields = [_normalise(field) for field in text[match.end() : end].split(";")]
        found[name_match.group(1)] = [field for field in fields if field]
    return found


def _opaque(text: str) -> list[str]:
    return sorted(set(re.findall(r"typedef\s+struct\s+\w+\s+([A-Za-z_]\w*)\s*;", text)))


def _functions(text: str) -> dict[str, str]:
    found: dict[str, str] = {}
    for match in re.finditer(r"(?m)^\s*YOG_API\s+([^;]+);", text):
        declaration = _normalise(match.group(1))
        names = re.findall(r"([A-Za-z_]\w*)\s*\(", declaration)
        if names:
            found[names[-1]] = declaration
    return found


def snapshot(header: Path = HEADER) -> dict:
    """Return the ABI surface of ``header`` as a JSON-serialisable dict."""
    text = _strip_comments(header.read_text(encoding="utf-8"))
    return {
        "enums": _enums(text),
        "structs": _structs(text),
        "opaque": _opaque(text),
        "functions": _functions(text),
    }


def load_manifest(path: Path = MANIFEST) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _difference(expected: dict, actual: dict) -> list[str]:
    problems: list[str] = []
    for section in ("enums", "structs", "opaque", "functions"):
        left, right = expected.get(section), actual.get(section)
        if left == right:
            continue
        if isinstance(left, dict) and isinstance(right, dict):
            for key in sorted(set(left) | set(right)):
                if key not in right:
                    problems.append(f"{section}.{key}: in manifest but not in header")
                elif key not in left:
                    problems.append(f"{section}.{key}: in header but not in manifest")
                elif left[key] != right[key]:
                    problems.append(f"{section}.{key}: {left[key]!r} != {right[key]!r}")
        else:
            problems.append(f"{section}: {left!r} != {right!r}")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--check", action="store_true", help="fail when the header and manifest differ")
    group.add_argument("--update", action="store_true", help="rewrite the manifest from the header")
    args = parser.parse_args(argv)

    current = snapshot()
    if args.update:
        MANIFEST.parent.mkdir(parents=True, exist_ok=True)
        MANIFEST.write_text(json.dumps(current, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"wrote {MANIFEST.relative_to(ROOT)}")
        return 0

    if args.check:
        problems = _difference(load_manifest(), current)
        if problems:
            print("ABI drift between yog.h and abi/yog-1.0.json:", file=sys.stderr)
            for problem in problems:
                print(f"  - {problem}", file=sys.stderr)
            print("If this change is intentional, update docs/ABI_POLICY.md and run --update.", file=sys.stderr)
            return 1
        print(f"ABI matches {MANIFEST.relative_to(ROOT)} ({len(current['functions'])} functions)")
        return 0

    print(json.dumps(current, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
