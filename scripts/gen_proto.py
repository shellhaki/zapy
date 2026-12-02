"""Generate ``zapy/_proto/`` bindings from the vendored ``WAProto.proto``.

Reads ``spec/proto/WAProto.proto`` (reused verbatim from upstream, never
hand-edited) and emits the official ``protobuf`` bindings. Never edit the
output; regenerate with this script.

Upstream compiles the same file with protobufjs, which is lenient. ``protoc``
is not, so this script applies mechanical, wire-preserving normalizations of
the kind upstream's own ``generate-proto.cjs`` already does (it rewrites
``required`` → ``optional`` into a ``WAProto.codegen.tmp.proto``):

1. Top-level enum values that collide across enums are prefixed with their
   enum type name (``NONE`` → ``HD_TYPE_NONE``). Field numbers are untouched.
2. Enums whose first value is not zero (illegal for open proto3 enums) get a
   ``<ENUM>_ZERO_SENTINEL = 0`` first value, plus ``option allow_alias`` when
   that enum already contains a zero. Only additions, no renames or renumbers.

Enum *numbers* never change, so wire behavior is identical; only Python-side
symbol names differ from the TS surface. This is logged in PORTING_STATUS.md
as an open review item.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

_ENUM_OPEN_RE = re.compile(r"^enum (\w+)\s*\{")
_VALUE_RE = re.compile(r"^(\s*)([A-Za-z_]\w*)\s*=\s*(-?\d+)")


@dataclass
class _EnumValue:
    name: str
    number: int
    line: int


@dataclass
class _Enum:
    name: str
    open: int
    start_depth: int
    values: list[_EnumValue] = field(default_factory=list)


def _strip_comment(line: str) -> str:
    cut = line.find("//")
    return line[:cut] if cut != -1 else line


def _scan_enums(lines: list[str]) -> list[_Enum]:
    """Return one record per enum: name, open line index, and value records."""
    enums: list[_Enum] = []
    current: _Enum | None = None
    depth = 0
    for index, line in enumerate(lines):
        code = _strip_comment(line).strip()
        if current is None:
            match = _ENUM_OPEN_RE.match(code)
            if match:
                current = _Enum(name=match.group(1), open=index, start_depth=depth)
        elif depth == current.start_depth + 1:
            match = _VALUE_RE.match(line)
            if match:
                current.values.append(
                    _EnumValue(
                        name=match.group(2),
                        number=int(match.group(3)),
                        line=index,
                    )
                )
        depth += line.count("{") - line.count("}")
        if current is not None and depth == current.start_depth:
            enums.append(current)
            current = None
    return enums


def normalize_proto(source: str) -> tuple[str, list[str]]:
    lines = source.splitlines()
    enums = _scan_enums(lines)
    notes: list[str] = []

    top_level = [e for e in enums if e.start_depth == 0]
    by_name: dict[str, list[tuple[str, int]]] = {}
    for enum in top_level:
        for value in enum.values:
            by_name.setdefault(value.name, []).append((enum.name, value.line))
    for name in sorted(by_name):
        users = by_name[name]
        if len({enum_name for enum_name, _ in users}) < 2:
            continue
        for enum_name, line_index in users:
            new_name = f"{enum_name}_{name}"
            lines[line_index] = re.sub(
                r"^(\s*)" + re.escape(name) + r"(?=\s*=)",
                r"\g<1>" + new_name,
                lines[line_index],
                count=1,
            )
            notes.append(f"renamed enum value {name} to {new_name}")

    insertions: list[tuple[int, list[str]]] = []
    for enum in enums:
        if not enum.values or enum.values[0].number == 0:
            continue
        sentinel = f"{enum.name}_ZERO_SENTINEL"
        if any(v.name == sentinel for v in enum.values):
            raise SystemExit(f"sentinel collision in enum {enum.name}")
        insert = [f"    {sentinel} = 0;"]
        if any(v.number == 0 for v in enum.values):
            insert.insert(0, "    option allow_alias = true;")
        insertions.append((enum.open, insert))
        notes.append(f"added zero sentinel to enum {enum.name}")
    # Apply descending so earlier anchors are not shifted by later insertions.
    for anchor, insert in sorted(insertions, reverse=True):
        lines[anchor + 1 : anchor + 1] = insert
    return "\n".join(lines) + "\n", notes


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    default_proto = str(ROOT / "spec" / "proto" / "WAProto.proto")
    parser.add_argument("--proto", default=default_proto)
    parser.add_argument("--out", default=str(ROOT / "zapy" / "_proto"))
    args = parser.parse_args()

    proto = Path(args.proto)
    if not proto.is_file():
        print(f"missing proto file: {proto}", file=sys.stderr)
        return 1
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "__init__.py").write_text(
        '"""Generated protobuf bindings for WAProto. Do not edit."""\n'
    )

    normalized, notes = normalize_proto(proto.read_text(encoding="utf-8"))
    # Temp file keeps the real basename: dots in the name become packages.
    tmp_proto = out / "WAProto.proto"
    tmp_proto.write_text(normalized, encoding="utf-8")
    try:
        completed = subprocess.run(
            [
                sys.executable,
                "-m",
                "grpc_tools.protoc",
                f"-I{out}",
                f"--python_out={out}",
                str(tmp_proto),
            ],
            capture_output=True,
            text=True,
        )
        if completed.returncode != 0:
            print(completed.stderr, file=sys.stderr)
            return completed.returncode
    finally:
        tmp_proto.unlink(missing_ok=True)
    generated = sorted(p.name for p in out.iterdir() if p.name != "__init__.py")
    print(f"generated: {generated} ({len(notes)} normalizations)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
