#!/usr/bin/env python3
"""In-container dq driver: decompile (filtered) functions to a JSON Lines file.

Invoked by ``docker/dq.Dockerfile``'s ENTRYPOINT as:

    python3 dq-decompile.py /in/<binary> /work/out.jsonl [/work/targets.json]

It runs radare2 analysis and decompiles each discovered function with the dq
``pdqj`` command. The driver fails if the plugin is unavailable.

``targets.json`` (optional) is a JSON list of ELF-file-space ADDRESSES (DWARF
low_pc). It only selects among the functions radare2 discovered on its own; a
target radare2 missed is never analyzed on request.

Output follows the schema of ``r2dec-decompile.py``: raw r2-space addresses,
which the host validates and rebases. ``stack_offsets`` replaces ``variables``
because dq names and types its variables in the C itself, and ``identifier``
names the decompiled function among the helpers dq prints before it.
"""

from __future__ import annotations

import json
import re
import sys
from collections import Counter
from typing import Any

import r2pipe

_R2_FLAGS = ["-2", "-e", "bin.relocs.apply=true", "-e", "scr.color=0"]
_SCHEMA_VERSION = 2

_DEFINITION_RE = re.compile(
    r"^[A-Za-z_][^;{\n]*?\b(?!__attribute__\b)([A-Za-z_]\w*)\s*\([^;{\n]*\)\s*\{", re.MULTILINE
)


def _require_pdq(r: r2pipe.open) -> None:
    if "pdqj" not in (r.cmd("pdq?") or ""):
        raise RuntimeError("radare2 dq plugin is unavailable")


def _addr_matches(addr: int, targets: set[int], is_arm: bool) -> bool:
    """Address membership, tolerating the ARM Thumb T-bit (odd vs even)."""
    return addr in targets or (is_arm and (addr ^ 1) in targets)


def _identifier(code: str) -> str | None:
    """The name of the last top-level definition, which is the decompiled function."""
    names = _DEFINITION_RE.findall(code)
    return names[-1] if names else None


def _stack_offsets(locations: list[dict[str, Any]]) -> dict[str, int]:
    """Map variable names to stack offsets measured from one base register.

    The type matcher calibrates one shift per function and offsets from different
    bases are not comparable, so only the most common base is kept.
    """
    locations = [
        loc
        for loc in locations
        if isinstance(loc, dict)
        and isinstance(loc.get("name"), str)
        and isinstance(loc.get("base"), str)
        and type(loc.get("offset")) is int
    ]
    if not locations:
        return {}
    base = Counter(location["base"] for location in locations).most_common(1)[0][0]
    return {loc["name"]: loc["offset"] for loc in locations if loc["base"] == base}


def _decompile(r: r2pipe.open, function: dict[str, Any], is_arm: bool) -> dict[str, Any] | None:
    addr = function["addr"]
    try:
        payload = json.loads(r.cmd(f"pdqj {addr:#x}"))
        if not isinstance(payload, dict) or int(payload.get("address", ""), 0) != addr:
            return None
    except (TypeError, ValueError):
        return None
    code = payload.get("code")
    if not isinstance(code, str) or not (identifier := _identifier(code)):
        return None
    addresses = payload.get("lineAddresses") or []
    locations = payload.get("stackLocations") or []
    if not isinstance(addresses, list) or not isinstance(locations, list):
        return None
    return {
        "code": code,
        "identifier": identifier,
        "size": function.get("size", 0),
        "is_thumb": is_arm and (function.get("bits") == 16 or bool(addr & 1)),
        "line_mappings": [
            {"line_number": line_number, "addresses": [address]}
            for line_number, address in enumerate(addresses, 1)
            if address is not None
        ],
        "stack_offsets": _stack_offsets(locations),
    }


def main() -> int:
    if len(sys.argv) < 3:
        print("usage: dq-decompile.py <binary> <out.jsonl> [targets.json]", file=sys.stderr)
        return 2
    binary, out_path = sys.argv[1:3]

    targets: set[int] | None = None
    if len(sys.argv) > 3 and sys.argv[3] != "NONE":
        with open(sys.argv[3]) as f:
            targets = set(json.load(f))

    r = r2pipe.open(binary, flags=_R2_FLAGS)
    try:
        _require_pdq(r)
        with open(out_path, "w", buffering=1) as out:
            print(json.dumps({"schema_version": _SCHEMA_VERSION, "command": "pdq"}), file=out)
            r.cmd("aaa")
            info = (r.cmdj("ij") or {}).get("bin") or {}
            baddr = info.get("baddr") or 0
            is_arm = info.get("arch") == "arm" and info.get("bits") != 64

            for function in r.cmdj("aflj") or []:
                addr = function["addr"]
                if targets and not _addr_matches(addr, targets, is_arm):
                    continue
                record = _decompile(r, function, is_arm) or {"code": ""}
                entry = {"addr": addr, "baddr": baddr, "name": function["name"], **record}
                print(json.dumps(entry), file=out)
    finally:
        r.quit()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
