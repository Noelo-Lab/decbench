"""Zword backend via the ``zword`` CLI.

One ``zword sweep-export`` per binary discovers the functions and decompiles them
all into a TSV of ``address, status, base64 C, JSON artifact pins``. Zword is never
told where functions start (its ``decompile --assume-entry`` is not used), so a
function its own discovery misses is a miss, as for every other backend. The C is
stored exactly as printed.

For each kept function two saved documents supply the native evidence type_match
uses: ``read-decompilation`` (the printed lines with their tokens) and the ``ssa``
semantic document (the instructions each token was made from). A token that only
reads a variable cites the instruction that computed the value, which belongs to
another line, so it adds nothing to its own line.

Locate the CLI via ``$ZWORD_BIN`` or ``zword`` on ``$PATH``.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from decbench.decompilers.base import Decompiler
from decbench.decompilers.raw import common
from decbench.decompilers.registry import register_decompiler
from decbench.models.decompilation import (
    DecompilationResult,
    DecompilerMetadata,
    FunctionDecompilation,
    VariableInfo,
)

_l = logging.getLogger(__name__)

_EVIDENCE_WORKERS = 4
_LINE_PAGE = 128
_DOCUMENT_PAGE = 65536

_HEADER = re.compile(r"^(?![\s#]|//)[^;={}\n]*?\b([A-Za-z_]\w*)\(.*\{\s*$", re.MULTILINE)
_ASSIGNED = re.compile(rb"\s*=(?!=)")
_BELOW_ENTRY_SP = re.compile(r"(?:local|buf)_([0-9a-f]+)(?:_\d+)?")
_BELOW_SAVED_RBP = re.compile(r"var_([0-9a-f]+)(?:_\d+)?")
_ABOVE_ENTRY_SP = re.compile(r"(?:stack_|local_res)([0-9a-f]+)(?:_\d+)?")


@dataclass
class _Row:
    """One function of a ``sweep-export`` TSV."""

    address: int
    code: str
    artifact_id: str | None

    @property
    def name(self) -> str:
        headers = _HEADER.findall(self.code)
        own = f"sub_{self.address & ~1:x}"
        return own if own in headers or not headers else str(headers[-1])


def frame_offset(name: str) -> int | None:
    """Offset from the stack pointer at entry that Zword encodes in a frame variable's name."""
    if m := _BELOW_ENTRY_SP.fullmatch(name):
        return -int(m[1], 16)
    if m := _BELOW_SAVED_RBP.fullmatch(name):
        return -8 - int(m[1], 16)
    if m := _ABOVE_ENTRY_SP.fullmatch(name):
        return int(m[1], 16)
    return None


def line_addresses(lines: list[dict[str, Any]], document: dict[str, Any]) -> dict[int, set[int]]:
    """Map each 1-based printed line to the instructions its tokens were made from.

    A token is ``[start, length, kind, origin, basis, flags, entity kind, entity]`` in
    UTF-8 bytes; flag 2 with entity kind 1 marks a variable.
    """
    instructions, origins = document.get("instructions") or [], document.get("origins") or []
    out: dict[int, set[int]] = {}
    for number, line in enumerate(lines, 1):
        text = line["text"].encode()
        for token in line.get("tokens") or []:
            start, length, origin = token[0], token[1], token[3]
            is_variable = len(token) > 6 and token[5] & 2 and token[6] == 1
            if not length or (is_variable and not _ASSIGNED.match(text, start + length)):
                continue
            for index in origins[origin]:
                out.setdefault(number, set()).add(int(instructions[index][0]))
    return out


def variables_of(code: str, name: str, addresses: dict[int, set[int]]) -> list[VariableInfo]:
    """The parameters (ABI order) and locals Zword declares, with their occurrences."""
    from decbench.metrics.variable_features import discover_variables, variable_occurrence_lines

    found = discover_variables(code, name)
    lines = variable_occurrence_lines(code, name, [v.name for v in found])
    return [
        VariableInfo(
            name=v.name,
            type=v.type,
            kind=v.kind,
            arg_index=v.arg_index,
            stack_offset=frame_offset(v.name),
            line_numbers=list(lines.get(v.name, ())),
            addresses=sorted({a for n in lines.get(v.name, ()) for a in addresses.get(n, ())}),
        )
        for v in found
    ]


@register_decompiler("zword")
class RawZwordDecompiler(Decompiler):
    """Zword driven through its whole-binary CLI sweep."""

    name = "zword"
    display_name = "Zword"

    @staticmethod
    def _zword_bin() -> str | None:
        env = os.environ.get("ZWORD_BIN")
        if env:
            return env if os.access(env, os.X_OK) else None
        return shutil.which("zword")

    def is_available(self) -> bool:
        return self._zword_bin() is not None

    def get_version(self) -> str | None:
        exe = self._zword_bin()
        if exe is None:
            return None
        try:
            p = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.SubprocessError):
            return "unknown"
        m = re.search(r"\d+\.\d+\.\d+\S*", p.stdout)
        return m[0] if m else "unknown"

    def _sweep_command(self, binary_path: Path, output: Path, store: Path) -> list[str]:
        exe = self._zword_bin()
        assert exe is not None
        deadline_ms = int(self.config.function_timeout_seconds * 1000)
        return [
            *(exe, "sweep-export", str(binary_path)),
            *("--output", str(output), "--store", str(store)),
            *("--workers", str(_EVIDENCE_WORKERS), "--candidate-deadline-ms", str(deadline_ms)),
        ]

    @staticmethod
    def _run(command: list[str], deadline: float) -> dict[str, Any]:
        timeout = max(1.0, deadline - time.monotonic())
        p = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
        try:
            reply = json.loads(p.stdout)
        except ValueError:
            raise RuntimeError(f"zword exited {p.returncode}: {p.stderr[-300:]}") from None
        if p.returncode != 0:
            raise RuntimeError(f"zword {reply.get('status')}: {reply.get('message')}")
        return dict(reply)

    @staticmethod
    def _rows(tsv: Path) -> Iterator[_Row]:
        with open(tsv, encoding="utf-8") as f:
            for line in f:
                address, _status, code, pins = line.rstrip("\n").split("\t")
                yield _Row(
                    int(address, 16),
                    base64.b64decode(code).decode("utf-8"),
                    json.loads(pins or "{}").get("decompilation_artifact_id"),
                )

    def _line_addresses(
        self, row: _Row, binary_id: str, store: Path, deadline: float
    ) -> dict[int, set[int]]:
        exe = self._zword_bin()
        assert exe is not None and row.artifact_id is not None
        pin = [binary_id, hex(row.address), row.artifact_id]
        lines: list[dict[str, Any]] = []
        offset: int | None = 0
        while offset is not None:
            page = [*pin, "--store", str(store), "--limit", str(_LINE_PAGE)]
            reply = self._run([exe, "read-decompilation", *page, "--offset", str(offset)], deadline)
            lines += reply["lines"]
            offset = reply.get("next_offset")
        if "\n".join(line["text"] for line in lines).rstrip() != row.code.rstrip():
            raise RuntimeError("the saved lines differ from the exported text")
        data = b""
        offset = 0
        while offset is not None:
            page = [*pin, "ssa", "--store", str(store), "--limit", str(_DOCUMENT_PAGE)]
            reply = self._run(
                [exe, "read-semantic-document", *page, "--offset", str(offset)], deadline
            )
            data += base64.b64decode(reply["data_base64"])
            offset = reply.get("next_offset")
        return line_addresses(lines, json.loads(data))

    def decompile_binary(
        self,
        binary_path: Path,
        functions: list[tuple[str, int]] | None = None,
        output_dir: Path | None = None,
        function_names: set[int] | None = None,
        progress_path: Path | None = None,
    ) -> DecompilationResult:
        """Sweep a whole binary once, then keep the requested functions."""
        if not self.is_available():
            raise RuntimeError("zword CLI not found; set $ZWORD_BIN or add it to PATH")
        binary_path = Path(binary_path)
        start = time.time()
        deadline = time.monotonic() + self.config.binary_timeout_seconds
        version = self.get_version()
        decompiled: dict[str, FunctionDecompilation] = {}
        failed: list[str] = []
        no_evidence: dict[str, str] = {}

        def _result(**extra: Any) -> DecompilationResult:
            if no_evidence:
                extra["functions_without_line_evidence"] = dict(no_evidence)
            return DecompilationResult(
                binary_path=binary_path,
                binary_name=binary_path.stem,
                decompiler=DecompilerMetadata(
                    decompiler_name=self.id,
                    decompiler_version=version,
                    total_time_seconds=time.time() - start,
                    timeout_occurred=extra.get("error") == "timeout",
                    failed_functions=list(failed),
                    extra={"backend": "zword", "via": "raw", **extra},
                ),
                functions=dict(decompiled),
                output_dir=output_dir,
            )

        with tempfile.TemporaryDirectory(prefix="decbench_zword_") as work:
            store, tsv = Path(work) / "store", Path(work) / "sweep.tsv"
            try:
                sweep = self._run(self._sweep_command(binary_path, tsv, store), deadline)
                rows = {row.address: row for row in self._rows(tsv)}
            except subprocess.TimeoutExpired:
                failed.append("all")
                return _result(error="timeout")
            except Exception as e:  # noqa: BLE001
                _l.error("zword failed on %s: %s", binary_path, e)
                failed.append("all")
                return _result(error=str(e))

            text_range = common.elf_text_ranges(binary_path)
            addr_targets = common.addr_targets_of(function_names)
            names = {address: row.name for address, row in rows.items()}
            enumerated = [
                (names[address], address)
                for address in sorted(rows)
                if not common.should_skip_function(
                    names[address], address, text_range, addr_targets
                )
            ]
            if functions is not None:
                requested = {address for _name, address in functions}
                enumerated = [(n, a) for n, a in enumerated if a in requested]
            enumerated = common.narrow_to_source(
                enumerated, function_names, backend=self.name, binary_name=binary_path.name
            )

            def _evidence(target: tuple[str, int]) -> dict[int, set[int]] | Exception:
                row = rows[target[1]]
                if not row.code or row.artifact_id is None:
                    return {}
                try:
                    return self._line_addresses(row, sweep["binary_id"], store, deadline)
                except Exception as e:  # noqa: BLE001 - the text is scored without it
                    return e

            with ThreadPoolExecutor(_EVIDENCE_WORKERS) as pool:
                for (name, address), evidence in zip(
                    enumerated, pool.map(_evidence, enumerated), strict=True
                ):
                    code = rows[address].code
                    if not code.strip():
                        failed.append(name)
                        continue
                    if isinstance(evidence, Exception):
                        no_evidence[name] = str(evidence)[:200]
                        evidence = {}
                    key = name if name not in decompiled else f"{name}@{address:#x}"
                    decompiled[key] = FunctionDecompilation(
                        name=name,
                        address=address,
                        decompiled_code=code,
                        line_count=code.count("\n") + 1,
                        line_mappings=common.merge_line_addresses(evidence),
                        variables=variables_of(code, name, evidence),
                        metadata=common.extract_metrics(code),
                    )
                    if common.progress_due(progress_path):
                        common.dump_progress(progress_path, _result(partial=True))

        result = _result()
        if output_dir:
            output_dir.mkdir(parents=True, exist_ok=True)
            result.to_c_file(output_dir / f"{self.name}_{binary_path.stem}.c")
            result.to_toml(output_dir / f"{self.name}_{binary_path.stem}.toml")
        return result
