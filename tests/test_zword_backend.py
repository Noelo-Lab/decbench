from __future__ import annotations

import base64
import json
import os
from pathlib import Path

import pytest

from decbench.decompilers.raw.zword_raw import (
    RawZwordDecompiler,
    _Row,
    frame_offset,
    line_addresses,
)
from decbench.decompilers.registry import DecompilerRegistry

CODE = "// assumes: saves of rbp not shown\nuint64_t sub_1000(uint32_t rdi) {\n    v1 = rdi + 1;\n}"
LINES = [
    {"text": "// assumes: saves of rbp not shown"},
    {"text": "uint64_t sub_1000(uint32_t rdi) {", "tokens": [[9, 8, 4, 0, 1, 2, 2, 4096]]},
    {
        "text": "    v1 = rdi + 1;",
        "tokens": [[4, 2, 1, 1, 1, 2, 1, 1], [9, 3, 2, 2, 1, 2, 1, 0], [13, 1, 8, 1, 1]],
    },
    {"text": "}"},
]
DOCUMENT = {"instructions": [[0x1000, 4, 1], [0x1004, 3, 0]], "origins": [[], [1], [0]]}

FAKE_ZWORD = """#!/usr/bin/env python3
import base64, json, sys
from pathlib import Path
data = json.loads(Path(__file__).with_suffix(".json").read_text())
command = sys.argv[1]
if command == "--version":
    print("zword 0.2.7 (commit abc, x86_64-unknown-linux-gnu)")
elif command == "sweep-export":
    Path(sys.argv[sys.argv.index("--output") + 1]).write_text(data["tsv"])
    print(json.dumps({"binary_id": "id", "status": "partial"}))
elif command == "read-decompilation":
    offset = int(sys.argv[sys.argv.index("--offset") + 1])
    page = data["lines"][offset : offset + 2]
    more = offset + 2 if offset + 2 < len(data["lines"]) else None
    print(json.dumps({"lines": page, "next_offset": more}))
else:
    document = base64.b64encode(json.dumps(data["document"]).encode()).decode()
    print(json.dumps({"data_base64": document, "next_offset": None}))
"""


def _tsv_row(address: int, code: str) -> str:
    encoded = base64.b64encode(code.encode()).decode()
    pins = json.dumps({"decompilation_artifact_id": "pin"}) if code else "{}"
    return f"{address:#x}\tcomplete\t{encoded}\t{pins}\n"


@pytest.fixture
def zword(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> RawZwordDecompiler:
    exe = tmp_path / "zword"
    exe.write_text(FAKE_ZWORD)
    exe.chmod(0o755)
    tsv = _tsv_row(0x1000, CODE) + _tsv_row(0x2000, "") + _tsv_row(0x3000, CODE)
    exe.with_suffix(".json").write_text(
        json.dumps({"tsv": tsv, "lines": LINES, "document": DOCUMENT})
    )
    monkeypatch.setenv("ZWORD_BIN", str(exe))
    return RawZwordDecompiler()


def test_registered_and_unavailable_without_a_binary(monkeypatch: pytest.MonkeyPatch) -> None:
    assert isinstance(DecompilerRegistry.get("zword"), RawZwordDecompiler)
    monkeypatch.setenv("ZWORD_BIN", os.devnull + "-missing")
    assert RawZwordDecompiler().is_available() is False


def test_function_budget_is_shared_and_starts_are_never_supplied(
    zword: RawZwordDecompiler,
) -> None:
    command = zword._sweep_command(Path("sample"), Path("out.tsv"), Path("store"))
    assert command[-2:] == ["--candidate-deadline-ms", "600000"]
    assert "--assume-entry" not in command


def test_decompile_binary_keeps_requested_functions(
    zword: RawZwordDecompiler, tmp_path: Path
) -> None:
    result = zword.decompile_binary(tmp_path / "zword", function_names={0x1000, 0x2000, 0x4000})

    assert result.decompiler.decompiler_version == "0.2.7"
    assert list(result.functions) == ["sub_1000"]
    assert result.decompiler.failed_functions == ["sub_2000"]
    function = result.functions["sub_1000"]
    assert function.decompiled_code == CODE
    assert [(m.line_number, m.addresses) for m in function.line_mappings] == [(3, [0x1004])]
    (argument,) = function.variables
    assert (argument.name, argument.type, argument.arg_index) == ("rdi", "uint32_t", 0)
    assert (argument.line_numbers, argument.addresses) == ([2, 3], [0x1004])


def test_variable_reads_do_not_cite_the_defining_instruction() -> None:
    assert line_addresses(LINES, DOCUMENT) == {3: {0x1004}}


@pytest.mark.parametrize(
    ("name", "offset"),
    [
        ("local_18", -0x18),
        ("local_18_32", -0x18),
        ("buf_40", -0x40),
        ("var_8", -0x10),
        ("stack_8", 8),
        ("local_res10", 0x10),
        ("v1", None),
        ("rdi", None),
    ],
)
def test_frame_offsets_come_from_frame_names(name: str, offset: int | None) -> None:
    assert frame_offset(name) == offset


@pytest.mark.parametrize(
    ("code", "name"),
    [
        (CODE, "sub_1000"),
        (
            "struct s_1 {\n    int a;\n};\n/*double*/ uint64_t gzread(int rdi) {\n    f(1);\n}",
            "gzread",
        ),
        ("// name: free (thunk) {\nvoid free_plt(void *rdi) {\n}", "free_plt"),
        ("", "sub_1000"),
    ],
)
def test_function_name_is_the_printed_definition(code: str, name: str) -> None:
    assert _Row(0x1000, code, None).name == name
