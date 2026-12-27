"""Tests for the containerized rev.ng backend."""

from __future__ import annotations

import json
import runpy
from pathlib import Path
from typing import Any

import pytest

from decbench.decompilers.dockerized import _DOCKER_DIR
from decbench.decompilers.registry import DecompilerRegistry
from decbench.decompilers.revng import (
    RevngDecompiler,
    TypeHeader,
    expand_frame,
    extract_variables,
    frame_sizes,
    normalize_c,
    runtime_macros,
    strip_ptml,
)
from decbench.metrics.type_match import TypeMatchMetric
from decbench.models.decompilation import FunctionDecompilation, VariableInfo
from decbench.scoring.function_data_builder import _is_unresolved_name
from decbench.utils.binfmt import BinInfo

HEADER = """
typedef struct _PACKED struct_1 struct_1;
typedef struct _PACKED struct_2 struct_2;
typedef struct _PACKED struct_9 struct_9;
struct _PACKED _SIZE(8) struct_1 {
  struct_2 *offset_0;
};
struct _SINGLETON _PACKED _SIZE(40) struct_2 {
  generic64_t offset_0;
  struct_1 *offset_8;
  uint8_t padding_at_16[8];
  number32_t offset_24[4];
};
struct _PACKED _SIZE(4) struct_9 {
  generic32_t offset_0;
};
"""

KEY = "/function/0x401000:Code_x86_64"
DOCUMENT = (
    "<div><span>_ABI</span>(SystemV_x86_64)\n"
    "<span>generic64_t</span> "
    f'<span data-token="c.function" data-location-definition="{KEY}">'
    "function_0x401000_Code_x86_64</span>(generic64_t argument_0) {\n"
    '  <span data-location-references="/type-definition/2-StructDefinition">struct_2</span>'
    " stack;\n"
    "  if (argument_0 &lt; 4UL) {\n    return bit_cast(generic64_t, stack.offset_0);\n  }\n"
    "  return 0UL;\n}\n</div>"
)


def test_registered() -> None:
    assert isinstance(DecompilerRegistry.get("revng"), RevngDecompiler)


def test_normalize_removes_annotations_and_unknown_widths() -> None:
    code = normalize_c(
        "_ABI(SystemV_x86_64)\ngeneric64_t f(pointer_or_number32_t a _REG(rdi_x86_64)) {\n"
        "  number8_t b;\n  break_to label_1;\n}\n"
    )
    assert code == "undefined8 f(undefined4 a) {\n  uint8_t b;\n  goto label_1;\n}\n"


def test_strip_ptml_unescapes_text() -> None:
    assert strip_ptml("<div><span a='b'>x</span> &lt; 4 &amp;&amp; y</div>") == "x < 4 && y"


def test_type_header_carries_only_reachable_types() -> None:
    header = TypeHeader(normalize_c(HEADER))
    required = header.required_by("struct_1 *p;", {"struct_1"})
    assert "struct __attribute__((packed)) struct_1 {" in required
    assert "struct_2 struct_2;" in required
    assert "offset_24" not in required
    assert "struct_9" not in required
    assert header.required_by("int x;", set()) == ""


def test_runtime_macros_are_added_only_when_used() -> None:
    assert runtime_macros("return x;") == ""
    assert "#define bit_cast(" in runtime_macros("return bit_cast(int, x);")


def test_frame_fields_become_stack_variables() -> None:
    header = TypeHeader(normalize_c(HEADER))
    code = "undefined8 f(undefined8 a) {\n  struct_2 stack;\n  return a;\n}\n"
    variables = [
        VariableInfo(name="a", type="undefined8", kind="arg", arg_index=0),
        VariableInfo(name="stack", type="struct_2"),
    ]
    expanded = expand_frame(variables, code, header, frame_sizes(HEADER))
    assert [(v.name, v.type, v.stack_offset) for v in expanded] == [
        ("a", "undefined8", None),
        ("stack.offset_0", "undefined8", -40),
        ("stack.offset_8", "struct_1 *", -32),
        ("stack.offset_24", "uint32_t[4]", -16),
    ]


def test_register_arguments_use_abi_positions() -> None:
    plain = (
        "undefined8 f(generic64_t register_rsi _REG(rsi_x86_64), "
        "generic64_t register_rdi _REG(rdi_x86_64), "
        "generic64_t register_rax _REG(rax_x86_64)) {\n  return 0;\n}\n"
    )
    variables = extract_variables(plain, normalize_c(plain), "f", "x86_64")
    assert {v.name: v.arg_index for v in variables} == {
        "register_rsi": 1,
        "register_rdi": 0,
        "register_rax": None,
    }


@pytest.mark.parametrize("backend,matched", [("revng", 0), ("some-submission", 1)])
def test_ordinal_local_names_are_not_stack_offsets(backend: str, matched: int) -> None:
    value = TypeMatchMetric().compute_for_function(
        FunctionDecompilation(
            name="f",
            address=0x1000,
            decompiled_code="int f(void) { int var_10; }",
            variables=[VariableInfo(name="var_10", type="int")],
        ),
        ground_truth_vars=[{"name": "x", "type": ["int"], "rbp_offset": [-16]}],
        backend=backend,
    )
    assert value.metadata["matched_by_offset"] == matched


@pytest.mark.parametrize(
    "fmt,min_vaddr,load,address", [("elf", 0x0, 0x400000, 0x1000), ("pe", 0x0, 0x400000, 0x401000)]
)
def test_decompile_maps_addresses_and_keeps_types(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    fmt: str,
    min_vaddr: int,
    load: int,
    address: int,
) -> None:
    module = "decbench.decompilers.revng"
    monkeypatch.setattr(f"{module}.binfmt.detect", lambda _: BinInfo(fmt, "x86-64", 64))
    monkeypatch.setattr(f"{module}.common.elf_min_vaddr", lambda _: min_vaddr)
    monkeypatch.setattr(f"{module}.common.elf_text_ranges", lambda _: None)
    decompiler = RevngDecompiler()
    monkeypatch.setattr(decompiler, "is_available", lambda: True)
    payload: dict[str, Any] = {
        "functions": {KEY: DOCUMENT},
        "types": HEADER,
        "status": {
            "load_address": load,
            "failed": [f"/function/0x{address + load:x}:Code_x86_64"] if fmt == "pe" else [],
        },
        "error": None,
    }
    monkeypatch.setattr(decompiler, "_run_driver", lambda *_: payload)
    binary = tmp_path / "bin"
    binary.write_bytes(b"")

    result = decompiler.decompile_binary(binary, function_names={address})

    function = result.functions["function_0x401000_Code_x86_64"]
    assert function.address == address
    assert "#define bit_cast(" in function.decompiled_code
    assert "undefined8 offset_0;" in function.decompiled_code
    assert "if (argument_0 < 4UL)" in function.decompiled_code
    assert [v.stack_offset for v in function.variables] == [None, -40, -32, -16]
    assert result.decompiler.failed_functions == []


def test_failed_functions_are_reported_as_unnamed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    module = "decbench.decompilers.revng"
    monkeypatch.setattr(f"{module}.binfmt.detect", lambda _: BinInfo("elf", "x86-64", 64))
    monkeypatch.setattr(f"{module}.common.elf_min_vaddr", lambda _: 0x400000)
    monkeypatch.setattr(f"{module}.common.elf_text_ranges", lambda _: None)
    decompiler = RevngDecompiler()
    monkeypatch.setattr(decompiler, "is_available", lambda: True)
    payload: dict[str, Any] = {
        "functions": {KEY: DOCUMENT},
        "types": HEADER,
        "status": {"load_address": 0x400000, "failed": ["/function/0x402000:Code_x86_64"]},
        "error": None,
    }
    monkeypatch.setattr(decompiler, "_run_driver", lambda *_: payload)
    binary = tmp_path / "bin"
    binary.write_bytes(b"")

    result = decompiler.decompile_binary(binary, function_names={0x401000, 0x402000})

    assert result.decompiler.failed_functions == ["sub_402000"]
    assert _is_unresolved_name(result.decompiler.failed_functions[0])


def _driver_project(tmp_path: Path) -> tuple[Any, list[tuple[str, ...]]]:
    module = runpy.run_path(str(_DOCKER_DIR / "revng-decompile.py"))
    project = module["Project"]("bin", tmp_path, float("inf"))
    return project, []


def test_driver_isolates_the_aborting_function(tmp_path: Path) -> None:
    project, calls = _driver_project(tmp_path)

    def artifact(_name: str, objects: list[str]) -> dict[str, str] | None:
        calls.append(tuple(objects))
        return None if "c" in objects else dict.fromkeys(objects, "code")

    project.artifact = artifact
    project.decompile(["a", "b", "c", "d"])
    assert set(project.functions) == {"a", "b", "d"}
    assert project.status["failed"] == ["c"]
    assert calls == [("a", "b", "c", "d"), ("a", "b"), ("c", "d"), ("c",), ("d",)]


@pytest.mark.parametrize(
    "aborting,ok,skipped",
    [
        ("analyze-data-layout", True, ["analyze-data-layout"]),
        ("detect-abi", False, ["detect-abi"]),
    ],
)
def test_driver_skips_only_optional_analyses(
    tmp_path: Path, aborting: str, ok: bool, skipped: list[str]
) -> None:
    project, _calls = _driver_project(tmp_path)
    project.revng = lambda *args, limit=None: args[-1] != aborting
    assert project.analyze() is ok
    assert project.status["skipped_analyses"] == skipped


def test_driver_drops_the_prototype_import_when_it_breaks_a_required_step(tmp_path: Path) -> None:
    project, _calls = _driver_project(tmp_path)
    project.imported_limit = 9.0
    steps: list[str] = []
    limits: list[float | None] = []

    def revng(*args: str, limit: float | None = None) -> bool:
        if args[0] == "init":
            steps.clear()
            project.root.joinpath("revng.yml").write_text("---\n")
            return True
        steps.append(args[-1])
        if args[-1] == "import-prototypes-from-db":
            project.root.joinpath("revng.yml").write_text("TypeDefinitions: []\n")
        if args[-1] != "detect-abi":
            return True
        limits.append(limit)
        return "import-prototypes-from-db" not in steps

    project.revng = revng
    assert project.analyze() is True
    assert project.status["skipped_analyses"] == ["import-prototypes-from-db"]
    assert limits == [9.0, None]


@pytest.mark.parametrize("kills,error", [(1, "analysis ran out of memory"), (0, "analysis failed")])
def test_driver_reports_running_out_of_memory(tmp_path: Path, kills: int, error: str) -> None:
    project, _calls = _driver_project(tmp_path)
    events = tmp_path / "memory.events"
    events.write_text(f"low 0\noom {kills}\noom_kill {kills}\n")
    type(project).run.__globals__["CGROUP_EVENTS"] = events
    commands: list[tuple[str, ...]] = []
    project.revng = lambda *args, limit=None: bool(commands.append(args))
    project.run()
    assert project.status["error"] == error
    assert len(commands) == 1


def test_driver_limits_and_reverts_a_slow_optional_analysis(tmp_path: Path) -> None:
    project, _calls = _driver_project(tmp_path)
    project.optional_limit = 7.0
    limits: dict[str, float | None] = {}

    def revng(*args: str, limit: float | None = None) -> bool:
        if args[0] == "init":
            project.root.joinpath("revng.yml").write_text("---\n")
            return True
        limits[args[-1]] = limit
        if args[-1] == "detect-stack-size":
            project.root.joinpath("revng.yml").write_text("half written")
            project.outlasted = True
            return False
        return True

    project.revng = revng
    assert project.analyze() is True
    model = project.root / "revng.yml"
    assert model.read_text() == "---\n"
    assert project.status["skipped_analyses"] == [
        "detect-stack-size",
        "detect-c-strings",
        "analyze-data-layout",
        "convert-functions-to-cabi",
    ]
    assert limits["detect-abi"] is None and limits["detect-stack-size"] == 7.0


def test_driver_renames_arguments_that_clash_with_a_type(tmp_path: Path) -> None:
    project, _calls = _driver_project(tmp_path)
    rename = type(project).run.__globals__["rename_clashing_arguments"]
    model = """---
TypeDefinitions:
  - Kind: StructDefinition
    Name: tm_2
    Fields:
      - Name: on
  - Kind: CABIFunctionDefinition
    Arguments:
      - Index: 0
        Name: on
      - Index: 1
        Name: tm_2
"""
    head, _, _ = model.rpartition("tm_2")
    assert rename(model) == head + "tm_2_arg\n"


@pytest.mark.parametrize(
    "base,load,addresses,expected",
    [
        (0, 0x400000, [0x1000, 0x2001], ["0x401000", "0x402000"]),
        (None, 0x400000, [0x401000], ["0x401000"]),
        (0, 0x400000, [0x9000], ["0x401000", "0x402000", "0x403000"]),
    ],
)
def test_driver_decompiles_only_the_requested_functions(
    tmp_path: Path, base: int | None, load: int, addresses: list[int], expected: list[str]
) -> None:
    project, _calls = _driver_project(tmp_path)
    objects = [f"/function/{a}:Code_x86_64" for a in ("0x401000", "0x402000", "0x403000")]
    assert project.wanted(objects) == objects
    (tmp_path / "wanted.json").write_text(json.dumps({"base": base, "addresses": addresses}))
    project.status["load_address"] = load
    assert project.wanted(objects) == [f"/function/{a}:Code_x86_64" for a in expected]


def test_driver_finishes_other_batches_before_splitting_a_failed_one(tmp_path: Path) -> None:
    project, calls = _driver_project(tmp_path)
    type(project).run.__globals__["BATCH"] = 2

    def artifact(_name: str, objects: list[str]) -> dict[str, str] | None:
        calls.append(tuple(objects))
        return None if "a" in objects else dict.fromkeys(objects, "code")

    project.artifact = artifact
    project.decompile(["a", "b", "c", "d"])
    assert calls == [("a", "b"), ("c", "d"), ("a",), ("b",)]
