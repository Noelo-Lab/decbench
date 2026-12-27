"""Tests for the byte-match compilability fixup + operand normalization."""

from __future__ import annotations

import shutil
import subprocess

import pytest

from decbench.metrics.byte_match import _normalize_operands
from decbench.metrics.fixup import compile_with_fixup, sanitize_tokens

gcc_available = shutil.which("gcc") is not None
needs_gcc = pytest.mark.skipif(not gcc_available, reason="gcc not installed")


class TestSanitizeTokens:
    def test_strips_symbol_version_qualifier(self) -> None:
        out = sanitize_tokens("fprintf(GLIBC_2.2.5::stderr, msg);")
        assert "::" not in out
        assert "stderr" in out

    def test_leaves_plain_code_untouched(self) -> None:
        code = "int f(int a) { return a + 1; }"
        assert sanitize_tokens(code) == code

    def test_strips_decompiler_annotations(self) -> None:
        assert "__noreturn" not in sanitize_tokens("int main() __noreturn {")
        assert "__convention" not in sanitize_tokens('void f() __convention("regparm") {')
        out = sanitize_tokens("int __cdecl g(int a)")
        assert "__cdecl" not in out and "g(int a)" in out

    def test_strips_ida_register_annotations(self) -> None:
        code = 'char f@<R1>(int a1@<R0>) { g("x@<y>"); }'
        assert sanitize_tokens(code) == 'char f(int a1) { g("x@<y>"); }'

    def test_strips_binja_location_annotations(self) -> None:
        out = sanitize_tokens('int64_t f(int a __location("rax")) __location("zmm0")')
        assert "__location" not in out and "zmm0" not in out

    def test_binja_struct_values_become_compound_literals(self) -> None:
        out = sanitize_tokens("struct tm t = struct tm { .tm_year = 1 };")
        assert out == "struct tm t = (struct tm) { .tm_year = 1 };"

    def test_radare2_global_names_become_their_address(self) -> None:
        assert sanitize_tokens("a = *(global.0x1f);") == "a = *(0x1f);"
        assert sanitize_tokens("a = global.buf.0x1f;") == "a = 0x1f;"
        assert sanitize_tokens('f("global.0x1f");') == 'f("global.0x1f");'


class TestNormalizeOperands:
    def test_branch_target_blanked(self) -> None:
        a = _normalize_operands("call", "0x1234")
        b = _normalize_operands("call", "0x9abc")
        assert a == b == "X"

    def test_rip_relative_blanked(self) -> None:
        a = _normalize_operands("lea", "rax, [rip + 0x2e04]")
        b = _normalize_operands("lea", "rax, [rip + 0x10]")
        assert a == b
        assert "0x2e04" not in a

    def test_non_branch_immediate_preserved(self) -> None:
        out = _normalize_operands("add", "rax, 0x10")
        assert "0x10" in out

    def test_indirect_branch_displacement_preserved(self) -> None:
        a = _normalize_operands("call", "qword ptr [rax + 0x20]")
        b = _normalize_operands("call", "qword ptr [rax + 0x40]")
        assert a != b
        assert "0x20" in a

    def test_arm_adrp_immediate_blanked(self) -> None:
        a = _normalize_operands("adrp", "x0, #0x400000")
        b = _normalize_operands("adrp", "x0, #0x10000")
        assert a == b
        assert "0x400000" not in a

    def test_arm_pc_literal_load_blanked(self) -> None:
        a = _normalize_operands("ldr", "x0, [pc, #0x2e04]")
        b = _normalize_operands("ldr", "x0, [pc, #0x10]")
        assert a == b
        assert "0x2e04" not in a


@needs_gcc
class TestCompileWithFixup:
    def test_undefined_type_named_struct_gets_its_members(self) -> None:
        code = "long f(struct_4 *a0) { return a0->field_0x10 + a0->field_0x18; }"
        assert compile_with_fixup(code, "f").compilable

    @pytest.mark.parametrize(
        ("ours", "plain"),
        [
            (
                "long f(char *a) { if (a == nullptr) return 1; return *a; }",
                "long f(char *a) { if (!a) return 1; return *a; }",
            ),
            (
                "_Bool f(int a) { if (a > 3) return true; return false; }",
                "_Bool f(int a) { if (a > 3) return 1; return 0; }",
            ),
            (
                "unsigned long f(unsigned long a) { return __builtin_rotateright64(a, 3); }",
                "unsigned long f(unsigned long a) { return (a >> 3) | (a << 61); }",
            ),
        ],
    )
    def test_c23_constants_and_rotates_are_not_stubbed(self, ours: str, plain: str) -> None:
        text = []
        for code in (ours, plain):
            res = compile_with_fixup(code, "f")
            assert res.compilable, res.error
            dump = subprocess.run(
                ["objdump", "-dr", "--no-show-raw-insn", str(res.obj_path)],
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            text.append(dump.split("<f>:", 1)[1])
            shutil.rmtree(res.obj_path.parent, ignore_errors=True)
        assert text[0] == text[1]

    def test_plain_function_compiles(self) -> None:
        res = compile_with_fixup("int add(int a, int b) { return a + b; }", "add")
        assert res.compilable
        assert res.obj_path is not None and res.obj_path.exists()
        shutil.rmtree(res.obj_path.parent, ignore_errors=True)

    def test_ghidra_pseudotypes_get_defined(self) -> None:
        code = (
            "uint compute(undefined4 x) {\n" "    uint r = (uint)x;\n" "    return r + 1;\n" "}\n"
        )
        res = compile_with_fixup(code, "compute")
        assert res.compilable, res.error
        assert res.iterations >= 2
        shutil.rmtree(res.obj_path.parent, ignore_errors=True)

    def test_undeclared_symbol_stubbed(self) -> None:
        code = "int g(void) { return helper_fn(global_thing); }"
        res = compile_with_fixup(code, "g")
        assert res.compilable, res.error
        shutil.rmtree(res.obj_path.parent, ignore_errors=True)

    def test_unrepairable_returns_no_object(self) -> None:
        res = compile_with_fixup("int bad(void) { return", "bad")
        assert not res.compilable
        assert res.obj_path is None

    def test_abstains_when_toolchain_missing(self, tmp_path) -> None:
        import subprocess

        from decbench.metrics.byte_match import ByteMatchMetric
        from decbench.models.decompilation import (
            DecompilationResult,
            DecompilerMetadata,
            FunctionDecompilation,
        )
        from decbench.utils import binfmt

        if not gcc_available:
            pytest.skip("gcc not installed")
        binary = tmp_path / "b"
        src = tmp_path / "b.c"
        src.write_text("int add(int a,int b){return a+b;}\nint main(){return add(2,3);}\n")
        subprocess.run(["gcc", "-O0", "-g", "-o", str(binary), str(src)], check=True)

        dr = DecompilationResult(
            binary_path=binary,
            binary_name="b",
            decompiler=DecompilerMetadata(decompiler_name="angr"),
            functions={
                "add": FunctionDecompilation(
                    name="add", address=0x1000, decompiled_code="int add(int a,int b){return a+b;}"
                )
            },
        )
        metric = ByteMatchMetric()
        orig = binfmt.tool_available
        binfmt.tool_available = lambda name: False
        try:
            result = metric.compute_for_binary(dr)
        finally:
            binfmt.tool_available = orig
        assert result.function_results == {}
        assert any("abstain" in e for e in result.errors)

    def test_failure_paths_do_not_leak_temp_dirs(self, tmp_path) -> None:
        import glob
        import tempfile

        old = tempfile.tempdir
        tempfile.tempdir = str(tmp_path)
        try:
            for _ in range(5):
                compile_with_fixup("int bad(void) { return", "bad")
        finally:
            tempfile.tempdir = old
        assert glob.glob(f"{tmp_path}/decbench_bm_*") == []
