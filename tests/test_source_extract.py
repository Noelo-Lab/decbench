"""Tests for per-function source extraction (the Compare view's source side)."""

from __future__ import annotations

from pathlib import Path

from decbench.utils.source_extract import (
    extract_from_text,
    function_source,
    function_source_ex,
)

SRC = """\
#include <stdio.h>

static int helper(int x) {
    return x * 2;
}

int main(int argc, char **argv) {
    int total = 0;
    for (int i = 0; i < argc; i++) {
        total += helper(i);   /* call site, not a definition */
    }
    if (total > 10) { total = 10; }
    return total;
}

void cleanup(void) {
    printf("bye\\n");
}
"""


class TestExtractFromText:
    def test_extracts_simple_function(self) -> None:
        out = extract_from_text(SRC, "helper")
        assert out is not None
        assert out.startswith("static int helper(int x)")
        assert "return x * 2;" in out
        assert "int main" not in out

    def test_brace_matching_handles_nested_blocks(self) -> None:
        out = extract_from_text(SRC, "main")
        assert out is not None
        assert out.startswith("int main(")
        assert "return total;" in out
        assert out.count("{") == out.count("}")
        assert "void cleanup" not in out

    def test_call_site_not_mistaken_for_definition(self) -> None:
        out = extract_from_text(SRC, "helper")
        assert "return x * 2;" in out

    def test_missing_function_returns_none(self) -> None:
        assert extract_from_text(SRC, "does_not_exist") is None

    def test_string_with_brace_does_not_break_matching(self) -> None:
        out = extract_from_text(SRC, "cleanup")
        assert out is not None
        assert "bye" in out
        assert out.count("{") == out.count("}")

    def test_function_pointer_parameter_signature(self) -> None:
        src = "int registerit(void (*cb)(int), int n) {\n" "    return cb ? n : 0;\n" "}\n"
        out = extract_from_text(src, "registerit")
        assert out is not None
        assert out.startswith("int registerit(")
        assert "return cb ? n : 0;" in out

    def test_parenthesized_function_name(self) -> None:
        src = "void (isr_usart1)(void)\n{\n    irq_handler(1);\n}\n"
        out = extract_from_text(src, "isr_usart1")
        assert out is not None
        assert out.startswith("void (isr_usart1)(void)")
        assert "irq_handler(1);" in out


KNR_SRC = """\
local void send_all_trees OF((deflate_state *s, int a, int b));

local void send_all_trees(s, lcodes, dcodes, blcodes)
    deflate_state *s;
    int lcodes, dcodes, blcodes;
{
    int rank;
    rank = lcodes + dcodes + blcodes;
    return;
}

int next_fn(void) {
    return 0;
}
"""


class TestKandR:
    def test_extracts_knr_definition(self) -> None:
        out = extract_from_text(KNR_SRC, "send_all_trees")
        assert out is not None
        assert out.startswith("local void send_all_trees(s, lcodes, dcodes, blcodes)")
        assert "deflate_state *s;" in out
        assert "int lcodes, dcodes, blcodes;" in out
        assert "rank = lcodes + dcodes + blcodes;" in out
        assert out.count("{") == out.count("}")
        assert "next_fn" not in out

    def test_prototype_only_returns_none(self) -> None:
        src = "void file_compress(char *in, char *out);\nint other(void){return 0;}\n"
        assert extract_from_text(src, "file_compress") is None

    def test_bare_param_prototype_not_stitched_to_later_body(self) -> None:
        src = "int foo();\n\nint bar(void) {\n    return 42;\n}\n"
        out = extract_from_text(src, "foo")
        assert out is None

    def test_prototype_then_knr_def_picks_def(self) -> None:
        out = extract_from_text(KNR_SRC, "send_all_trees")
        assert out is not None and "{" in out and "rank" in out


class TestFunctionSourceEx:
    def _binary(self, tmp_path: Path) -> Path:
        binary = tmp_path / "bin"
        binary.write_bytes(b"not-an-elf")
        return binary

    def test_c_preferred_status_empty(self, tmp_path: Path) -> None:
        binary = self._binary(tmp_path)
        (tmp_path / "mod.c").write_text("int f(int x){return x + 1;}\n")
        (tmp_path / "mod.i").write_text("int f(int x){return x + 999;}\n")
        code, status = function_source_ex(binary, "f")
        assert status == ""
        assert code is not None and "return x + 1;" in code

    def test_i_fallback_when_no_c(self, tmp_path: Path) -> None:
        binary = self._binary(tmp_path)
        (tmp_path / "mod.i").write_text('# 1 "mod.c"\nstatic int f(int x){return x + 1;}\n')
        code, status = function_source_ex(binary, "f")
        assert status == "preprocessed"
        assert code is not None and "return x + 1;" in code

    def test_status_binary_not_found(self, tmp_path: Path) -> None:
        assert function_source_ex(None, "f") == (None, "binary_not_found")
        assert function_source_ex(tmp_path / "gone" / "nope", "f") == (None, "binary_not_found")

    def test_missing_binary_still_searches_sibling_sources(self, tmp_path: Path) -> None:
        (tmp_path / "mod.c").write_text("int f(void) { return 1; }\n")
        code, status = function_source_ex(tmp_path / "nope", "f")
        assert status == ""
        assert code is not None and "return 1;" in code

    def test_status_no_source_files(self, tmp_path: Path) -> None:
        binary = self._binary(tmp_path)
        assert function_source_ex(binary, "f") == (None, "no_source_files")

    def test_status_func_not_in_sources(self, tmp_path: Path) -> None:
        binary = self._binary(tmp_path)
        (tmp_path / "mod.c").write_text("int other(void){return 0;}\n")
        assert function_source_ex(binary, "missing") == (None, "func_not_in_sources")

    def test_status_extract_failed_on_prototype(self, tmp_path: Path) -> None:
        binary = self._binary(tmp_path)
        (tmp_path / "mod.c").write_text("int f(int x);\n")
        assert function_source_ex(binary, "f") == (None, "extract_failed")

    def test_function_source_wrapper_returns_code(self, tmp_path: Path) -> None:
        binary = self._binary(tmp_path)
        (tmp_path / "mod.c").write_text("int f(int x){return x + 1;}\n")
        out = function_source(binary, "f")
        assert out is not None and "return x + 1;" in out


def test_preprocessed_linemarkers_do_not_split_a_definition(tmp_path: Path) -> None:
    (tmp_path / "mod.i").write_text(
        "int before;\n"
        '# 195 "mod.c"\nint\n\n# 196 "mod.c" 3 4\n__f\n# 196 "mod.c"\n(int x)\n'
        '{\n return\n# 198 "mod.c" 3 4\n (x)\n# 198 "mod.c"\n ;\n}\n'
    )
    code, status = function_source_ex(tmp_path / "bin", "__f")
    assert status == "preprocessed"
    assert code == "int\n__f\n(int x)\n{\n return\n (x)\n ;\n}"
