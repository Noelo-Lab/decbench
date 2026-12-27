"""CFG extraction utilities."""

from __future__ import annotations

import logging
import re
import shutil
import subprocess
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING

from decbench.utils.langs import CXX_PREPROC_EXTS, PREPROC_EXTS

logger = logging.getLogger(__name__)

if TYPE_CHECKING:
    from networkx import DiGraph

    from decbench.models.decompilation import DecompilationResult


_LINE_MARKER = re.compile(r'^#\s+\d+\s+"([^"]*)"')

# ``T [N] name(...)`` is not valid C, so Joern parses nothing for such a function
# and it silently drops out of GED's denominator. Anchored at line start so it
# only rewrites a signature, never an in-body ``char buf[16];``.
_AGG_RETURN = re.compile(r"^([A-Za-z_][\w ]*?)\s*\[\d+\]\s+([A-Za-z_]\w*\s*\()", re.M)

# ``@`` is not legal C and breaks Joern's parse for the whole function.
_REG_ANNOTATION = re.compile(
    r"\s*@\s*(?:[a-z]\w+\b|<[\w:.,]*>|0x[0-9a-fA-F]+(?=\s*[,)]))|\b__spoils<[\w:.,]*>\s*"
)
_STRUCT_VALUE = re.compile(r"(?<=[=(,])(\s*)((?:struct|union)\s+\w+)(?=\s*\{\s*\.)")
_ANON_STRUCT_VALUE = re.compile(
    r"^(\s*)([^\s=][^=\n]*?)(\s*=\s*)(?:struct|union)(?=\s*\{\s*\.)", re.M
)
_ARRAY_TYPE_DECL = re.compile(r"^([ \t]+\w[\w \t*]*?)[ \t]*((?:\[\d+\])+)[ \t]+(\w+)[ \t]*;", re.M)
_PREPROCESSOR_CONTROL = re.compile(
    r"^\s*#\s*(?:define|undef|if|ifdef|ifndef|elif|else|endif)\b",
    re.M,
)
_INCLUDE_DIRECTIVE = re.compile(r"^\s*#\s*include\b[^\n]*(?:\n|$)", re.M)
_FUNCTION_MARKER = re.compile(
    r"^// Function: ([A-Za-z_]\w*)(?: @ 0x[0-9a-fA-F]+)?\s*$",
    re.M,
)

# GNU computed goto (``goto *EXPR;``). Matched on masked text (see
# :func:`rewrite_computed_gotos`) so literals and comments are never rewritten;
# a plain ``goto label;`` has no ``*`` and never matches.
_COMPUTED_GOTO = re.compile(r"\bgoto\s*\*")
# `while (<integer literal>)` / `while (true)` loop heads; the lookahead skips the tail of a do-while
_CONST_WHILE = re.compile(r"\bwhile\s*\(\s*([-+]?(?:0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)[uUlL]*|true)\s*\)(?!\s*;)")
_BARE_LOOP_END = re.compile(r"\s*}")


def _is_nonzero_literal(token: str) -> bool:
    if token == "true":
        return True
    return int(token.rstrip("uUlL"), 0) != 0

# Tab and newline are the emitted source's own layout, not literal payload.
_KEEP_RAW_BYTES = frozenset({0x09, 0x0A})


def escape_literal_control_bytes(text: str) -> str:
    """Escape raw control bytes appearing inside string/char literals.

    A decompiler that inlines ``.rodata`` verbatim emits e.g. an ANSI colour
    sequence as a raw ``0x1B``. That is valid C, but the JVM Joern front end
    failed the whole file on it rather than the one function, and the escape is
    kept so the parsed text matches what published scores were computed from.
    Only literal interiors are rewritten, and ``\\x1b`` is the same bytes to the
    compiler, so control flow is untouched.
    """
    out: list[str] = []
    in_string = in_char = pending_escape = False
    for char in text:
        code = ord(char)
        if pending_escape:
            out.append(char)
            pending_escape = False
            continue
        if char == "\\" and (in_string or in_char):
            out.append(char)
            pending_escape = True
            continue
        if char == '"' and not in_char:
            in_string = not in_string
        elif char == "'" and not in_string:
            in_char = not in_char
        if (in_string or in_char) and code not in _KEEP_RAW_BYTES and (code < 0x20 or code == 0x7F):
            out.append(f"\\x{code:02x}")
        else:
            out.append(char)
    return "".join(out)


def rewrite_computed_gotos(text: str) -> str:
    """Replace GNU computed gotos with an empty compound statement.

    ``goto *EXPR;`` is valid GNU C, but Joern parses it into ``UnsupportedStmt``
    nodes whose block loses its entry-point role — so a correct single-block
    function scores GED 2 instead of 0. The target of a computed goto is not
    statically derivable, so the statement contributes no CFG edge either way;
    replacing it with ``{}`` (rather than deleting it, which would break a
    braceless ``if (c) goto *p; else ...``) leaves exactly the control flow the
    surrounding code defines, with block roles intact. Matching runs on the
    comment/literal-masked text, so a ``"goto *"`` inside a string is never
    rewritten, and a plain ``goto label;`` never matches. Idempotent: the
    replacement contains no ``goto *``.
    """
    code = _mask_c_noncode(text)
    pieces: list[str] = []
    pos = 0
    for match in _COMPUTED_GOTO.finditer(code):
        if match.start() < pos:
            continue
        end = code.find(";", match.end())
        if end < 0:
            continue
        pieces.append(text[pos : match.start()])
        pieces.append("{}")
        pos = end + 1
    pieces.append(text[pos:])
    return "".join(pieces)


def canonicalize_infinite_loops(text: str) -> str:
    """Rewrite constant-true ``while`` loop heads to ``for (;;)``.

    Joern builds a condition node with an exit edge for a constant-true ``while``
    but an unconditional loop for ``for (;;)``, so the same control flow scores
    differently depending on which spelling a compiler-preprocessed source or a
    decompiler happens to use (``while (1)`` from angr and IDA, ``while (2)``
    from IDA, ``while (true)`` from kuna). Any nonzero integer literal or ``true``
    counts; ``while (0)`` is a dead loop and is kept. Applied to source and
    decompiled C alike, so both sides of GED see one spelling. ``do { } while (1);``
    is left alone: it has no ``for`` form, and the lookahead keeps its tail from
    being rewritten. Binja prints an empty loop as a bare head before the closing
    brace; it gets an empty body, since Joern rejects a bare ``for (;;)``.
    Comments and string/char literals are not touched.
    """
    code = _mask_c_noncode(text)
    pieces: list[str] = []
    pos = 0
    for match in _CONST_WHILE.finditer(code):
        if not _is_nonzero_literal(match.group(1)):
            continue
        pieces.append(text[pos : match.start()])
        pieces.append("for (;;);" if _BARE_LOOP_END.match(code, match.end()) else "for (;;)")
        pos = match.end()
    pieces.append(text[pos:])
    return "".join(pieces)


def parenthesize_struct_values(text: str) -> str:
    """Turn Binary Ninja's struct values into C compound literals.

    ``x = struct T { .a = 1 }`` becomes ``x = (struct T) { .a = 1 }``; a value whose
    struct has no name takes the type of the variable it is assigned to.
    """
    text = _STRUCT_VALUE.sub(r"\1(\2)", text)
    return _ANON_STRUCT_VALUE.sub(r"\1\2\3(__typeof__(\2))", text)


def sanitize_decompiled_c(text: str) -> str:
    """Clean decompiler-specific C quirks that break Joern's parser.

    GED only cares about CFG *structure*, so these edits are purely to make the
    body parseable — they never touch control flow. Seven quirks:

    * **Aggregate/array return type** (angr/ghidra): ``T [N] name(...)``
      is rewritten to ``T name(...)``. Anchored to the start of a line so a real
      in-body array declaration (``char buf[16];``) is never rewritten.
    * **Array type on a local** (r2dec): ``char [2] s;`` becomes ``char s[2];``.
    * **Storage annotation** (binja, ida): `` @ rax``, `` @ 0x8``, ``@<eax>`` and
      ``__spoils<R1>`` are stripped — none of them is valid C.
    * **Struct value** (binja): ``x = struct T { .a = 1 };`` becomes the compound
      literal ``x = (struct T) { .a = 1 };`` — see :func:`parenthesize_struct_values`.
    * **128-bit types** (ida): ``__int128`` is widened to ``long long`` (the exact
      width is irrelevant to the CFG).
    * **Computed gotos** (any decompiler emitting GNU C): ``goto *EXPR;`` becomes
      an empty compound statement — see :func:`rewrite_computed_gotos`.
    * **Raw control bytes in literals**: escaped, so a verbatim ``.rodata`` string
      cannot void the whole file's parse (see :func:`escape_literal_control_bytes`).
    """
    text = _AGG_RETURN.sub(r"\1 \2", text)
    text = _ARRAY_TYPE_DECL.sub(r"\1 \3\2;", text)
    text = _REG_ANNOTATION.sub("", text)
    text = parenthesize_struct_values(text)
    text = text.replace("unsigned __int128", "unsigned long long").replace("__int128", "long long")
    text = rewrite_computed_gotos(text)
    return escape_literal_control_bytes(text)


def needs_decompiled_preprocessing(text: str) -> bool:
    """Whether decompiled C contains directives whose expansion can change its CFG."""
    return _PREPROCESSOR_CONTROL.search(text) is not None


def _mask_c_noncode(text: str) -> str:
    masked = list(text)
    state = "code"
    index = 0
    while index < len(text):
        char = text[index]
        next_char = text[index + 1] if index + 1 < len(text) else ""
        if state == "code":
            if char == "/" and next_char == "/":
                masked[index] = masked[index + 1] = " "
                state = "line_comment"
                index += 2
                continue
            if char == "/" and next_char == "*":
                masked[index] = masked[index + 1] = " "
                state = "block_comment"
                index += 2
                continue
            if char in {'"', "'"}:
                masked[index] = " "
                state = "string" if char == '"' else "character"
        elif state == "line_comment":
            if char == "\n":
                state = "code"
            else:
                masked[index] = " "
        elif state == "block_comment":
            if char == "*" and next_char == "/":
                masked[index] = masked[index + 1] = " "
                state = "code"
                index += 2
                continue
            if char != "\n":
                masked[index] = " "
        else:
            if char == "\\" and next_char:
                masked[index] = masked[index + 1] = " "
                index += 2
                continue
            masked[index] = " " if char != "\n" else "\n"
            if state == "string" and char == '"' or state == "character" and char == "'":
                state = "code"
        index += 1
    return "".join(masked)


def _definition_name_span(segment: str, name: str) -> tuple[int, int] | None:
    code = _mask_c_noncode(segment)
    for match in re.finditer(rf"\b{re.escape(name)}\s*\(", code):
        line_start = code.rfind("\n", 0, match.start()) + 1
        if code[line_start : match.start()].lstrip().startswith("#"):
            continue
        depth = 0
        for index in range(code.find("(", match.start()), len(code)):
            char = code[index]
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    suffix = code[index + 1 :]
                    brace = suffix.find("{")
                    semicolon = suffix.find(";")
                    if brace >= 0 and (semicolon < 0 or brace < semicolon):
                        return match.start(), match.start() + len(name)
                    break
    return None


def _protect_macro_colliding_definitions(text: str) -> tuple[str, dict[str, str]]:
    markers = list(_FUNCTION_MARKER.finditer(text))
    replacements: list[tuple[int, int, str]] = []
    restore: dict[str, str] = {}
    for index, marker in enumerate(markers):
        name = marker.group(1)
        segment_start = marker.end()
        segment_end = markers[index + 1].start() if index + 1 < len(markers) else len(text)
        span = _definition_name_span(text[segment_start:segment_end], name)
        if span is None:
            continue
        sentinel = f"__decbench_function_{index}_macro_guard"
        if sentinel in text:
            raise ValueError(f"reserved preprocessing sentinel already present: {sentinel}")
        start, end = span
        replacements.append((segment_start + start, segment_start + end, sentinel))
        restore[sentinel] = name
    for start, end, sentinel in reversed(replacements):
        text = f"{text[:start]}{sentinel}{text[end:]}"
    return text, restore


def preprocess_decompiled_c(text: str) -> str:
    """Expand locally defined macros before Joern parses decompiled C."""
    if not needs_decompiled_preprocessing(text):
        return text

    compiler = shutil.which("gcc") or shutil.which("cc")
    if compiler is None:
        logger.warning("Cannot preprocess decompiled C: no host C preprocessor found")
        return text

    safe_text = _INCLUDE_DIRECTIVE.sub("\n", text)
    safe_text, restore = _protect_macro_colliding_definitions(safe_text)
    try:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".c") as source:
            source.write(safe_text)
            source.flush()
            result = subprocess.run(
                [compiler, "-E", "-x", "c", source.name],
                check=False,
                capture_output=True,
                text=True,
                timeout=30,
            )
    except (OSError, subprocess.TimeoutExpired) as e:
        logger.warning("Cannot preprocess decompiled C: %s", e)
        return text

    if result.returncode != 0:
        logger.warning("Cannot preprocess decompiled C: %s", result.stderr.strip())
        return text
    preprocessed = strip_system_headers(result.stdout)
    for sentinel, name in restore.items():
        preprocessed = preprocessed.replace(sentinel, name)
    return preprocessed if preprocessed.strip() else text


def _is_system_header(path: str) -> bool:
    """True if a preprocessor line-marker file is a system/toolchain header.

    Covers glibc (/usr/include), gcc internals (/usr/lib/gcc), the cross/mingw
    toolchains (also under /usr/...), and the preprocessor's synthetic files
    (<built-in>, <command-line>, stdc-predef.h).
    """
    return (
        not path
        or path.startswith("<")
        or path.startswith("/usr/")
        or "/usr/lib/gcc" in path
        or path.endswith("stdc-predef.h")
    )


def strip_system_headers(preprocessed: str) -> str:
    """Drop inlined system-header code from a preprocessed (``.i``/``.ii``) unit.

    A preprocessed file is the project source with EVERY ``#include`` expanded inline,
    so it is dominated (80-98%) by glibc/toolchain headers. Joern then either
    times out parsing megabytes of headers or drowns the project's own functions
    in thousands of header inlines — which is why GED "source-parse failures"
    were really header-bloat timeouts, not real failures.

    Using the ``# <line> "<file>"`` markers gcc emits, we keep only lines that
    came from the project's own files. ``#ifdef`` selection and macro expansion
    have ALREADY been done by the real compiler, so the result is exactly the
    code that was compiled (the right ifdef branches) — fair and small.
    """
    keep: list[str] = []
    in_system = True
    for line in preprocessed.splitlines():
        m = _LINE_MARKER.match(line)
        if m is not None:
            in_system = _is_system_header(m.group(1))
            continue
        if not in_system:
            keep.append(line)
    return "\n".join(keep) + "\n"


def is_degenerate_source_cfg(cfg: DiGraph) -> bool:  # type: ignore
    """True when a source CFG has no real structure to compare GED against.

    Two cases, both meaning "there is nothing to score": zero nodes, or a single
    block whose statements are ALL ``Nop`` (``FUNCTION_START``/``FUNCTION_END``) —
    an *empty prototype* Joern emitted from a declaration-only view of a function
    whose defining translation unit wasn't captured. A genuine single-block
    function (a straight-line ``return foo(...);``) has real statements and is NOT
    degenerate, so it stays scorable (a correct 1-block decompilation → GED 0).
    """
    n = cfg.number_of_nodes()
    if n == 0:
        return True
    if n >= 2:
        return False
    for node in cfg.nodes():
        for stmt in getattr(node, "statements", None) or []:
            if type(stmt).__name__ != "Nop":
                return False
    return True


def _source_rank(cfg: DiGraph) -> tuple[int, int]:  # type: ignore
    """Sort key preferring a non-degenerate, then larger, source CFG."""
    return (0 if is_degenerate_source_cfg(cfg) else 1, cfg.number_of_nodes())


def best_source_by_name(
    source_cfgs_by_binary: dict[str, dict[str, DiGraph]],
) -> dict[str, DiGraph]:  # type: ignore
    """Collapse per-TU source CFGs to one-per-name, preferring the real body.

    A function name that appears in several translation units (``main``, ``usage``,
    gnulib helpers) is reduced to its **non-degenerate, largest** CFG. Used as the
    cross-TU FALLBACK when a binary's own TU doesn't define a function (e.g. a
    statically-linked gnulib helper) — see :func:`resolved_source_for_binary`.
    """
    best: dict[str, DiGraph] = {}
    for cfgs in source_cfgs_by_binary.values():
        for name, cfg in (cfgs or {}).items():
            cur = best.get(name)
            if cur is None or _source_rank(cfg) > _source_rank(cur):
                best[name] = cfg
    return best


def resolved_source_for_binary(
    binary_stem: str,
    source_cfgs_by_binary: dict[str, dict[str, DiGraph]],
    best_by_name: dict[str, DiGraph],
    function_owners: Mapping[int, tuple[str, str]] | None = None,
) -> dict[str, DiGraph]:  # type: ignore
    """Source CFGs to score ONE binary against, TU-aware (fixes name collisions).

    Prefers the binary's **own translation unit** (``nologin`` binary ↔
    ``nologin.i``) for each function so per-program functions (``main``, ``usage``,
    static helpers) are compared against the RIGHT body — not an arbitrary
    same-named function from another binary of the project (the old project-wide,
    name-keyed, last-writer-wins union scored ``nologin``'s 5-node ``main`` against
    another binary's 56-node ``main``). Falls back to the cross-TU
    :func:`best_source_by_name` for functions the own TU doesn't define
    (statically-linked library code) or defines only as an empty prototype.

    ``function_owners`` carries exact DWARF ``low_pc -> (name, decl-file TU)``
    provenance. It takes priority over the binary-stem convention, which is not
    reliable when a build names an output differently from its defining source.
    A known owner with no real CFG abstains for that name instead of selecting a
    same-named function from another translation unit.
    """
    resolved = dict(best_by_name)
    for name, cfg in (source_cfgs_by_binary.get(binary_stem) or {}).items():
        if not is_degenerate_source_cfg(cfg):
            resolved[name] = cfg

    owned_by_name: dict[str, str] = {}
    ambiguous: set[str] = set()
    for name, tu_stem in (function_owners or {}).values():
        previous = owned_by_name.get(name)
        if previous is not None and previous != tu_stem:
            ambiguous.add(name)
        else:
            owned_by_name[name] = tu_stem
    for name in ambiguous:
        owned_by_name.pop(name, None)

    for name, tu_stem in owned_by_name.items():
        cfg = (source_cfgs_by_binary.get(tu_stem) or {}).get(name)
        if cfg is None or is_degenerate_source_cfg(cfg):
            resolved.pop(name, None)
        else:
            resolved[name] = cfg
    return resolved


def temp_parse_suffix(source_path: Path) -> str:
    """The temp-file suffix Joern must see for ``source_path``'s language.

    Joern picks its frontend from the file extension, and its C frontend returns
    ZERO functions for C++ input — so a ``.ii`` (preprocessed C++) translation
    unit handed over as ``.c`` silently scores nothing. Preprocessed C++ becomes
    ``.cpp``; everything else stays ``.c``.
    """
    return ".cpp" if source_path.suffix in CXX_PREPROC_EXTS else ".c"


def _parse_cfgs(path: Path) -> dict[str, DiGraph]:
    """Parse one C/C++ file with Rust Joern and return its CFGs keyed by function name.

    ``strict`` rejects files with parser error diagnostics instead of returning
    partially recovered graphs, and ``preprocessed`` tells the parser that macros
    and headers are already resolved by the caller. The file suffix selects the C
    or C++ frontend.
    """
    try:
        from rust_joern import parse_source
    except ImportError as e:
        raise ImportError(
            "rust_joern is required for CFG extraction. Build and install it from "
            "https://github.com/Noelo-Lab/rust-joern (see docs/benchmarking.md)."
        ) from e

    parsed = parse_source(path, no_ddg=True, strict=True, preprocessed=True)
    if parsed is None:
        raise RuntimeError(f"Rust Joern returned no parse result for {path}")
    cfgs: dict[str, DiGraph] = {}
    for key, func in parsed.items():
        func_name = func.name if hasattr(func, "name") else str(key)
        cfg = func.cfg if hasattr(func, "cfg") else None
        if cfg is not None:
            cfgs[func_name] = cfg
    return cfgs


def extract_cfgs_from_source(
    source_path: Path,
    sanitize_decompiled: bool = False,
    preprocess_decompiled: bool = True,
    raise_on_error: bool = False,
) -> dict[str, DiGraph]:
    """Extract CFGs from a C or C++ source file using Rust Joern.

    Args:
        source_path: Path to a source file (``.c``, or preprocessed ``.i``/``.ii``).
            For preprocessed files the inlined system headers are stripped first
            (see :func:`strip_system_headers`) so Joern parses only the project's
            own (already-preprocessed, correctly-ifdef'd) code — fast and complete.
        sanitize_decompiled: When True and ``source_path`` is a *decompiled* ``.c``
            (i.e. NOT a preprocessed ground-truth source), run its text through
            :func:`sanitize_decompiled_c` before parsing so decompiler-specific
            quirks don't drop the function from GED. Never applied to preprocessed
            files — sanitizing ground truth would be wrong.
        preprocess_decompiled: Expand local preprocessing directives after
            sanitization. Disable only to reproduce historical decompiled-side
            CFG inputs for an audit.
        raise_on_error: Propagate parser failures instead of treating them as an
            empty parse. Batch reevaluation uses this to keep failed work pending.

    Returns:
        Dictionary mapping function names to CFG DiGraphs
    """
    text = source_path.read_text(errors="replace")
    if source_path.suffix in PREPROC_EXTS:
        text = strip_system_headers(text)
    elif sanitize_decompiled:
        text = sanitize_decompiled_c(text)
        if preprocess_decompiled:
            text = preprocess_decompiled_c(text)
    text = canonicalize_infinite_loops(text)

    with tempfile.NamedTemporaryFile(
        mode="w", suffix=temp_parse_suffix(source_path), delete=False
    ) as f:
        f.write(text)
        temp_path = Path(f.name)

    try:
        return _parse_cfgs(temp_path)
    except ImportError:
        raise
    except Exception as e:
        logger.warning("CFG extraction from source %s failed: %s", source_path, e)
        if raise_on_error:
            raise
        return {}
    finally:
        temp_path.unlink(missing_ok=True)


def extract_cfgs_from_decompilation(
    decompilation: DecompilationResult,
) -> dict[str, DiGraph]:
    """Extract CFGs from decompiled code.

    Args:
        decompilation: Decompilation result

    Returns:
        Dictionary mapping function names to CFG DiGraphs
    """
    with tempfile.NamedTemporaryFile(mode="w", suffix=".c", delete=False) as f:
        marked_sources = [
            (f"// Function: {func.name}\n" f"{sanitize_decompiled_c(func.decompiled_code)}")
            for func in decompilation.functions.values()
        ]
        f.write(canonicalize_infinite_loops(preprocess_decompiled_c("\n\n".join(marked_sources))))

        temp_path = Path(f.name)

    try:
        return _parse_cfgs(temp_path)
    except ImportError:
        raise
    except Exception as e:
        logger.warning("CFG extraction from decompilation failed: %s", e)
        return {}
    finally:
        temp_path.unlink(missing_ok=True)
