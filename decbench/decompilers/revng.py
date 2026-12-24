"""rev.ng backend: a whole-binary decompiler run in a pinned container.

rev.ng lifts the binary to LLVM IR, recovers functions and types on its own, and
emits one PTML (HTML-like) C document per function, keyed by entry address. The
container driver (``docker/revng-decompile.py``) returns those documents plus the
type header; this module strips the markup and maps addresses to ELF-file space.

Each function's stored C is preceded by the definitions of the types it uses, as
rev.ng's own header declares them, because its bodies are written in terms of
recovered structs (``stack.offset_16``) that mean nothing without them.

rev.ng reports no C-to-instruction mapping, so its variables carry no addresses.
It declares each stack frame as one struct; every recovered field of that struct is
reported as a stack variable at its offset from the top of the frame.
"""

from __future__ import annotations

import contextlib
import html
import json
import logging
import re
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from decbench.decompilers.dockerized import _DOCKER_DIR, DockerizedDecompiler
from decbench.decompilers.raw import common
from decbench.decompilers.registry import register_decompiler
from decbench.models.decompilation import (
    DecompilationResult,
    DecompilerMetadata,
    FunctionDecompilation,
    VariableInfo,
)
from decbench.utils import binfmt

_l = logging.getLogger(__name__)

_DRIVER_CONTAINER_PATH = "/opt/revng-decompile.py"
_BUDGET_MARGIN_SECONDS = 120.0

_TAG = re.compile(r"<[^>]+>")
_FUNCTION_KEY = re.compile(r"^/function/0x([0-9a-fA-F]+):Code_\w+")
_DEFINED_NAME = re.compile(r'data-location-definition="(/function/[^"]+)"[^>]*>([^<]+)<')
_TYPE_REFERENCE = re.compile(
    r"/(?:type-definition|struct-field|union-field|artificial-struct|return-register)"
    r"/(\d+)-(\w+)"
)
_IDENTIFIER = re.compile(r"[A-Za-z_]\w*")
_FRAME_SIZE = re.compile(r"\b_SIZE\((\d+)\)\s+(struct_\d+)\s*\{")
_FRAME = re.compile(r"^\s+(struct_\d+)\s+stack;$", re.M)
_FRAME_FIELD = re.compile(r"^\s*(\w[\w\s]*?)\s*(\**)\s*offset_(\d+)((?:\[\d+\])*);$", re.M)
_COMMENT = re.compile(r"//[^\n]*")

_ANNOTATION_CALL = re.compile(r"[ \t]*\b_(?:ABI|REG|STARTS_AT|SIZE|ENUM_UNDERLYING)\([^()]*\)\n?")
_ANNOTATION = re.compile(
    r"\b_(?:ALWAYS_INLINE|NORETURN|SINGLETON|CAN_CONTAIN_CODE|HAS_ONE_BROKEN_RETURN|STACK)\b\s*"
)
_PACKED = re.compile(r"\b_PACKED\b")
_REGISTER_PARAMETER = re.compile(r"\b(\w+)\s+_REG\((\w+?)_(?:x86_64|x86|arm|aarch64)\)")

#: rev.ng's ``generic``/``pointer_or_number`` widths mean "N bits of unknown kind",
#: which the metrics already know as ``undefinedN``; ``number`` is an integer of
#: unknown signedness.
_UNKNOWN_WIDTH = re.compile(r"\b(?:generic|pointer_or_number)(8|16|32|64)_t\b")
_NUMBER_WIDTH = re.compile(r"\bnumber(8|16|32|64)_t\b")

#: rev.ng spells jumps out of nested loops through ``goto`` macros.
_GOTO_MACRO = re.compile(r"\b(?:break_to|continue_to)\b")

#: The runtime macros a body may use, as rev.ng's GCC headers define them.
_RUNTIME_MACROS = {
    "bit_cast": """#define bit_cast(T, ...) \\
  (__extension__({ \\
    T bit_cast_r; \\
    __typeof__((__VA_ARGS__)) bit_cast_v = (__VA_ARGS__); \\
    __builtin_memcpy(&bit_cast_r, &bit_cast_v, sizeof(T)); \\
    bit_cast_r; \\
  }))""",
    "undef": "#define undef(T) (*(__typeof__(T) *) undef_value(sizeof(T)))",
}

_ABI_REGISTERS = {
    "x86_64": ("rdi", "rsi", "rdx", "rcx", "r8", "r9"),
    "arm": ("r0", "r1", "r2", "r3"),
}


def strip_ptml(document: str) -> str:
    """The plain text of a PTML document."""
    return html.unescape(_TAG.sub("", document))


def normalize_c(code: str) -> str:
    """Drop rev.ng's annotation macros and spell unknown widths as ``undefinedN``."""
    code = _ANNOTATION_CALL.sub("", code)
    code = _ANNOTATION.sub("", code)
    code = _PACKED.sub("__attribute__((packed))", code)
    code = _GOTO_MACRO.sub("goto", code)
    code = _UNKNOWN_WIDTH.sub(lambda m: f"undefined{int(m.group(1)) // 8}", code)
    return _NUMBER_WIDTH.sub(r"uint\1_t", code)


def runtime_macros(code: str) -> str:
    """Definitions of the rev.ng runtime macros ``code`` calls."""
    return "\n".join(
        definition
        for name, definition in _RUNTIME_MACROS.items()
        if re.search(rf"\b{name}\(", code)
    )


def split_declarations(header: str) -> list[str]:
    """Split a plain-text C header into its top-level declarations, in order."""
    text = "\n".join(line for line in header.splitlines() if not line.lstrip().startswith("#"))
    text = _COMMENT.sub("", text)
    out: list[str] = []
    depth = start = 0
    for index, char in enumerate(text):
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
        elif char == ";" and depth == 0:
            declaration = text[start : index + 1].strip()
            if declaration:
                out.append(declaration)
            start = index + 1
    return out


class TypeHeader:
    """rev.ng's type header, indexed so a function can carry just what it uses."""

    _DEFINITION = re.compile(r"^(?:struct|union|enum)\b[^{;]*?\b(\w+)\s*\{", re.S)
    _FORWARD = re.compile(r"^typedef\s+(?:struct|union|enum)\b[^{;()]*?\b(\w+)\s+(\w+)\s*;$", re.S)
    _FUNCTION_TYPE = re.compile(r"\b((?:cabi|raw)function_\w+)\s*\(")

    def __init__(self, header: str):
        self.declarations = split_declarations(header)
        self.definitions: dict[str, int] = {}
        self.names: dict[str, list[int]] = {}
        self.identifiers: list[set[str]] = []
        self.by_value: list[set[str]] = []
        for index, text in enumerate(self.declarations):
            self.identifiers.append(set(_IDENTIFIER.findall(text)))
            self.by_value.append(set())
            definition = self._DEFINITION.match(text)
            forward = self._FORWARD.match(text)
            if definition:
                self.definitions[definition.group(1)] = index
                body = text[text.index("{") :]
                self.by_value[index] = {
                    names[0]
                    for member in body.split(";")
                    if "*" not in member and (names := _IDENTIFIER.findall(member))
                }
            elif forward and forward.group(1) == forward.group(2):
                self.names.setdefault(forward.group(1), []).append(index)
            elif text.startswith("typedef"):
                function_type = self._FUNCTION_TYPE.search(text)
                name = function_type.group(1) if function_type else _IDENTIFIER.findall(text)[-1]
                self.names.setdefault(name, []).append(index)

    def required_by(self, code: str, accessed: set[str]) -> str:
        """Declarations ``code`` needs; ``accessed`` types are defined, not just named."""
        used = set(_IDENTIFIER.findall(code))
        complete = [name for name in used | accessed if name in self.definitions]
        named = [name for name in used | accessed if name in self.names]
        selected: set[int] = set()
        while complete or named:
            if complete:
                index = self.definitions[complete.pop()]
                if index in selected:
                    continue
                selected.add(index)
                indexes = [index]
                complete.extend(n for n in self.by_value[index] if n in self.definitions)
            else:
                indexes = [i for i in self.names[named.pop()] if i not in selected]
                if not indexes:
                    continue
                selected.update(indexes)
            named.extend(n for i in indexes for n in self.identifiers[i] if n in self.names)
        return "\n".join(self.declarations[index] for index in sorted(selected))


def _accessed_type_names(document: str) -> set[str]:
    """Names of the types whose fields a PTML function body reads or writes."""
    prefix = {
        "StructDefinition": "struct_",
        "UnionDefinition": "union_",
        "EnumDefinition": "enum_",
        "RawFunctionDefinition": "artificial_struct_returned_by_rawfunction_",
    }
    return {
        prefix[kind] + number
        for number, kind in _TYPE_REFERENCE.findall(document)
        if kind in prefix
    }


def frame_sizes(plain_header: str) -> dict[str, int]:
    """Byte size of every sized struct in rev.ng's (un-normalized) type header."""
    return {name: int(size) for size, name in _FRAME_SIZE.findall(plain_header)}


def expand_frame(
    variables: list[VariableInfo], code: str, header: TypeHeader, sizes: dict[str, int]
) -> list[VariableInfo]:
    """Replace the ``stack`` frame struct with one stack variable per recovered field."""
    frame = _FRAME.search(code)
    if not frame or frame.group(1) not in header.definitions or frame.group(1) not in sizes:
        return variables
    size = sizes[frame.group(1)]
    definition = header.declarations[header.definitions[frame.group(1)]]
    fields = [
        VariableInfo(
            name=f"stack.offset_{offset}",
            type=" ".join(part for part in (base, stars) if part) + array,
            stack_offset=int(offset) - size,
        )
        for base, stars, offset, array in _FRAME_FIELD.findall(definition)
    ]
    return [v for v in variables if v.kind == "arg" or v.name != "stack"] + fields


def extract_variables(plain: str, code: str, name: str, arch: str | None) -> list[VariableInfo]:
    """Declared arguments and locals, with register arguments at their ABI position.

    Functions whose ABI rev.ng did not identify list their register arguments in
    register-file order, so their textual position is not the ABI position.
    """
    from decbench.metrics.type_match import parse_c_variables

    variables = parse_c_variables(code, name)
    registers = dict(_REGISTER_PARAMETER.findall(plain))
    if not registers:
        return variables
    order = _ABI_REGISTERS.get(arch or "", ())
    out = []
    for variable in variables:
        register = registers.get(variable.name) if variable.kind == "arg" else None
        if register is not None:
            index = order.index(register) if register in order else None
            variable = variable.model_copy(update={"arg_index": index})
        out.append(variable)
    return out


@register_decompiler("revng")
class RevngDecompiler(DockerizedDecompiler):
    """rev.ng via a digest-pinned nightly image.

    Build: ``decbench decompiler-build revng``.
    """

    name = "revng"
    display_name = "rev.ng"
    image = "decbench/revng:20261210-79e6304"
    dockerfile = "revng.Dockerfile"

    def _run_driver(
        self, binary_path: Path, work_dir: Path, addresses: set[int] | None = None
    ) -> dict[str, Any]:
        """Run the container and read back whatever it managed to write."""
        if addresses:
            request = {"base": self._elf_base(binary_path), "addresses": sorted(addresses)}
            (work_dir / "wanted.json").write_text(json.dumps(request))
        budget = max(30.0, self.container_timeout - _BUDGET_MARGIN_SECONDS)
        payload: dict[str, Any] = {"functions": {}, "types": None, "status": {}, "error": None}
        try:
            proc = self._run_docker(
                args=[f"/in/{binary_path.name}", "/work", str(budget)],
                binary_path=binary_path,
                work_dir=work_dir,
                readonly_mounts=[(_DOCKER_DIR / "revng-decompile.py", _DRIVER_CONTAINER_PATH)],
            )
            if proc.returncode != 0:
                payload["error"] = f"container rc={proc.returncode}: {(proc.stderr or '')[-400:]}"
        except subprocess.TimeoutExpired:
            payload["error"] = f"timeout after {self.container_timeout}s"
            payload["status"] = {"budget_exceeded": True}
        for key in ("functions", "types", "status"):
            path = work_dir / f"{key}.json"
            if path.is_file():
                with contextlib.suppress(ValueError):
                    payload[key] = json.loads(path.read_text()) or payload[key]
        payload["error"] = payload["error"] or payload["status"].get("error")
        return payload

    @staticmethod
    def _elf_base(binary_path: Path) -> int | None:
        """The page the ELF file's first segment is linked at; None for a PE."""
        info = binfmt.detect(binary_path)
        if info is None or info.fmt == "pe":
            return None
        return common.elf_min_vaddr(binary_path) & ~0xFFF

    @classmethod
    def _address_offset(cls, binary_path: Path, load_address: int | None) -> int:
        """What to subtract from a rev.ng address to reach ELF-file space."""
        base = cls._elf_base(binary_path)
        return 0 if load_address is None or base is None else load_address - base

    def decompile_binary(
        self,
        binary_path: Path,
        functions: list[tuple[str, int]] | None = None,
        output_dir: Path | None = None,
        function_names: set[int] | set[str] | None = None,
        progress_path: Path | None = None,
    ) -> DecompilationResult:
        """Decompile a whole binary, keeping the functions the benchmark asks for."""
        if not self.is_available():
            raise RuntimeError(
                f"Decompiler '{self.name}' docker image '{self.image}' missing — "
                f"run `decbench decompiler-build {self.name}`"
            )
        start = time.time()
        addr_targets = common.addr_targets_of(function_names)
        requested = None if functions is None else {address for _name, address in functions}
        with tempfile.TemporaryDirectory(prefix="decbench_revng_") as td:
            payload = self._run_driver(
                binary_path, Path(td), addr_targets if requested is None else requested
            )
        status = payload["status"]

        text_range = common.elf_text_ranges(binary_path)
        offset = self._address_offset(binary_path, status.get("load_address"))
        info = binfmt.detect(binary_path)
        arch = {"x86-64": "x86_64", "arm": "arm"}.get(info.arch) if info else None
        plain_header = strip_ptml(payload["types"] or "")
        header = TypeHeader(normalize_c(plain_header))
        sizes = frame_sizes(plain_header)

        def file_address(key: str) -> int | None:
            match = _FUNCTION_KEY.match(key)
            return int(match.group(1), 16) - offset if match else None

        candidates: list[tuple[str, int]] = []
        for key in payload["functions"]:
            address = file_address(key)
            if address is None:
                continue
            defined = dict(_DEFINED_NAME.findall(payload["functions"][key]))
            if common.should_skip_function(
                html.unescape(defined.get(key, "")), address, text_range, addr_targets
            ):
                continue
            candidates.append((key, address))
        if requested is not None:
            candidates = [(key, address) for key, address in candidates if address in requested]
        candidates = common.narrow_to_source(
            sorted(candidates, key=lambda item: item[1]),
            function_names,
            backend=self.name,
            binary_name=binary_path.name,
        )

        decompiled: dict[str, FunctionDecompilation] = {}
        for key, address in candidates:
            document = payload["functions"][key]
            name = html.unescape(dict(_DEFINED_NAME.findall(document)).get(key, ""))
            plain = strip_ptml(document).strip() + "\n"
            body = normalize_c(plain)
            if not name or not body.strip():
                continue
            preamble = [
                runtime_macros(body),
                header.required_by(body, _accessed_type_names(document)),
            ]
            code = "\n\n".join(part for part in (*preamble, body) if part)
            decompiled[name] = FunctionDecompilation(
                name=name,
                address=address,
                decompiled_code=code,
                line_count=body.count("\n") + 1,
                line_mappings=[],
                variables=expand_frame(
                    extract_variables(plain, body, name, arch), body, header, sizes
                ),
                metadata=common.extract_metrics(body),
            )

        failed = [
            f"sub_{address:x}"
            for key in status.get("failed") or []
            if (address := file_address(key)) is not None
            and (addr_targets is None or common._addr_matches(address, addr_targets))
        ]
        extra: dict[str, Any] = {"via": "docker", "image": self.image}
        if status.get("skipped_analyses"):
            extra["skipped_analyses"] = status["skipped_analyses"]
        if payload["error"]:
            extra["error"] = payload["error"]
        if status.get("last_stderr"):
            extra["last_stderr"] = str(status["last_stderr"])[:400]
        result = DecompilationResult(
            binary_path=binary_path,
            binary_name=binary_path.stem,
            decompiler=DecompilerMetadata(
                decompiler_name=self.id,
                decompiler_version=self.get_version(),
                total_time_seconds=time.time() - start,
                timeout_occurred=bool(status.get("budget_exceeded")),
                failed_functions=failed if decompiled else ["all"],
                extra=extra,
            ),
            functions=decompiled,
            output_dir=output_dir,
        )
        common.dump_progress(progress_path, result)
        if output_dir is not None:
            output_dir.mkdir(parents=True, exist_ok=True)
            result.to_c_file(output_dir / f"{self.name}_{binary_path.stem}.c")
            with contextlib.suppress(Exception):
                result.to_toml(output_dir / f"{self.name}_{binary_path.stem}.toml")
        return result


__all__ = [
    "RevngDecompiler",
    "TypeHeader",
    "expand_frame",
    "extract_variables",
    "frame_sizes",
    "normalize_c",
    "runtime_macros",
    "split_declarations",
    "strip_ptml",
]
