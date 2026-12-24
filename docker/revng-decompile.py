"""Container-side rev.ng driver (runs under the image's own Python).

Usage:
    revng-decompile.py <binary> <out dir> <budget seconds>

Reads ``<out dir>/wanted.json`` if present: ``{"base": <ELF base or null>,
"addresses": [...]}``, the ELF addresses to decompile. Everything otherwise.

Writes to ``<out dir>``:

* ``functions.json``: ``{"/function/<MetaAddress>": "<PTML C>"}``, rewritten after
  every batch so an interrupted run keeps what it finished.
* ``types.json``: the PTML type-and-global header, or ``null``.
* ``status.json``: load address, discovered/failed functions, skipped analyses.

rev.ng aborts the whole process when one pass asserts, so the steps of its initial
analysis run one at a time. Optional steps are skipped if they abort, and from the first
one that outlasts its share of the budget. Importing library prototypes can name an
argument after a type, which aborts the next step, so such arguments are renamed. It can
also make ABI detection many times slower on a large binary, so if a required step then
fails or outlasts its share, the steps are retried without the import. Functions are
decompiled in batches; one that aborts is split and queued behind the others until the
offending function is isolated, so an interrupted run loses as few as possible.
"""

from __future__ import annotations

import collections
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import yaml

REVNG = "/revng/revng"
LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
REQUIRED_ANALYSES = ("parse-binary", "detect-abi")
PROTOTYPE_IMPORT = "import-prototypes-from-db"
OPTIONAL_STEP_SHARE = 0.1
IMPORTED_STEP_SHARE = 0.15
BATCH = 256
ANALYSES = (
    "parse-binary",
    PROTOTYPE_IMPORT,
    "detect-abi",
    "detect-stack-size",
    "detect-c-strings",
    "analyze-data-layout",
    "convert-functions-to-cabi",
)


CGROUP_EVENTS = Path("/sys/fs/cgroup/memory.events")


def oom_kills() -> int:
    """How many processes the container's memory limit has killed so far."""
    try:
        events = dict(line.split() for line in CGROUP_EVENTS.read_text().splitlines())
    except (OSError, ValueError):
        return 0
    return int(events.get("oom_kill", 0))


def rename_clashing_arguments(model: str) -> str:
    """Rename prototype arguments that share a name with a type, function or enum entry.

    Edits the text in place: a YAML round trip would retype names such as ``on``.
    """
    taken: set[str] = set()
    arguments = []

    def visit(node: yaml.Node, scope: str) -> None:
        if isinstance(node, yaml.SequenceNode):
            for item in node.value:
                visit(item, scope)
        elif isinstance(node, yaml.MappingNode):
            for key, value in node.value:
                if key.value != "Name" or not isinstance(value, yaml.ScalarNode):
                    visit(value, key.value)
                elif scope == "Arguments":
                    arguments.append(value)
                elif scope != "Fields":
                    taken.add(value.value)

    visit(yaml.compose(model, Loader=LOADER), "")
    lines = model.split("\n")
    for node in arguments:
        if node.value in taken:
            row, start, end = node.start_mark.line, node.start_mark.column, node.end_mark.column
            lines[row] = f"{lines[row][:start]}{node.value}_arg{lines[row][end:]}"
    return "\n".join(lines)


class BudgetExceededError(Exception):
    """The wall-clock budget ran out."""


class Project:
    def __init__(self, binary: str, out_dir: Path, deadline: float):
        self.binary = binary
        self.out_dir = out_dir
        self.deadline = deadline
        budget = deadline - time.monotonic()
        self.optional_limit = OPTIONAL_STEP_SHARE * budget
        self.imported_limit = IMPORTED_STEP_SHARE * budget
        self.outlasted = False
        self.imported = False
        self.root = self._fresh_root()
        self.functions: dict[str, str] = {}
        self.status: dict[str, object] = {
            "error": None,
            "skipped_analyses": [],
            "discovered": [],
            "failed": [],
            "load_address": None,
            "budget_exceeded": False,
        }

    @staticmethod
    def _fresh_root() -> Path:
        return Path(tempfile.mkdtemp(prefix="revng_project_"))

    def revng(self, *args: str, limit: float | None = None) -> bool:
        """Run one rev.ng command; False if it failed, aborted or outlasted ``limit``."""
        self.outlasted = False
        remaining = self.deadline - time.monotonic()
        if remaining <= 1:
            raise BudgetExceededError
        try:
            proc = subprocess.run(
                [REVNG, "project", *args],
                cwd=self.root,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                timeout=min(remaining, limit or remaining),
            )
        except subprocess.TimeoutExpired as e:
            if limit is not None and limit < remaining:
                self.outlasted = True
                return False
            raise BudgetExceededError from e
        if proc.returncode != 0:
            stderr = proc.stderr.decode("utf-8", "replace")
            self.status["last_stderr"] = stderr[max(stderr.find("Abort at"), 0) :][:2000]
        return proc.returncode == 0

    def artifact(self, name: str, objects: list[str] | None = None) -> dict[str, str] | None:
        out = self.root / "artifact.yml"
        out.unlink(missing_ok=True)
        selection = [",".join(objects)] if objects else []
        if not self.revng("artifact", name, "--yaml", "-o", str(out), *selection):
            return None
        return yaml.load(out.read_text(), Loader=LOADER) or {}

    def write(self, name: str, payload: object) -> None:
        tmp = self.out_dir / f"{name}.tmp"
        tmp.write_text(json.dumps(payload))
        os.replace(tmp, self.out_dir / name)

    def flush(self) -> None:
        self.write("functions.json", self.functions)
        self.write("status.json", self.status)

    def model(self) -> dict:
        return yaml.load((self.root / "revng.yml").read_text(), Loader=LOADER) or {}

    def analyze(self) -> bool:
        if self.analyze_stepwise():
            return True
        return self.imported and self.analyze_stepwise(PROTOTYPE_IMPORT)

    def analyze_stepwise(self, *excluded: str) -> bool:
        """Run the initial analyses one by one in a fresh project."""
        self.root = self._fresh_root()
        self.status["skipped_analyses"] = list(excluded)
        if not self.revng("init", "--no-initial-auto-analysis", self.binary):
            return False
        self.imported = False
        model = self.root / "revng.yml"
        too_slow = False
        for analysis in ANALYSES:
            if analysis in excluded:
                continue
            required = analysis in REQUIRED_ANALYSES
            if too_slow and not required:
                self.status["skipped_analyses"].append(analysis)
                continue
            limit = self.optional_limit
            if required:
                limit = self.imported_limit if self.imported else None
            before = model.read_text() if model.is_file() else None
            if not self.revng("analyze", analysis, limit=limit):
                self.status["skipped_analyses"].append(analysis)
                if required:
                    return False
                too_slow = self.outlasted
                if before is not None:
                    model.write_text(before)
            elif analysis == PROTOTYPE_IMPORT and before is not None:
                self.imported = model.read_text() != before
                model.write_text(rename_clashing_arguments(model.read_text()))
        return True

    def wanted(self, objects: list[str]) -> list[str]:
        """The objects at the requested addresses, or all if none were requested or match."""
        try:
            request = json.loads((self.out_dir / "wanted.json").read_text())
        except FileNotFoundError:
            return objects
        load, base = self.status["load_address"], request["base"]
        shift = load - base if None not in (load, base) else 0
        addresses = {address & ~1 for address in request["addresses"]}
        return [
            key
            for key in objects
            if (int(key.rsplit("/", 1)[1].split(":")[0], 16) - shift) & ~1 in addresses
        ] or objects

    def decompile(self, objects: list[str]) -> None:
        queue = collections.deque(
            objects[index : index + BATCH] for index in range(0, len(objects), BATCH)
        )
        while queue:
            batch = queue.popleft()
            result = self.artifact("emit-c", batch)
            if result is not None:
                self.functions.update(result)
            elif len(batch) == 1:
                self.status["failed"].append(batch[0])
            else:
                middle = len(batch) // 2
                queue.extend((batch[:middle], batch[middle:]))
            self.flush()

    def run(self) -> None:
        if not self.analyze():
            killed = oom_kills()
            self.status["error"] = "analysis ran out of memory" if killed else "analysis failed"
            return
        model = self.model()
        starts = [
            int(segment["StartAddress"].split(":")[0], 16) for segment in model.get("Segments", [])
        ]
        self.status["load_address"] = min(starts) if starts else None
        objects = [f"/function/{f['Entry']}" for f in model.get("Functions", [])]
        self.status["discovered"] = objects
        objects = self.wanted(objects)
        self.flush()
        header = self.artifact("emit-type-and-global-header")
        self.write("types.json", "\n".join(header.values()) if header else None)
        self.decompile(objects)


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__, file=sys.stderr)
        return 2
    project = Project(sys.argv[1], Path(sys.argv[2]), time.monotonic() + float(sys.argv[3]))
    try:
        project.run()
    except BudgetExceededError:
        project.status["budget_exceeded"] = True
    project.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
