"""Container-side rev.ng driver (runs under the image's own Python).

Usage:
    revng-decompile.py <binary> <out dir> <budget seconds>

Writes to ``<out dir>``:

* ``functions.json``: ``{"/function/<MetaAddress>": "<PTML C>"}``, rewritten after
  every batch so an interrupted run keeps what it finished.
* ``types.json``: the PTML type-and-global header, or ``null``.
* ``status.json``: load address, discovered/failed functions, skipped analyses.

rev.ng aborts the whole process when one pass asserts. The stock initial analysis
is tried first; if it aborts, its steps run one at a time and only the aborting
ones are skipped. Importing library prototypes can leave the model with colliding
names that abort the required steps after it, so when one of those fails the steps
are retried without the import. Functions are likewise decompiled together first, and a batch
that aborts is split until the offending function is isolated.
"""

from __future__ import annotations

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


class BudgetExceededError(Exception):
    """The wall-clock budget ran out."""


class Project:
    def __init__(self, binary: str, out_dir: Path, deadline: float):
        self.binary = binary
        self.out_dir = out_dir
        self.deadline = deadline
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

    def revng(self, *args: str) -> bool:
        """Run one rev.ng command in the project; False if it failed or aborted."""
        remaining = self.deadline - time.monotonic()
        if remaining <= 1:
            raise BudgetExceededError
        try:
            proc = subprocess.run(
                [REVNG, "project", *args],
                cwd=self.root,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                timeout=remaining,
            )
        except subprocess.TimeoutExpired as e:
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
        if self.revng("init", self.binary):
            return True
        if oom_kills():
            return False
        return self.analyze_stepwise() or self.analyze_stepwise(PROTOTYPE_IMPORT)

    def analyze_stepwise(self, *excluded: str) -> bool:
        """Run the initial analyses one by one in a fresh project."""
        self.root = self._fresh_root()
        self.status["skipped_analyses"] = list(excluded)
        if not self.revng("init", "--no-initial-auto-analysis", self.binary):
            return False
        for analysis in ANALYSES:
            if analysis in excluded:
                continue
            if not self.revng("analyze", analysis):
                self.status["skipped_analyses"].append(analysis)
                if analysis in REQUIRED_ANALYSES:
                    return False
        return True

    def decompile(self, objects: list[str]) -> None:
        result = self.artifact("emit-c", objects)
        if result is not None:
            self.functions.update(result)
        elif len(objects) == 1:
            self.status["failed"].append(objects[0])
        else:
            middle = len(objects) // 2
            self.decompile(objects[:middle])
            self.decompile(objects[middle:])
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
        self.flush()
        batch = 256
        for index in range(0, len(objects), batch):
            self.decompile(objects[index : index + batch])
        header = self.artifact("emit-type-and-global-header")
        self.write("types.json", "\n".join(header.values()) if header else None)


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
