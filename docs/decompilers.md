# Decompilers — backends, and the three ways to add one

A decompiler column appears on the leaderboard by one of three routes:

1. **A plugin backend** (Part I) — a tool *we* can run: one class implementing
   the `Decompiler` contract, registered in-tree.
2. **An LLM / coding-agent backend** (Part II) — a general coding agent driven
   as a decompiler, one agentic call per function, sample-set-only.
3. **An external submission** (Part III) — a tool we *cannot* run: its author
   scores the exported sample-set eval kit and sends back one `results.zip`.

## Backend families in the tree (`decbench/decompilers/`)

Backends subclass the `Decompiler` ABC (`base.py`) and register via
`@register_decompiler`:

- **Native APIs** (`decompilers/raw/`, the canonical
  `angr`/`ghidra`/`ida`/`binja` in `angr_raw.py`/`ghidra_raw.py`/`ida_raw.py`/
  `binja_raw.py`, plus `kuna_raw.py` and `dewolf_raw.py` +
  `dewolf_driver.py`, an out-of-process backend running in its own venv):
  drive the tools' own APIs directly. `raw/common.py` centralises the ELF
  bookkeeping (`elf_min_vaddr`, `.text` range,
  CRT/PLT/thunk skip sets, `narrow_to_source` function filter, atomic
  `dump_progress` checkpoint, line-mapping helpers). This is the path
  benchmark runs use now.
- **Whole-binary** (`raw/manifold_raw.py`: `manifold`): a tool with no
  per-function entry point — one call per binary emits one C translation unit,
  which the backend splits into per-function definitions. It runs manifold
  natively if an executable resolves (`MANIFOLD_BIN` / config / `$PATH`),
  otherwise in the `decbench/manifold` image (`docker/manifold.Dockerfile`,
  built by `decbench decompiler-build manifold`), so a host that only has
  Docker needs nothing else installed. Upstream Manifold supports x86-64 ELF
  and AMD64 PE, not the sample-set's ARM or 32-bit x86 targets.
- **Native or containerized Glaurung** (`raw/glaurung_raw.py`: `glaurung`):
  invokes Glaurung's address-scoped JSON CLI natively when `GLAURUNG_BIN`, the
  decompiler config, or `$PATH` resolves it. Otherwise it runs the immutable
  revision recorded in `decbench/glaurung:latest`, built from source with
  `decbench decompiler-build glaurung`. The raw container has networking
  disabled at runtime and does not receive LLM credentials. Earlier published
  `glaurung` results came from an external sample-set submission (Part III) at
  `git-fb4ee6b`, flagged `external_submission` in its metadata; the new
  sample-set pass uses this runnable backend.
- **Native or containerized Fission** (`raw/fission_raw.py`: `fission`):
  invokes `fission_cli`'s address-scoped/whole-binary JSON CLI natively when
  the decompiler config, `FISSION_BIN`, or `$PATH` resolves it. Otherwise it runs
  the immutable revision recorded in `decbench/fission:latest`, built from
  source with `decbench decompiler-build fission`.
- **Dockerized** (`dockerized.py`: `reko`/`retdec`/`r2dec`): Reko and RetDec
  split container-produced C into functions. r2dec uses `pdd` through its
  versioned image and returns address-keyed functions. Build images with
  `decbench decompiler-build <name>`; Dockerfiles live in `docker/`.
- **Containerized rev.ng** (`revng.py`: `revng`): runs a digest-pinned rev.ng
  nightly over the whole binary. rev.ng aborts its process when a pass asserts,
  so the container driver (`docker/revng-decompile.py`) retries the initial
  analysis step by step and bisects a failing batch of functions; whatever it
  skipped is recorded in the result's `extra`. The stored C carries the type
  definitions and runtime macros each function uses. rev.ng reports no
  instruction addresses, so it is scored through type_match's caveated fallback,
  with each field of its stack-frame struct reported as one stack variable.
- **LLM / coding-agent** (`llm_dec.py`: `codex`, `claude-code`, `kimi-code`):
  Part II below.
- **External / not runnable here** (`external.py`: `ventris`, `psalms`,
  `similarity`): ids we publish but can never execute — their numbers arrive as
  sample-set submissions (Part III) and there is no tool to drive. Each is one row
  in `EXTERNAL_DECOMPILERS`; the generated class has `runnable = False`,
  `is_available()` permanently False, and a `decompile_binary` that raises with a
  pointer to `decbench evalkit ingest`. That makes them *known* —
  `decbench list-decompilers` shows them with `Kind = external` — while every
  consumer that already gates on `is_available()` skips them untouched. A tool
  that *does* have an in-tree backend does not belong here even when its published
  numbers came from a submission (`glaurung`, `manifold`, and `fission` all have
  backends).

Key conventions (all families):

- Addresses are stored in **ELF-file-space** (`lifted + min PT_LOAD vaddr`) so
  they match DWARF; raw backends normalise per-tool load bases (angr
  `0x400000`, Ghidra `0x100000`, IDA `0x0`) for PIE binaries.
- Functions outside `.text` (PLT/thunks) and CRT helpers are skipped.
- `FunctionDecompilation.variables` (`VariableInfo`) carries stack vars/args
  for the type metric. For the seven full-dataset producers supported by native
  variable matching (`angr`, `binja`, `dewolf`, `ghidra`, `ida`, `kuna`, and
  `r2dec`), each variable also carries pseudocode `line_numbers` and/or validated
  ELF-file-space instruction `addresses`; `line_mappings` joins pseudocode lines
  to native addresses.
  `VariableInfo.arg_index` must be the **ABI position**, not the order the tool
  happens to enumerate its locals in — type_match pairs arguments by that index
  (see [metrics.md](metrics.md#argument-positions-must-be-abi-positions)).
- **Decompiler identity is `name` or `name@version`** (`spec.py`): the
  registry resolves `ghidra@12.1` to a versioned instance whose `.id` flows
  through results/scoreboard/report as a distinct column. Per-version settings
  come from `~/.config/decbench/decompilers.toml`.

After adding a decompiler by ANY route: refresh the metric overlays and
re-finalize before publishing (see
[benchmarking.md](benchmarking.md#overlays-finalize-and-rebuilds--where-the-published-numbers-come-from)),
and add content entries (`decompilers.toml`, and `sample_set_only` in
`site.toml` if applicable) so the site renders the column properly.

---

# Part I — The plugin contract (tools we run)

DecBench evaluates decompilers through a small, stable plugin contract. To add
a new decompiler you implement **one class** with a handful of methods,
register it, and it immediately participates in every metric, the scoreboard,
and the HTML report — no changes to the pipeline are required.

## 1. The contract

A decompiler is a subclass of `decbench.decompilers.base.Decompiler`. The whole
job of a backend is to turn a binary into a `DecompilationResult` — a dict of
per-function `FunctionDecompilation` objects. The metrics consume that result;
they never talk to your decompiler directly.

```python
from decbench.decompilers.base import Decompiler
from decbench.decompilers.registry import register_decompiler
from decbench.models.decompilation import (
    DecompilationResult, DecompilerMetadata,
    FunctionDecompilation, LineMapping, VariableInfo,
)
```

### Methods you must implement

| Method | Purpose |
| --- | --- |
| `is_available(self) -> bool` | True if the tool can actually run on this machine (imports succeed / binary on PATH / Docker image present). The registry hides unavailable backends. |
| `get_version(self) -> str \| None` | The realized version string (shown in the report). |
| `decompile_binary(self, binary_path, functions=None, output_dir=None, function_names=None, progress_path=None) -> DecompilationResult` | The core method. |

`decompile_function` has a usable default (it calls `decompile_binary` with a
single target); override it only if helpful.

### `decompile_binary` signature — match it exactly

The benchmark driver passes two extra keyword arguments beyond the base
abstract signature; accept them:

```python
def decompile_binary(
    self,
    binary_path: Path,
    functions: list[tuple[str, int]] | None = None,  # explicit (name, addr) targets
    output_dir: Path | None = None,
    function_names: set[int] | None = None,           # target ADDRESSES (see below)
    progress_path: Path | None = None,                # checkpoint sink
) -> DecompilationResult:
    ...
```

- **`function_names`** — despite the name, on the benchmark path this is a set of
  **ELF-file-space addresses** (ints — the DWARF `low_pc` of each of the
  project's own source functions; see `scripts/decompile_one.py`). The driver
  hands your backend a *stripped* copy of the binary, so functions are known
  only by address; filter with `narrow_to_source`, which matches by address
  (tolerating the ARM Thumb bit) and falls back to *all* functions if nothing
  matches. The driver uses this to skip bundled libc/gnulib and speed up slow
  decompilers. Only the dockerized whole-program backends additionally honor
  string names here.
- **`progress_path`** — when set, **atomically pickle a partial
  `DecompilationResult` as functions finish** so a killed process is still
  recoverable (slow decompilers get SIGKILLed on timeout). Every checkpoint
  rewrites the whole partial result, so guard it with `progress_due`; see
  `decbench/decompilers/raw/common.py` for both helpers.

### Output requirements that matter for scoring

- **Addresses are ELF-file-space.** Many decompilers report addresses relative
  to a lifted/0-based image. Convert with
  `address = lifted_addr + elf_base`, where `elf_base = min(PT_LOAD vaddr)`.
  This is what makes your addresses line up with DWARF (used by `type_match`).
  Helpers live in `decbench/decompilers/raw/common.py`.
- **Skip non-source functions.** Drop PLT stubs/thunks and CRT helpers
  (`_start`, `__libc_csu_init`, `register_tm_clones`, …) and anything outside
  the `.text` family. Do not roll your own filter — call
  `common.should_skip_function(name, file_addr, text_range, addr_targets)`,
  which is the ONE rule every backend shares:
  1. a function whose address is in `addr_targets` (the driver's DWARF `low_pc`
     set — get it with `common.addr_targets_of(function_names)`) is a verified
     real function and is **always kept**, whatever section it landed in;
  2. otherwise `SKIP_NAMES` / `SKIP_PREFIXES` and the section ranges from
     `common.elf_text_ranges()` apply.

  `elf_text_ranges()` covers **every** `SHF_EXECINSTR` section whose name starts
  with `.text`, not just the one literally named `.text`: real binaries split
  their code (`-ffunction-sections` → one `.text.<fn>` per function; custom
  linker scripts → `.text` + `.text_rest`). It returns `None` — meaning
  "unknown, fall back to the name filter" — for non-ELF inputs, a binary with no
  section headers, and a degenerate zero-size `.text`.
- **Set `decompiler_name = self.id`.** The `id` property is your registered
  name, or `name@version` when a version is pinned (see §4). Using `self.id`
  keeps versioned runs as distinct, comparable columns everywhere downstream.

### What each metric needs (so you know what's worth populating)

| Field on `FunctionDecompilation` | Used by | Required? |
| --- | --- | --- |
| `decompiled_code` (C string) | GED, byte_match | **Yes** — without it nothing scores |
| `address` (ELF-space) | type_match, byte_match | **Yes** |
| `variables: list[VariableInfo]` | type_match | Recommended (else the fallback parses C) |
| `VariableInfo.line_numbers` / `.addresses` | type_match variable correspondence | Required for native residual-variable matching |
| `line_mappings: list[LineMapping]` | type_match variable correspondence | Required unless the backend directly supplies each variable's addresses |
| `metadata` (e.g. goto/bool counts) | report extras | Optional |

A backend that only fills `decompiled_code` + correct `address` already scores
on GED and byte_match. It also remains evaluable on type_match through the
caveated legacy fallback (signature → ABI-positioned arguments and locals,
then stack/name matching), but it does not join the native-evidence comparison
used by the seven full-dataset backends.

### Native variable-occurrence contract

The address-based Type matcher is intentionally enabled only for `angr`,
`binja`, `dewolf`, `ghidra`, `ida`, `kuna`, and `r2dec`. These backends must
populate each variable's instruction occurrences either directly in
`VariableInfo.addresses` or through precise `VariableInfo.line_numbers` and
`LineMapping.addresses` entries.

The pipeline validates all reported addresses with
`decompilers/provenance.py`. It accepts only decoded instruction starts in the
DWARF-resolved function and otherwise drops the evidence. Do not derive an
address from line numbers, source positions, guessed ranges, or the nearest
instruction. The generic fallback exists so unsupported backends can still run
an evaluation; adding a backend to the native allowlist requires implementing
and testing this contract first.

## 2. Minimal working example

```python
@register_decompiler("mydec")
class MyDecompiler(Decompiler):
    name = "mydec"
    display_name = "My Decompiler"

    def is_available(self) -> bool:
        try:
            import mydec  # noqa: F401
            return True
        except ImportError:
            return False

    def get_version(self) -> str | None:
        import mydec
        return mydec.__version__

    def decompile_binary(self, binary_path, functions=None, output_dir=None,
                         function_names=None, progress_path=None):
        from decbench.decompilers.raw.common import (
            elf_min_vaddr, elf_text_range, should_skip_function,
            narrow_to_source, dump_progress, progress_due,
        )
        import mydec, time

        elf_base = elf_min_vaddr(binary_path)           # add to lifted -> ELF-space
        text_range = elf_text_range(binary_path)
        proj = mydec.open(str(binary_path))

        # Discover functions, drop CRT/PLT/thunks, narrow to the source targets.
        targets = []
        for name, lifted in proj.functions():           # however your tool enumerates
            file_addr = lifted + elf_base
            if should_skip_function(name, file_addr, text_range):
                continue
            targets.append((name, file_addr))           # ELF-space, for narrowing
        targets = narrow_to_source(                     # matches by ADDRESS
            targets, function_names, backend=self.name, binary_name=binary_path.stem
        )

        funcs: dict[str, FunctionDecompilation] = {}
        failed: list[str] = []
        start = time.time()
        for name, file_addr in targets:
            try:
                code = proj.decompile(file_addr - elf_base)
                funcs[name] = FunctionDecompilation(
                    name=name,
                    address=file_addr,                  # ELF-file-space!
                    decompiled_code=code,
                    line_count=code.count("\n") + 1,
                    variables=[],                       # best-effort; fill if you can
                )
            except Exception:
                failed.append(name)
            if progress_due(progress_path):              # rate-limited checkpoint
                dump_progress(progress_path, _partial_result(
                    binary_path, self, funcs, failed, time.time() - start))

        return DecompilationResult(
            binary_path=binary_path,
            binary_name=binary_path.stem,
            decompiler=DecompilerMetadata(
                decompiler_name=self.id,                # versioned-aware key
                decompiler_version=self.get_version(),
                total_time_seconds=time.time() - start,
                failed_functions=failed,
            ),
            functions=funcs,
            output_dir=output_dir,
        )
```

`dump_progress(progress_path, result)` takes a **fully-formed (partial)
`DecompilationResult`** — build one from the functions completed so far and hand
it to `dump_progress` (see `decbench/decompilers/raw/angr_raw.py` for the real
pattern). The shared helpers in `decbench/decompilers/raw/common.py` include
`elf_min_vaddr` (format-aware: returns the PE ImageBase for MZ binaries, so PE
addresses line up with DWARF too), `elf_text_range`, `should_skip_function`,
`narrow_to_source`, `dump_progress`, and line-mapping utilities.

That is the whole integration. Run it:

```bash
decbench list-decompilers          # mydec shows up, Available = Y
decbench run project.toml -d mydec # full pipeline, all metrics, report
```

## 3. Registration

`@register_decompiler("mydec")` adds your class to the global
`DecompilerRegistry`. For the registry to *see* it, the module must be imported
at least once. Backends shipped in-tree are imported from
`decbench/decompilers/__init__.py`; add your import there (or import your module
before calling the registry). Out-of-tree plugins just need to be imported by
your own entry point.

Worked examples in the tree: the native backends (`decompilers/raw/`), the
Docker-backed backends (`dockerized.py`, §5), and the LLM backends
(`llm_dec.py`, Part II).

## 4. Supporting multiple versions

DecBench can benchmark several versions of the same decompiler as distinct
entries — each versioned spec becomes its own comparable column in the results,
scoreboard, and report. You get this for free:

- A spec is `name` or `name@version`, e.g. `ghidra@12.0` and `ghidra@12.1`.
  `DecompilerRegistry.get("ghidra@12.1")` instantiates your class with
  `self.requested_version = "12.1"` and `self.id == "ghidra@12.1"`.
- How a version is *realized* is your backend's choice. Read per-version
  settings from the config with
  `decbench.decompilers.spec.version_settings(self.name, self.requested_version)`.

Example: the Ghidra backend reads `version_settings("ghidra",
self.requested_version)` and launches the `install_dir` it names, falling back
to `$GHIDRA_INSTALL_DIR` when the config has none.

Configure versions in `~/.config/decbench/decompilers.toml` (or
`$DECBENCH_DECOMPILERS_CONFIG`):

```toml
[ghidra.versions."12.0"]
install_dir = "/opt/ghidra_12.0"
[ghidra.versions."12.1"]
install_dir = "/opt/ghidra_12.1"
```

Then `decbench run ... -d ghidra@12.0 -d ghidra@12.1` produces two comparable
columns. (`scripts/ingest_history.py` can additionally fold a versioned run into
another tree's `function_results.json` as history points, though no shipped site
view renders them today.)

## 5. Docker-backed decompilers

When a decompiler isn't a Python library (Reko, RetDec, …), subclass
`decbench.decompilers.dockerized.DockerizedDecompiler`. Provide the image tag,
a Dockerfile under `docker/`, and a method that maps the tool's whole-program C
output back onto per-function `FunctionDecompilation`s. Stripped-binary runs
use address-named definitions; unstripped runs may use ELF symbols. Build
the image with:

```bash
decbench decompiler-build retdec
```

`is_available()` should return True only when Docker is present **and** the
image exists locally (don't auto-build inside `is_available`). Runtime
containers have networking disabled and mount the input binary read-only.
RetDec and Reko can join a sample-set-gated run with
`DECBENCH_DECOMPILERS=retdec,reko`; their address-named functions are matched
to requested stripped-binary entry addresses, including Thumb low-bit and PE
ImageBase normalization. Reko's named functions also join by their adjacent
entry-address comments. Its ARM `define fn...` output is preserved as
function-specific pseudocode; missing line maps keep type_match on the fallback
path.

Glaurung follows the same explicit-build contract while retaining its raw
address-scoped backend:

```bash
decbench decompiler-build glaurung
decbench list-decompilers
DECBENCH_DECOMPILERS=glaurung \
DECBENCH_REDO_DECOMPILERS=glaurung \
DECBENCH_SAMPLESET_MANIFEST=results/full_run/sample_set_manifest.json \
python scripts/run_benchmark.py results/full_run
```

Glaurung is sample-set-only for now, so production runs use the frozen manifest
gate above. The backend prefers a native executable, then falls back to the image. Set
`GLAURUNG_BIN` to an exact executable to force the native route;
the Docker route uses the host UID/GID so it can read private stripped binaries.
`GLAURUNG_IMAGE` retags the container; and `GLAURUNG_REPO` / `GLAURUNG_REF`
select the source revision at build time. `decompiler-build` resolves a branch
or tag to a commit SHA before invoking Docker, and the image records that SHA
at `/opt/glaurung.rev`, so results report the code actually executed. An
invalid explicit `GLAURUNG_BIN` is treated as a configuration error and never
silently falls through to another executable. The default ref is the exact Glaurung revision used for the submitted
sample-set evaluation; set `GLAURUNG_REF` explicitly to benchmark a different
revision.

Fission follows the same explicit-build contract:

```bash
decbench decompiler-build fission
decbench list-decompilers
```

The backend prefers a native executable (a per-version `binary` in the
decompiler config, `FISSION_BIN`, the default `binary`, or `fission_cli` /
`fission` on `$PATH`), then falls back to `decbench/fission:latest`.
`FISSION_RESOURCE_ROOT` (or `--resource-root` auto-detected next to the CLI)
supplies the SLEIGH specs and signature packs, while the Docker image bundles
them at `/opt/fission/share/fission` and records the built commit SHA at
`/opt/fission.rev`. An explicit binary setting that is not executable is a
configuration error: the backend reports itself unavailable and never falls
through to another binary, `$PATH`, or the image. A `fission@<version>` spec
must also match what the executable reports (its `--version` semver, or a
commit prefix of its pinned revision), or it fails the same way.

A native binary is credited to a commit only when the build pinned it: the
binary reports one in `--version` (`fission_cli 0.3.0 (abc1234)`), or a
`<binary>.provenance.json` manifest next to it names the commit and the
binary's SHA-256, written at build time:

```bash
printf '{"commit":"%s","sha256":"%s"}\n' "$(git rev-parse HEAD)" \
    "$(shasum -a 256 target/release/fission_cli | cut -d' ' -f1)" \
    > target/release/fission_cli.provenance.json
```

Otherwise the version reads `<version> (unverified build)`; the surrounding
git checkout is never consulted, since it can move without the binary. Set
`FISSION_VERSION` to name it explicitly.

## 6. Testing your backend

1. **Smoke test** — decompile one small function of one small binary and assert
   non-empty `decompiled_code` and an ELF-space `address`:

   ```python
   dec = DecompilerRegistry.get("mydec")
   assert dec.is_available()
   main_addr = 0x1139  # DWARF low_pc of main, ELF-file space (an int, not a name)
   res = dec.decompile_binary(Path("a.elf"), function_names={main_addr})
   assert res.functions["main"].decompiled_code
   ```

2. **Metric sanity** — run `decbench evaluate a.elf -d mydec -s a.i` and confirm
   the three metrics produce values.

3. **Add a pytest** under `tests/` that **skips cleanly** when your tool isn't
   installed (mirror `tests/test_decompilers.py`), so CI stays green on machines
   without it.

That's it — once `is_available()` is true and `decompile_binary` returns a
populated `DecompilationResult`, your decompiler is a first-class citizen of
every DecBench run.

---

# Part II — LLM / coding-agent decompilers (Codex, Claude Code, Kimi Code)

DecBench can benchmark a **general coding agent driven as a decompiler**. For
each target function the agent is handed the (stripped) binary and asked to
reconstruct the original C *by hand* — it is **forbidden from using any
decompiler** and may only use simple disassemblers (`objdump`, `readelf`, `nm`,
`strings`, `xxd`/`od`, `file`, `size`, `c++filt` — `LLM_DECOMPILE_PROMPT` has
the exact list). Its C output is scored by GED / type_match / byte_match exactly
like Ghidra or IDA.

Three backends ship today (`decbench/decompilers/llm_dec.py`):

| id            | tool                        | default model        | credentials |
|---------------|-----------------------------|----------------------|-------------|
| `codex`       | OpenAI Codex CLI            | `gpt-5.6-sol`        | `OPENAI_API_KEY` + isolated API-key login |
| `claude-code` | Anthropic Claude Code CLI   | `claude-opus-4-8`    | `~/.claude/.credentials.json` **or** `ANTHROPIC_API_KEY` |
| `kimi-code`   | Moonshot Kimi Code CLI      | `kimi-code/k3`       | `~/.kimi-code/credentials/` (OAuth) or `api_key` in `~/.kimi-code/config.toml` |

Pin a model as a version spec so it becomes its own scoreboard column:
`-d codex@gpt-5.6-sol`, `-d claude-code@claude-opus-4-8`, `-d kimi-code@kimi-code/k3`.

On the SITE they are **sample-set-only** decompilers (`[decompilers]
sample_set_only` in site.toml + `visibleDecs()` in app.js).

## The shared prompt

All three backends share one instruction, `LLM_DECOMPILE_PROMPT` in
`decbench/decompilers/llm_dec.py`: reconstruct original-source-faithful C for
one function under the **hard tool policy** above, and write only that
function's C to `decompiled.c`. Per-function specifics (binary path, entry
address, architecture, a short disassembly hint, the output filename) are
appended per call. The hint decodes M-profile ARM as Thumb even when the entry
address is even. Agents may also write `address_lines.json` with 1-based C
line numbers and objdump instruction addresses. The backend checks the format
and executable-section bounds; the evaluation boundary further checks that
each address is an instruction start in the exact target function. The raw
mapping stays in the per-function trace for audit. The C-line association is
still agent-reported, not native decompiler provenance.
`type_match` uses the address path for functions with a valid map and labels
their scores `agent_reported`; functions without one retain `fallback_only`.

If the output file is absent or empty, transcript recovery requires a recognized,
brace-balanced function definition. Fenced prose containing braces, such as a
repository path, is not treated as reconstructed C.

## Cost control — run ONLY on the sample-set

One agentic CLI call per function is expensive, so these backends are meant to
run on the **`sample-set` slice (~250 functions)** and nothing else. There are
two independent guards:

1. **The run gate (primary).** Freeze the sample-set to a manifest, then point
   the driver at it. The driver restricts every binary's decompile target set to
   the listed function names and *skips binaries with none*, so off-slice
   functions never reach the agent. The manifest gates the *whole run* (every
   decompiler in it), so give the LLM backends their own invocation rather than
   mixing them into a normal ghidra/ida pass:

   ```bash
   # 1. Freeze the sample-set (seed 1337) from an existing full run.
   python scripts/export_sample_set.py results/full_run
   #    -> results/full_run/sample_set_manifest.json  (250 functions)

   # 2. Additively run the LLM backends, gated to that slice. Every other
   #    project/decompiler resumes from its checkpoint untouched.
   DECBENCH_DECOMPILERS=codex \
     DECBENCH_SAMPLESET_MANIFEST=results/full_run/sample_set_manifest.json \
     DECBENCH_WORKERS=24 \
     python scripts/run_benchmark.py results/full_run
   ```

   Keep the prior Claude Code checkpoint unless intentionally replacing those
   results. An unreadable or empty manifest is fatal: the gate cannot silently
   turn off.

2. **The per-binary cap (backstop).** Even un-gated, each backend refuses to
   issue more than `max_funcs` (default **8**) agent calls for one binary and
   logs a warning. So a forgotten gate degrades to "a few calls per binary",
   never a full-corpus fan-out.

## Config knobs (`~/.config/decbench/decompilers.toml`)

```toml
[codex.versions.default]
model = "gpt-5.6-sol"
# timeout = 600        # per-function agent wall-clock budget (seconds)
# max_funcs = 8        # per-binary hard cap (runaway guard)
# fn_workers = 4       # decompile this many of a binary's functions concurrently
# docker_image = "decbench/llm-agents:latest"   # run in a container (below)

[claude-code.versions.default]
model = "claude-opus-4-8"

[kimi-code.versions.default]
model = "kimi-code/k3"   # the Kimi K3 alias a Kimi Code OAuth login exposes
# kimi_code_home = "~/.cache/decbench/kimi-code-home"  # isolated KIMI_CODE_HOME
```

Env equivalents: `DECBENCH_LLM_MODEL`, `DECBENCH_LLM_TIMEOUT`,
`DECBENCH_LLM_MAX_FUNCS`, `DECBENCH_LLM_FN_WORKERS` (decompile a binary's
sampled functions concurrently), `DECBENCH_LLM_DOCKER_IMAGE`. Per-decompiler
wall-clock in the driver: `DECBENCH_CODEX_TIMEOUT` /
`DECBENCH_CLAUDE_CODE_TIMEOUT` / `DECBENCH_KIMI_CODE_TIMEOUT` (shared default
3600s per binary).

Set `work_dir` (or `DECBENCH_LLM_WORK_DIR`) to choose the parent directory for
per-function workspaces; otherwise the system temporary directory is used.
For malware runs, this must be a neutral directory inside `results/`, because
malware binaries must never be copied out of that tree. Copies are read-only
and non-executable, and the shared prompt explicitly prohibits executing inputs
or reconstructed code, including through loaders or emulators. These permissions
do not replace the static-inspection policy. Codex disables automatic project
`AGENTS.md` loading so a workspace inside the checkout does not expose repository
instructions to the benchmark agent.

**Traces.** Every agent call is traced by default (disable with
`DECBENCH_LLM_SAVE_TRACES=0` / `save_traces = false`): the prompt, transcript,
and reconstructed C are written as markdown to `<output_dir>/traces/`, plus the
CLI's own session JSONL — every objdump/tool call, the audit record for the
no-decompilers policy. Set `DECBENCH_LLM_TRACE_DIR` (or `trace_dir`) to collect
all traces under one directory instead.

## Host mode: isolated homes

By default the backends run the CLI **on the host**, but under a
**decbench-owned isolated home** rather than your live config:

- **codex** requires `OPENAI_API_KEY` and uses
  `~/.cache/decbench/codex-home-api` (override: `DECBENCH_CODEX_HOME` /
  `codex_home`). Initialize it once by piping the key to
  `CODEX_HOME=~/.cache/decbench/codex-home-api codex login --with-api-key`.
  The backend requires `auth_mode=apikey` and an exact match to the current
  `OPENAI_API_KEY` (re-login after rotating the key); it never copies a ChatGPT
  subscription login from `~/.codex`, removes the key from the agent subprocess
  environment after login, and refuses Codex container mode. The
  isolated `skills/` directory is empty.
- **claude-code** strips `CLAUDE_CODE_*`/`CLAUDECODE`/`CLAUDE_PID` from the env
  (a nested `claude` launched from inside a Claude Code session would otherwise
  reattach to the parent's daemon and hang), points `CLAUDE_CONFIG_DIR` at
  `~/.cache/decbench/claude-config` (override: `DECBENCH_CLAUDE_CONFIG_DIR` /
  `claude_config_dir`), and atomically **re-syncs `.credentials.json` from
  `~/.claude` on every call** — the OAuth refresh token rotates, so a one-time
  copy goes stale. When those OAuth credentials exist, `ANTHROPIC_API_KEY` is
  dropped (a set key shadows the much faster OAuth login); force the API-key
  path with `DECBENCH_CLAUDE_USE_API_KEY=1`.
- **kimi-code** points `KIMI_CODE_HOME` at `~/.cache/decbench/kimi-code-home`
  (override: `DECBENCH_KIMI_CODE_HOME` / `kimi_code_home`) and passes an empty
  `--skills-dir` (which replaces all discovered skill dirs for the launch), so
  no user/project skill — e.g. a `decompiler` skill driving real decompilers —
  can load; `config.toml` + `credentials/` are synced from `~/.kimi-code` only
  when the host copy is newer, so kimi's in-place OAuth refresh isn't
  clobbered. Kimi Code reads **no** API key from the shell env (`export
  KIMI_API_KEY=...` is ignored) — auth is the OAuth store under
  `$KIMI_CODE_HOME/credentials/` or an `api_key` written in `config.toml`.

## Running in the project container (token inheritance)

To run the CLI **inside a container** instead (so the whole toolchain is
pinned), build the agent image and set `docker_image`:

```bash
docker build -f docker/llm-agents.Dockerfile -t decbench/llm-agents:latest docker/

DECBENCH_LLM_DOCKER_IMAGE=decbench/llm-agents:latest \
  DECBENCH_DECOMPILERS=claude-code \
  DECBENCH_SAMPLESET_MANIFEST=results/full_run/sample_set_manifest.json \
  python scripts/run_benchmark.py results/full_run
```

The image carries the CLIs and the permitted inspection tools but **no
credentials** — the host's Claude/Kimi token dirs are bind-mounted read-only
and the Anthropic key can be forwarded, so the container "inherits the token from
outside" (the `docker/llm-agents.Dockerfile` header shows the same invocation):

```
docker run --rm -v <workdir>:/work -w /work \
  -v ~/.claude:/root/.claude:ro \
  -v ~/.kimi-code:/root/.kimi-code:ro \
  -e ANTHROPIC_API_KEY \
  -e KIMI_CODE_HOME=/root/.kimi-code -e HOME=/root \
  decbench/llm-agents:latest <claude -p ... | kimi -p ...>
```

## How it fits the pipeline

The driver strips each binary and passes DWARF `low_pc` addresses (the agent
sees no symbols — the honest RE setting, identical to what Ghidra/IDA get); the
backend also hands the agent an anonymized `target.bin` copy, so the filename
(`grep`, `nuttx`, …) can't tip an LLM off to recall the source from memory. The
backend labels each function `sub_<addr>`; `run_benchmark._relabel_to_dwarf`
renames the placeholder to the real symbol for name-based evaluation. The
output parser excludes preprocessor macros when locating the function
definition, so control-flow keywords in multiline macros are not renamed.
Missing line-maps and variables are fine — GED parses the C directly, and type_match
parses the C signature into ABI-positioned arguments plus locals and scores
them through the caveated legacy stack/name fallback. It remains evaluable,
but is not presented as native address evidence. Before publishing, refresh
the metric overlays for newly added columns using
`DECBENCH_REEVAL_DECOMPILERS`, then run `scripts/finalize_results.py` from
the checkout holding `results/`.

---

# Part III — External submissions (the sample-set eval kit)

DecBench can score a decompiler **without its author ever running DecBench**.
The maintainer exports a self-contained *eval kit* — the frozen **sample-set**
(250 functions) as stripped, anonymized binaries plus a target list — and
publishes it. An outside author decompiles the binaries with their own tool,
drops the C output into the kit's `results/` folder, runs the bundled
`package.py`, and sends back one `results.zip`. The maintainer ingests that zip
as a new **sample-set-only** decompiler column (like `codex`/`claude-code`),
scored by GED / type_match / byte_match exactly like Ghidra or IDA, and it
appears on the [leaderboard](https://decbench.com/). The published columns
ingested this way are `manifold`, `glaurung`, `fission`, `ventris`, `psalms`, and
`similarity`.

```
MAINTAINER                     CONTRIBUTOR                    MAINTAINER
decbench evalkit export   →    decompile binaries/       →    decbench evalkit ingest
  kit dir + kit zip              write results/*.c              new dec column in tree
  (publish to HF kits/)          + results.json                 overlays → finalize →
                                 python3 package.py             content edits → site build
                                   → results.zip
```

No decompiler plugin is written (contrast Part I — that is for tools *we* can
run). The whole exchange is two files: the kit zip out, `results.zip` back.

## 1. Building and publishing the kit (maintainer)

```bash
decbench evalkit export results/full_run
# -> ./decbench-evalkit-sample-set/  +  ./decbench-evalkit-sample-set.zip
```

Options: `-o OUTPUT_DIR` (default `./decbench-evalkit-<dataset>`),
`--dataset sample-set` (the only supported dataset for now), `--manifest PATH`
(default `<tree>/sample_set_manifest.json`), `--seed N` (anon-name shuffle,
default 1337 — keep it stable so anon names stay comparable across re-exports),
`--zip/--no-zip`, and `--allow-unresolved`.

Export is **strict by default**: any manifest entry that cannot be resolved to
a binary on disk or to a DWARF address is a hard error listing every failure —
a kit must never ship with silently missing targets. `--allow-unresolved`
downgrades to warnings + skip (recorded in the summary). Each shipped binary is
a stripped *copy*, verified byte-identical in `.text` to the original with zero
`.debug_*` sections left.

The kit contains: a contributor `README.md`, `functions.json` (anon binary →
target addresses; the private de-anonymization block is only consumed by
`package.py`/ingest), `binaries/bin_NNN.{elf,exe,so,dll}`, `results/` (format
spec + `results.example.json`), and a standalone stdlib-only `package.py`.

**Publish** to the HF dataset repo (same checkout + conventions as
[dataset-publishing.md](dataset-publishing.md); the repo's `.gitattributes`
already routes `*.zip` through LFS):

```bash
mkdir -p ~/github/decbench-dataset/kits
cp decbench-evalkit-sample-set.zip ~/github/decbench-dataset/kits/
cd ~/github/decbench-dataset
git add kits/decbench-evalkit-sample-set.zip
git commit -m "kits: publish sample-set eval kit"
git push   # LFS objects push with the commit
```

Contributor one-liner to hand out:

```bash
curl -L https://huggingface.co/datasets/noelo-lab/decbench-dataset/resolve/main/kits/decbench-evalkit-sample-set.zip -o kit.zip && unzip kit.zip
```

## 2. What the contributor does (condensed — the kit README is authoritative)

1. Decompile each `binaries/bin_NNN.*` at the addresses listed for it in
   `functions.json` (`public` block). Partial submissions are fine —
   unattempted functions simply score as missing.
2. Write one whole-binary C file per binary into `results/` (all decompiled
   functions concatenated; helper typedefs/structs allowed; no markdown fences
   or prose), plus `results/results.json` mapping each C file to its binary and
   each top-level function identifier in it to the target address:

   ```json
   {
     "decompiler": {"name": "mydec", "version": "1.2.3"},
     "results": {
       "bin_000.c": {
         "binary": "bin_000.elf",
         "functions": {"sub_1234": "0x1234", "fcn_5a10": "0x5a10"}
       }
     }
   }
   ```

3. `python3 package.py` — validates everything (unknown binaries, addresses not
   in the target list, missing `.c` files, duplicate names/addresses are hard
   errors), de-anonymizes binary references, and writes `results.zip` at the
   kit root (`--out PATH` overrides, `--quiet` suppresses warnings).
4. Send back `results.zip` — nothing else.

Addresses are reported in the binary's own header-encoded space (ELF
program-header vaddrs; PE ImageBase + RVA) — i.e. DWARF `low_pc` space. For
PIE ELF that means: IDA (base 0) addresses as-is, Ghidra minus its `0x100000`
base, angr minus its `0x400000` base; ARM firmware and PE as-is; Thumb targets
use the even address (odd tolerated). The kit README spells this out with
examples.

**Malware + blinding policy.** Several kit binaries are compiled-from-source
malware (theZoo corpus), and anonymization means a contributor cannot tell
which — every binary must be treated as hostile: **never execute, analysis
only**. The anonymization itself is good-faith blinding, not secrecy: the
original binaries are public on the HF dataset, so a determined contributor
*could* de-anonymize them; the stripped names/paths just keep honest
evaluations honest (no symbol-driven or memorized-source shortcuts).

## 3. Ingest + publish checklist (maintainer)

```bash
decbench evalkit ingest results.zip results/full_run --id mydec --version 1.2.3
```

**Do not ingest while a `run_benchmark.py` is writing the same tree.** Both
rewrite `checkpoints/<project>.pkl` wholesale and neither takes a lock, so
concurrent writers can lose each other's updates. (Ingest re-reads each
checkpoint immediately before merging, so the window is small, but it is not
zero.)

`--id` must match `^[a-z][a-z0-9-]*$` (no `@`; the submission's own version
string rides in the metadata, not the id). Ingest accepts the packaged
`results.zip` or an unpacked dir of it — a *raw* (un-packaged) `results.json`
is rejected with a pointer to `package.py`. It also checks the kit's
`manifest_sha256` against the tree's current manifest and warns loudly on
**MANIFEST DRIFT** — if the sample-set was re-frozen after the kit went out,
functions the two no longer share are dropped or counted as failures, which
otherwise looks like a bad submission rather than a stale kit. Re-export and
ask for a resubmission when that fires. It resolves each entry back to the
unstripped binary in the tree, splits the whole-binary C, relabels
`sub_<addr>` → DWARF names (address-matched, Thumb/PE tolerant), **drops any
function whose address is not on the manifest for that slice** (counted +
warned), writes `decompiled/<id>_<stem>.c` (+ `.toml`) artifacts, merges the
checkpoints additively (`--force` to overwrite an existing id), and — with
`--evaluate`, the default — computes ged/type_match/byte_match inline through
the same evaluation path the benchmark uses. The column is marked
`slice_scoped` in its `DecompilerMetadata.extra`, so `finalize_results.py
--audit` expects only manifest-slice coverage from it.

Ingest prints these next steps; do them **before publishing** (the published
numbers are the overlays, not the checkpoint inline values — see
[benchmarking.md](benchmarking.md#overlays-finalize-and-rebuilds--where-the-published-numbers-come-from)):

```bash
# 1. Refresh the GED + byte_match overlays, extending each script's default
#    decompiler list with the new id (DECBENCH_REEVAL_DECOMPILERS overrides the
#    hardcoded tuple; keep the defaults, add yours):
DECBENCH_GED_BASELINE=/path/to/frozen-function-results.json \
DECBENCH_GED_HISTORICAL_SLICES=/path/to/frozen-ged-overlay-slices.json \
DECBENCH_REEVAL_DECOMPILERS=angr,ghidra,ida,binja,kuna,r2dec,dewolf,codex,claude-code,mydec \
  python scripts/reeval_ged.py results/full_run 16
DECBENCH_REEVAL_DECOMPILERS=angr,ghidra,ida,binja,kuna,r2dec,dewolf,mydec \
  python scripts/reeval_bytematch.py results/full_run 40

# 2. type_match overlay (covers every decompiler in the checkpoints; no env):
python scripts/reeval_typematch.py results/full_run --emit

# 3. Canonical guarded rebuild (+ audit for silent coverage gaps):
python scripts/finalize_results.py results/full_run --audit

# 4. Content edits (render-time, no re-run):
#    - decbench/rendering/content/site.toml: add "mydec" to
#      [decompilers] sample_set_only (off-preset coverage would look
#      artificially bad under the shared denominator).
#    - decbench/rendering/content/decompilers.toml: add a [[decompiler]] entry
#      (id/display_name/url/license) so the column renders a linked name. Add
#      `private_artifacts = true` if the contributor asked us not to republish
#      their decompiled output (see "Private artifacts" below).
#    - decbench/decompilers/external.py: add an EXTERNAL_DECOMPILERS row when the
#      tool has no in-tree backend, so `decbench list-decompilers` knows the name
#      and reports it as `external` rather than pretending it never existed.

# 5. Re-run the info writers (a function_results rebuild does NOT repopulate
#    them). External kits carry no timing/token facts, so the new column simply
#    has no cost row — run them anyway to keep the blobs current:
python scripts/compute_cost_info.py results/full_run llm_traces
python scripts/compute_dataset_info.py results/full_run

# 6. Rebuild + commit the site:
decbench site build results/full_run -o site/
```

## 4. Private artifacts (scores published, code withheld)

A contributor may submit on the condition that their decompiled output is never
republished. Set `private_artifacts = true` on their `[[decompiler]]` entry in
`decbench/rendering/content/decompilers.toml` and everything else stays the same:
they are scored, ranked, and charted like any other column — only the C is
withheld.

What that flag actually does:

- **Site / report.** `aggregate.build_payloads` — the same last gate the malware
  scrub uses — calls `report_extras.redact_private_artifacts`, which moves the id
  out of every `SampleEntry.decompiled` and into `SampleEntry.private`. So
  `site/data/samples.json` ships no body for it, and the View page still lists the
  decompiler in its dropdown and prints its per-function scores, with a "private"
  notice where the code panel would be. Nothing else in the site changes.
- **HuggingFace dataset.** The publisher cannot ship a column's scores without also
  copying its `results/<dec>/**.c` tree, so the column is dropped outright via
  `publish/layout.EXCLUDED_DECOMPILERS`. Never run `publish_dataset.py
  --no-exclusions` against the live dataset repo.
- **CI.** `.github/workflows/pages.yml` re-reads `decompilers.toml` and refuses to
  deploy a `site/data/*.json` carrying a body for a private id — a fail-closed
  backstop for the gate above.

What it does **not** do: the results tree keeps the full code. That is deliberate
and required — `scripts/reeval_ged.py` and `scripts/reeval_bytematch.py` read the
on-disk `decompiled/<dec>_*.c` artifacts to produce the very scores we publish.
`/results*` is gitignored, so those artifacts never leave the machine; keep the
submission zip out of git too (`private/` is ignored for exactly this).

## 5. Limitations

- **byte_match abstains for ARM/PE** on hosts without the cross/MinGW
  toolchains (a non-scoring result, not a 0) — GED + type_match carry those
  slices, same as for every in-house backend.
- **type_match uses the caveated fallback.** The code-only parser recovers the
  signature as ABI-positioned arguments plus locals, then the legacy matcher
  uses stack/name evidence. Submissions carry no native occurrence mapping, so
  the site marks their Type percentage rather than treating it as like-for-like
  with the seven address-supported full-dataset backends.
- **Sample-set only.** The column renders only on the `sample-set` preset;
  on every other preset its near-zero coverage would be misleading (that is
  exactly what `sample_set_only` gates).
- **Phantom history / the 250 repair.** The originally published 2026-07
  sample-set included a few phantom rows (relabel-duplicate CRT/TLS-callback
  names with no DWARF anchor, unmeasurable for every backend). The manifest
  has since been repaired to 250 fully-resolvable functions
  (`scoring/datasets.py::_scoreable`), and export is strict precisely so a kit
  can never ship a target a contributor cannot legitimately hit. Kits exported
  from a pre-repair manifest need `--allow-unresolved` and will carry fewer
  functions — re-export from the repaired manifest instead. If a future manifest
  picks up dead slots again, repair it the same way (preserves every valid pick,
  refills only the freed slots from their own buckets):

  ```bash
  python scripts/export_sample_set.py results/full_run \
    --base results/full_run/sample_set_manifest.json --drop-unscoreable \
    -o /tmp/manifest_repaired.json     # inspect the diff, then install it
  ```
