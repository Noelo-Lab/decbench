# Benchmarking — environment, corpus, and large runs

Everything about *running* DecBench on this machine: what is installed where,
what the benchmark corpus contains, the resilient run drivers, and the
overlay → finalize flow that produces the published numbers. Metric internals
live in [metrics.md](metrics.md); backend internals and how to add a
decompiler in [decompilers.md](decompilers.md).

## Code entry points

`decbench/cli.py` registers the Click command tree. Command implementations live
in `decbench/commands/`, grouped by responsibility:

- `benchmark.py`: run, evaluate, evaluate-tree, and project initialization.
- `registry.py`: list metrics/decompilers and build backend images.
- `reporting.py`: show scoreboards, render reports, build sites, and capture snapshots.
- `datasets.py`: save, list, materialize, and download datasets.
- `evalkit.py`: export evaluation kits and ingest submissions.
- `analysis.py`: select subsets and find improvement cases.

Keep backend imports inside command callbacks so help and dataset downloads do
not initialize native tools. Register new top-level commands explicitly in
`cli.py`; group subcommands stay with their group's implementation.

`pipeline/executor.py` coordinates compile → select binaries → decompile →
evaluate → build the scoreboard. Binary selection applies the limit before a
sample drawn with seed 42, then retains matching C/C++ preprocessed sources.
The scoreboard and report data share the function universe assembled by
`scoring/function_data_builder.py`. The large-run drivers and canonical overlay
finalization path below remain separate from this in-process coordinator.

## Machine environment

- Use the `decbench` virtualenv at `/home/mahaloz/.virtualenvs/decbench`
  (Python 3.14; decbench installed editable). Activate with
  `source /home/mahaloz/.virtualenvs/decbench/bin/activate`. (The package
  itself supports >=3.10 per pyproject.toml; only the dewolf sidecar venv
  still runs 3.10.)
- Docker works here (no sudo needed); used for the RetDec/Reko/r2dec/dq/rev.ng images
  and the `decbench-compile` cross-compile image.
- `pygraphviz` builds against the system `libgraphviz-dev` (installed).
- The canonical `angr`/`ghidra`/`ida`/`binja` backends drive each tool's native
  API under `decbench/decompilers/raw/`.

### Decompiler backends available and working

Verified via the backend interfaces; `decbench list-decompilers`
shows live availability. The core benchmark set is **angr, ghidra, ida,
binja** (+ kuna in the full run); **r2dec** and **dewolf** are the newest
additions. (The former angr-variant backend that forced a non-default
structurer was fully retired 2026-07-23; see CHANGELOG.md.)

- **angr** — pip.
- **Ghidra 12.2, 12.1 and 12.0** — `/home/mahaloz/bin/ghidra_12.{2,1,0}`, via
  pyghidra; export `GHIDRA_INSTALL_DIR` for the unversioned default. 12.2 needs
  JDK 25: export `JAVA_HOME=/home/mahaloz/.local/opt/jdk-25` too. 12.2 also misses
  functions that are only reached indirectly in stripped ELFs
  ([ghidra#9998](https://github.com/NationalSecurityAgency/ghidra/issues/9998)),
  so it scores fewer functions than 12.1 did.
- **IDA Pro 9.5 idalib** — at `/home/mahaloz/ctf/tools/idapro_9.5`; the license must be
  accepted once in the GUI before headless runs work.
- **Binary Ninja 6.0 Headless** (core 6.0.10905) — install at
  `/home/mahaloz/ctf/tools/binja/binaryninja-headless`, with its own profile and
  license in `~/.binaryninja-headless`. Its core needs a newer glibc than this
  host has, so run the drivers with
  `/home/mahaloz/.virtualenvs/decbench-binja6/bin/python`, a wrapper that starts
  the `decbench` venv's Python under the loader shipped with that install. The
  regular venvs still import the older 5.3 at `.../binja/binaryninja`, which
  dewolf uses.
- **r2dec** — the real radare2 `pdd` plugin through the version-matched
  `decbench/r2dec:6.2.0-r2_6.2.6` image (r2dec 6.2.0 on radare2 6.2.6). The
  backend is unavailable until it is built.
- **dq** — radare2's `pdq` plugin, built by `decbench decompiler-build dq` as
  `decbench/dq:0.1.0-d3259b3-r2_7e24b61`. The [pinned dq revision](https://github.com/radareorg/dq/blob/d3259b3ca70f8b04bd97c4a5a4705b1cf2c8a8a8/doc/build.md)
  requires radare2 6.2.7 or later. Compare complete toolchains and record both
  revisions. Function discovery can differ from r2dec on radare2 6.2.6 before
  either plugin runs.
- **rev.ng** — a digest-pinned nightly, `decbench/revng:20261210-79e6304`,
  built by `decbench decompiler-build revng`. It is single-threaded and lifts a
  whole binary at once: expect minutes for a few hundred functions.
- **Zword 0.2.7** — the release binary at
  `/home/mahaloz/.local/opt/zword-0.2.7/zword`; export `ZWORD_BIN` with that path. Its
  store syncs every write to disk, so concurrent runs mostly wait for the disk and
  report inflated times: export `TMPDIR` to a folder in `/dev/shm`. The output is
  the same either way.
- **dewolf** — fkie-cad/dewolf, a Binary-Ninja research decompiler run OUT OF
  PROCESS in its own py3.10 venv at `/home/mahaloz/.virtualenvs/dewolf` with
  the repo at `/home/mahaloz/ctf/tools/dewolf`; see `raw/dewolf_raw.py` +
  `raw/dewolf_driver.py`, configured under `[dewolf.versions.default]`.
- **RetDec / Reko** — Dockerized (`docker/`); their images are built on this
  machine. The sample-set driver matches their address-named functions, plus
  Reko's entry-address-commented names, to DWARF entry addresses; neither
  reports line addresses. A RetDec retry for a missing target may use a fixed
  8 KiB window starting at its requested address; verify full DWARF-range
  coverage after the run, never supply the exact function end to RetDec. Reko
  may also retry a missing target from a fixed 8 KiB executable-code window;
  count only a non-empty function whose emitted assembly ends at the DWARF
  function boundary, and keep the targeted output as a supplemental artifact.
- **Glaurung** — native address-scoped CLI or the
  `decbench/glaurung:latest` image built by
  `decbench decompiler-build glaurung`. The image is a reproducible raw-only
  install and requires no API credentials. Its published results remain
  sample-set-only for now.
- **codex / claude-code / kimi-code** — LLM coding-agent backends,
  sample-set-only; see [decompilers.md](decompilers.md). Codex requires the
  `OPENAI_API_KEY` from the launch shell and an isolated API-key login; retain
  historical Claude Code results and add only validated missing-function
  retries. Kimi Code still needs its own login.

### Six Ghidra versions (multi-version / historical benchmarking)

`~/.config/decbench/decompilers.toml` configures `ghidra@12.2`,
`ghidra@12.1`, `ghidra@12.0` (in `/home/mahaloz/bin/ghidra_12.{2,1,0}`), plus the
historical `ghidra@11.4` (11.4.3), `ghidra@11.0` (11.0.3), and `ghidra@10.4` (unzipped under
`/home/mahaloz/bin/ghidra_*_PUBLIC`). Run them as distinct specs
(`-d ghidra@11.0 ...`).

- They **MUST run in separate processes** — pyghidra binds a single JVM to one
  install per process, so `ghidra@12.0` and `ghidra@12.1` cannot both run in
  one process. The run drivers already isolate them (`decompile_one.py`
  subprocess per task); `scripts/run_small.py` validates this end-to-end.
- Launch dispatch is version-aware (`raw/ghidra_raw.py`): pip `pyghidra`
  (>=12.0), the install's OWN bundled PyGhidra (11.2–11.x), or the predecessor
  `pyhidra` (<11.2). Each version's JDK comes from a per-version `java_home`
  in the config (<=11.1 → JDK 17, 11.2–12.1 → JDK 21, >=12.2 → JDK 25).
- `scripts/ingest_history.py <versioned-run> <target-tree>` merges a versioned
  run into a tree's history points (stored in `function_results.json` —
  unshipped since the Historical view was removed 2026-07-22).

### Rust Joern (GED's CFG parser)

[Rust Joern](https://github.com/Noelo-Lab/rust-joern) is an in-process Rust
port of the Joern C/C++ CFG front end and the only parser `decbench/utils/cfg.py`
uses for GED. It targets CFG parity with Joern 4.0.150 / PyJoern 4.0.150.4, which
its own audit verified on preprocessed sources and IDA/Kuna output. It is not on
PyPI and needs Rust 1.90+:

```bash
git clone https://github.com/Noelo-Lab/rust-joern ~/github/rust-joern
cd ~/github/rust-joern && cargo build --release
pip install -e ~/github/rust-joern   # finds target/release/librust_joern.so
```

On this machine it is installed editable from `~/github/rust-joern`. A
non-editable install does not carry the native library; point
`RUST_JOERN_LIBRARY` at a built `librust_joern.so` instead. DecBench calls
`rust_joern.parse_source(path, no_ddg=True, strict=True, preprocessed=True)`:
a file with parser error diagnostics fails as a whole instead of yielding
partially recovered graphs. Use a rust-joern build that includes
Noelo-Lab/rust-joern#1, which fixed recovery on Binary Ninja, r2dec and angr
output; earlier builds silently dropped functions. Parsing runs in-process (no
JVM): a from-scratch `reeval_ged.py` refresh of all 7,293 slices with 24
workers takes about 24 minutes here (5m07s parsing 5,401 sources, 6m30s
assembling the per-project caches in the single-threaded parent, 11m55s
scoring), and reruns are byte-identical.

## The benchmark corpus

Targets are project TOMLs under `projects/`; a "full run" spans all of
`projects/{sailr,cps,malware,cpp}/*.toml` (both drivers gather them via
`gather_tomls()`; `cps/disabled/` and `cpp/disabled/` excluded). Everything
except `projects/cpp/` is C — and **every C++ target ships disabled**, so a
default full run is C-only.

- **sailr** — 26 sailr-eval Debian packages in `projects/sailr/*.toml`, each
  built at O0 / O2 / O2-noinline, labeled by kind + domain. Compiles on the
  host (x86).
- **cps** — 9 active CPS/drone/RTOS firmware targets in `projects/cps/*.toml`,
  each CROSS-COMPILED for specific embedded hardware (Cortex-M/-A):
  libopencm3, FreeRTOS, ChibiOS, NuttX, RIOT-OS, Betaflight, Cleanflight,
  Crazyflie, U-Boot. They set `c_compiler=arm-none-eabi-gcc` (bare metal) or
  `arm-linux-gnueabihf-gcc` (embedded Linux) and `target_arch="arm"` so only
  the hardware binaries are collected (not incidental x86 host tools). The
  Docker image ships both cross toolchains + their build deps; verify a build
  with `scripts/cps_compile_smoke.py` inside the image. angr/Ghidra decompile
  ARM; byte_match abstains for ARM on hosts without the arm-none-eabi
  toolchain — GED/type_match carry these targets. The two C++ autopilots
  (ArduPilot, PX4) are still DISABLED in `projects/cps/disabled/`; their
  recipes are verified-working and re-enable by moving the TOML back up to
  `projects/cps/`, but neither has been run through the C++ path below.
- **malware** — REAL MALWARE targets in `projects/malware/*.toml` (C, from
  theZoo): mirai (ELF/gcc), mydoom, x0r-usb, minipig, dexter (PE/MinGW).
  (mirai-win was removed 2026-07-23: theZoo's "Win32.Mirai" is actually
  Linux/ELF sources — it duplicated mirai and implied Windows coverage it
  didn't provide.) These are **COMPILED, NEVER EXECUTED, and ONLY inside the
  container**: each sets `is_malware=true` and `compile_project` REFUSES to
  build them on a bare host (needs `/.dockerenv` or
  `DECBENCH_ALLOW_MALWARE=1`). `download_cmd` fetches+extracts (password
  'infected') just the one theZoo zip; `make_cmd` is a DIRECT gcc/mingw
  compile (not the malware's Makefile). PE binaries are collected like ELF
  (`compilers/gcc.py` PE detection). All three metrics work on PE via
  `utils/binfmt.py` (byte_match needs the MinGW toolchain, else it abstains).
  See `projects/malware/README.md` (DO NOT EXECUTE). Binaries never leave
  `results/`.
- **cpp** — the C++ targets. **Experimental, and disabled by default**: the
  only target, **leveldb** (Google's embedded key-value store, CMake, x86 host
  build), sits in `projects/cpp/disabled/` and so matches no
  `projects/cpp/*.toml` glob. The support code is always active; only the
  target list is gated. See `projects/cpp/disabled/README.md` to enable one,
  and read [C++ targets](#c-targets) before using any C++ number.

### Corpus architecture (retargeting on a non-x86 host)

`compilation.c_compiler` is `gcc` in all 26 sailr TOMLs (and the one Linux
malware target), so those are built for whatever the **host** is; `target_arch`
only filters which built ELFs are collected, it does not select a compiler. Two env vars retarget
them without editing every TOML (`pipeline/compile.py:corpus_target`). Unset,
each project compiles exactly as its TOML declares:

```bash
export DECBENCH_CC=x86_64-linux-gnu-gcc     # overrides compilation.c_compiler
export DECBENCH_TARGET_ARCH=x86-64          # overrides compilation.target_arch
export QEMU_LD_PREFIX=/usr/x86_64-linux-gnu # see below
```

`DECBENCH_TARGET_ARCH` is matched against the short machine names
`GCCCompiler._binary_machine` reports — `x86-64`, `x86`, `aarch64`, `arm`,
`riscv`, `mips`, `ppc`, `ppc64` — not a GNU triplet. A value that matches
nothing collects nothing. Set both vars together: the sailr TOMLs leave
`target_arch` unset, so `DECBENCH_CC` alone retargets the compiler with the
collection filter off, and the host-arch helper tools an autotools build emits
(`CC_FOR_BUILD`) are collected next to the retargeted binaries.

A project that names its own cross-compiler is left alone by both vars, so the
CPS (`arm-none-eabi-gcc`, `arm-linux-gnueabihf-gcc`) and MinGW malware
(`i686-w64-mingw32-gcc`) targets still build and still keep their own
`target_arch` filter during a full run. `mirai` declares plain `gcc`, so it is
retargeted like sailr.

`DECBENCH_CC` reaches `pre_make_cmds` and `make_cmd` alike, so `./configure` and
`make` agree without per-project changes. It resolves the **C** compiler only:
`cpp_compiler` is untouched, so the (disabled) C++ targets are not retargeted.

The full-run recipe below forwards both vars into the compile container
(`-e DECBENCH_CC -e DECBENCH_TARGET_ARCH`, a no-op while they are unset). Keep
them there: without them the targets built inside (`mirai` uses `$CC`) come out
native while the host-built ones do not, leaving one tree with two
architectures. The image must then provide `$DECBENCH_CC`, or `mirai` fails to
build — visibly, in `compile_report.json` — rather than silently switching arch.

**`QEMU_LD_PREFIX` is not optional on an emulated target.** With only `CC` set,
autoconf decides it is not cross compiling and runs its `AC_TRY_RUN` probes,
which are foreign binaries; qemu then looks for the loader in the wrong place,
every run-test fails, and configure silently guesses.

**The architecture is recorded, not inferred.** `BinaryGroup.arch` carries the
detected machine of each benchmarked binary and `scoring/datasets.py:_is_arm`
prefers it; labels remain the fallback, so datasets built before the field
existed keep their membership. The label heuristic alone only recognised
TOML-declared cross-builds, so a corpus built natively on a non-x86 host was
filed as the x86 baseline.

**Mind the sysroot.** A cross toolchain typically ships glibc only, so
dependency-heavy targets (`-lz`, `-lselinux`, …) will not link. A `./configure`
that dies or hangs that way is now logged rather than swallowed, and a `make`
that times out is recorded as a failed result, but compare per-project binary
counts against a known-good run before trusting a scoreboard.

### C++ targets

C++ works end-to-end as of `projects/cpp/disabled/leveldb.toml` (experimental,
and disabled by default — see `projects/cpp/disabled/README.md`); the mechanics live in
[metrics.md](metrics.md#preprocessed-iii-files-are-required--source-cfgs-come-exclusively-from-them).
Three things are worth knowing before reading a C++ number:

- **No demangler is involved anywhere.** DWARF `DW_AT_name` for
  `leveldb::DBImpl::Get` is `"Get"`, and Joern's C++ frontend keys on the short
  name too, so both sides of the match already speak unqualified names. Mangled
  `_ZN...` never appears.
- **Same-name collisions make a C++ target's absolute GED incomparable to a C
  project's.** Because matching is by unqualified name, leveldb's 7-8
  same-named methods per name (`Next`, `Seek`, `SeekToFirst`, `Name` — one per
  iterator class) all collapse onto whichever body won the per-name reduction.
  Rank C++ targets against each other; do not read leveldb's GED next to
  grep's. Qualified-name keying is the fix and is not implemented.
- **Not publishable to the dataset yet.** Four files still glob only `*.i` —
  `publish/cfg_export.py`, `publish/layout.py`, `dataset.py`, and
  `scripts/compute_dataset_info.py` — so a C++ project's source CFGs never make
  it into the exported tree. Every *evaluation* collection site now globs both
  extensions via `utils/langs.py preprocessed_by_stem`;
  `tests/test_cpp_support.py` pins that list, so adding a fifth `*.i`-only glob
  fails the suite.

CMake-based C++ TOMLs have two traps worth copying from leveldb's: leave
`CMAKE_BUILD_TYPE` **empty** (a named type appends its own `-O` flag AFTER
`CMAKE_CXX_FLAGS` and silently overrides the level being measured), and set
`BUILD_SHARED_LIBS=ON` (a static `.a` is not a linked binary, so the collector
skips it and the library under test never gets decompiled).

### Optimization levels

`OptimizationLevel` (`decbench/models/project.py`) maps each level to GCC
flags via `opt_gcc_flags()` — use that, never `f"-{opt}"`. Levels:
`O0`/`O1`/`O2`/`O3`/`Os`/`Oz` plus **`O2-noinline`** (= `-O2 -fno-inline`), an
optimized build with inlining (an outlier optimization that destroys function
boundaries) specifically disabled. Plain `O2` is now a *genuine* O2:
`-fno-inline` was removed from the default `base_flags`, so inlining is
controlled solely by the level. `opt_level_labels` adds a `noinline` label for
the noinline variants.

### Project TOML gotchas

- Local (`remote_type = "local"`) projects build **in-place**; use
  `pre_make_cmds = ["make clean"]` and avoid compiling multiple opt levels in
  parallel for the same local project (`-j 1`), or stale/raced artifacts
  result.
- Project source URLs: prefer release tarballs over git+bootstrap;
  `ftp.gnu.org` is flaky here, so GNU packages use the
  `mirrors.kernel.org/gnu/` mirror. Makefiles that hardcode CFLAGS need
  `make_cmd = 'make CFLAGS="$CFLAGS" CC="$CC"'`.
- `tests/example_project/`'s Makefile uses `CFLAGS ?=` so the pipeline's env
  CFLAGS — which carry the opt level — take effect; new local projects should
  do the same.
- Projects support `labels` and `binary_labels` TOML fields — they feed label
  derivation (`scoring/labels.py`; see docs/site.md) and the site's category
  tables.

## CLI runs, caching, and reusable datasets

```bash
decbench run project.toml -O O0 -O O2 -O O2-noinline -d angr -d ghidra  # full pipeline
decbench run project.toml -d ghidra@12.0 -d ghidra@12.1  # multiple versions
decbench list-decompilers           # show available decompilers
decbench list-metrics               # show available metrics
decbench evaluate binary.elf        # evaluate single binary
decbench report scoreboard.toml     # HTML report (interactive if
                                    # function_results.json sits next to it)
```

- **Caching is automatic** (content-addressed, `decbench/caching.py`);
  `DECBENCH_NO_CACHE=1` disables it, `DECBENCH_CACHE_DIR` moves the root.
  Details + the `cache_version` rule: [metrics.md](metrics.md#metric-caching).
- **Binary datasets** (`decbench/dataset.py`): content-addresses compiled
  binaries + `.i` sources into a reusable store so a benchmark re-runs
  **without recompiling** (`decbench dataset save/list/materialize`) —
  `decbench dataset save results/sailr_full sailr`, then
  `decbench dataset materialize sailr results/reuse` and
  `decbench run --skip-compile`.
- **Large-function subsets** (`decbench/scoring/subset.py`): find the
  upper tail of the size bell curve (`mean + k·std` or a percentile) and emit
  a manifest to evaluate/report on just the hard, large functions — no binary
  copying: `decbench subset results/sailr_full/function_results.json`.

## Large runs: the `scripts/` drivers

Prefer the resilient drivers in `scripts/` over a single `decbench run` — they
use the `spawn` multiprocessing context (the default `fork` DEADLOCKS when
workers are forked after angr's threads start) and checkpoint per project so a
multi-hour run survives crashes:

```bash
GHIDRA_INSTALL_DIR=/home/mahaloz/bin/ghidra_12.1 \
  python scripts/compile_all.py results/sailr_full 16   # compile all (16 workers)
DECBENCH_WORKERS=40 GHIDRA_INSTALL_DIR=/home/mahaloz/bin/ghidra_12.1 \
  python scripts/run_benchmark.py results/sailr_full     # decompile+evaluate+report
```

`run_benchmark.py` knobs (env):

- `DECBENCH_DECOMPILERS` (default `angr,ghidra`)
- `DECBENCH_DECOMPILE_TIMEOUT` (s, default 3600 for every backend)
- `DECBENCH_GED_MAX_NODES` (200; read in `metrics/ged.py`, takes effect during
  runs)
- `DECBENCH_OPT_LEVELS` (comma list, e.g. `"O0"` to narrow the run)
- `DECBENCH_METRICS` (comma list, e.g. `"ged"` for a GED-only run)
- `DECBENCH_DWARF_ABSTRACT_ORIGIN` (default off; set to exactly `1` — `0`,
  `true` and any other value are off) — follow `DW_AT_abstract_origin` when
  discovering functions in a **C** compilation unit.

### `DECBENCH_DWARF_ABSTRACT_ORIGIN` — recovering inlined-and-out-of-line C bodies

gcc and clang split a C function that is both inlined at some call site and still
emitted out-of-line into two DIEs: an abstract instance root (`DW_AT_name` +
`DW_AT_inline`, no `low_pc`) and a concrete out-of-line instance (`DW_AT_low_pc`,
no name, only `DW_AT_abstract_origin`). The function-discovery walk wants a
`low_pc` and then a name, so neither half qualifies and the real body is invisible
to the decompile target set, to `_relabel_to_dwarf`'s address->name map (the body
stays `sub_XXXX` and is dropped as unresolved), and to `evaluate_project`'s
`source_function_owners`. Setting the knob takes the `DW_AT_abstract_origin` hop
in C units and recovers those bodies. C++ units already take the hop
unconditionally (`DW_AT_specification` chasing is what makes C++ functions visible
at all), so the knob does not change any C++ result.

Measured over the public corpus (`projects/{sailr,cps,malware}`, 40 projects, 288
binaries) at `-O2`, DWARF-resolved source-function owners go 26,346 -> 29,956
(+13.7%; +19.0% on the sailr corpus alone), recovering bodies such as zlib's
`gz_read` and `inflateReset`, bzip2's `BZ2_bzWriteOpen`, grep's `treenext` and
tar's `chdir_do`. At `-O0` the sailr and malware corpora are unchanged; three
`always_inline`-heavy firmware targets move by 12 owners in total. `O2-noinline`
still gains 4.8% — it is **not** a null control, because `-fno-inline` suppresses
neither `always_inline` nor the abstract-instance shape emitted for header-defined
statics.

**It is off by default because turning it on moves published numbers.** With it
unset, the walk returns exactly what it returned before the knob existed, so every
existing result tree stays bit-identical. Turn it on and the scored function set
grows, so a tree built with it on is not comparable to one built with it off —
treat it like any other change that moves scores (snapshot first, see
`docs/site.md`). The knob is read process-wide by the run driver, `pipeline`
evaluation, `scripts/reeval_ged.py`, the source-CFG export and the eval kit, so
those all agree on one function set; it deliberately does **not** reach
`metrics/type_match.py` (see `docs/metrics.md`).

### Per-binary resource budgets

Every `(binary, decompiler)` run gets the same hard **3600-second** wall-clock
budget, matching the budget required by angr on the largest source-function
sets. `DECBENCH_DECOMPILE_TIMEOUT` changes the shared budget, and a deliberate
backend-specific experiment can override it with
`DECBENCH_<DECOMPILER>_TIMEOUT` (hyphens become underscores, so Claude Code is
`DECBENCH_CLAUDE_CODE_TIMEOUT`). New and versioned backends inherit the shared
default automatically.

Each canonical full-run task also has a hard **16 GiB memory ceiling** with swap
disabled. The driver launches `decompile_one.py` in a transient user systemd
scope so the ceiling includes the worker and native descendants, even when a
tool starts a new session. Container backends additionally receive their own
16 GiB Docker `--memory` / `--memory-swap` ceiling because daemon-owned
containers live outside the worker's scope; this is a separate container limit,
not one aggregate cgroup with its small Python client. LLM Docker invocations
divide that container allowance across their configured function concurrency.
Containers carry unique run/scope labels so timeout cleanup removes the exact
daemon-owned containers too. The driver fails closed during startup unless
cgroup v2 and `systemd-run --user` can enforce the native-process policy. A
cgroup memory kill is recorded separately from a timeout and partial
per-function checkpoints are still recovered.

The shared function-analysis budget is **600 seconds** where a backend exposes a
per-function watchdog: Ghidra, Kuna, Glaurung, Zword, and the coding-agent backends.
angr, IDA, Binary Ninja, dewolf, and whole-binary tools have no safely killable
per-function API, so their 3600-second outer binary scope remains the hard bound.
`DECBENCH_KUNA_MAX_FN_SECONDS`, `DECBENCH_GLAURUNG_TIMEOUT_MS`, and
`DECBENCH_LLM_TIMEOUT` remain explicit experimental overrides.

The ceiling is per concurrent binary, not machine-wide: `DECBENCH_WORKERS=40`
can still admit up to 40 limited workers, so size the worker pool for host RAM.
The cgroup process-tree guarantee applies to the canonical full-run driver and
`scripts/run_small.py`. Low-level in-process calls such as `decbench run` do not
create a cgroup; Docker-backed calls still receive their container limit.

Resume MERGES per project AND per decompiler:
`DECBENCH_DECOMPILERS=r2dec python scripts/run_benchmark.py results/full_run`
ADDS r2dec (or dewolf) to every project's checkpoint without re-running the
others, then regenerates `function_results.json` with the new column. Restart
resumes from per-project checkpoints; `... results/sailr_full -- grep` limits
to named projects. Single project: `scripts/decompile_one.py`.

Multi-version Ghidra example (GED-only over O0, five versions):

```bash
DECBENCH_DECOMPILERS=ghidra@12.1,ghidra@12.0,ghidra@11.4,ghidra@11.0,ghidra@10.4 \
DECBENCH_OPT_LEVELS=O0 DECBENCH_METRICS=ged \
python scripts/run_benchmark.py results/ghidra_history -- <sailr stems>
# then fold into a tree's history points:
python scripts/ingest_history.py results/ghidra_history results/full_run
```

Quick end-to-end smoke (raw backends + 2 Ghidra versions + caching + report):

```bash
DECBENCH_SMALL_DECOMPILERS="angr,ida,ghidra@12.0,ghidra@12.1" python scripts/run_small.py
```

### Why the run driver isn't just `decbench run`

Key scaling facts: angr's decompiler is ~15-20 s/function (Ghidra
~0.5 s/func) and decbench decompiles *all* `.text` functions, ~99% of which
are bundled gnulib in some binaries. So the driver (a) filters decompilation
to the project's own source functions via DWARF `decl_file`
(`project_source_functions`), (b) imposes a hard per-binary timeout via
killable subprocess, (c) recovers partial results on timeout
(`decompile_binary(progress_path=...)` pickles as functions finish), and
(d) runs directed graph isomorphism for every CFG pair, then caps VJ-GED to
non-isomorphic CFGs ≤ `DECBENCH_GED_MAX_NODES` nodes. VJ-GED uses a compiled
linear-assignment solver with the same cost model as cfgutils' pure-Python
Munkres implementation. A few still-larger optimized CFGs otherwise dominate.
These make angr tractable and bound the run; default in-process `decbench run`
does none of them.

`scripts/reeval_ged.py` requires `DECBENCH_GED_BASELINE` to name a frozen
published FunctionData JSON and `DECBENCH_GED_HISTORICAL_SLICES` to name the
matching frozen `ged_new.slices.json`. The score aggregate cannot distinguish
overlay values from inline values, so it is not a substitute for the sidecar.
The driver validates both files before writing, records their
paths and hashes in the audit, and binds each checkpoint to its historical
source basis plus a digest of that slice's frozen scores. Legacy overlays span
both sides of the decompiled-C sanitizer change, so the driver parses both raw
and sanitized candidate text and uses published candidate coverage, the old
60-node fallback identity, and the exact pre-cutoff VJ-GED identity to recover
the parse mode for each slice. Conflicting evidence aborts the refresh;
indistinguishable modes remain explicit and are replayed both ways by the
historical-isomorphism audit.
The promotion projection always includes `CANONICAL_DECOMPILERS` (every
published column, external and versioned ones like `codex@gpt-6-astra` included —
an id missing there loses its GED on a scoped run) plus any IDs explicitly named
by `DECBENCH_REEVAL_DECOMPILERS`; its exact slice
set is written to `ged_new.slices.json` and hash-bound into the audit.
After a complete refresh, `scripts/audit_historical_ged_iso.py <tree>
[workers]` classifies historical isomorphism for every pair reconstructed as
crossing the old 60-node cutoff. Every pair is reparsed with the historical
generated-C preprocessing behavior and passed to directed role-aware NetworkX
isomorphism, including pairs whose unequal node or edge counts let NetworkX
reject them immediately. Each record also compares its reconstructed size
fallback with the frozen published score. A missing replayed graph or fallback
mismatch aborts the exact audit instead of fabricating evidence or claiming
that today's parser reproduced the historical graph sizes.
Legacy-overlay candidates use the evidence-reconciled
raw/sanitized mode stored in the score checkpoint. If the frozen outputs cannot
distinguish the two modes, both graphs must give the same directed role-aware
isomorphism result. Newer, inline-only candidates retain the sanitizer used by
their original evaluation. The pass is resumable under
`reeval_ged_historical_iso/`, verifies the score overlay and audit projection
before promotion, and enriches only `ged_large_graph_audit.json`.

Other driver facts:

- Any new parallel driver must set `spawn`/`forkserver`, never `fork`: the
  main process imports angr (which starts threads), and forking workers
  afterward deadlocks them on a mutex held at fork time (symptom: workers
  wedged in `futex_wait`, downloads done but never extracted). Also avoid 70+
  simultaneous autotools builds — the `configure` storm contends badly; ~16
  workers is plenty.
- `scripts/decompile_one.py` must `import decbench.decompilers` (the whole
  package) to register native, dockerized, agent, and external backends.
- angr vendors ailment as `angr.ailment`; the standalone `ailment` package is
  a different module — `isinstance` checks against the wrong one silently fail.
- The in-process pipeline (`pipeline/decompile.py`) also runs each decompile
  task in a fresh process via `max_tasks_per_child=1`, so JVM/idalib state
  never leaks between tasks.

## The FULL run

A **full run = EVERY project AND EVERY supported decompiler**: all of
`projects/{sailr,cps,malware}/*.toml` decompiled by all backends available on
this machine — angr, ghidra, ida, binja, kuna, r2dec, dewolf, revng, zword, and
dq (plus available sample-set-only backends on their frozen slice). If a new project or decompiler is
added, "full run" includes it too; scope down only for a deliberate partial
pass. (sailr x86 + cps ARM + malware ARM/PE.)

sailr compiles on the host; cps/malware need the cross/mingw toolchains so
they compile INSIDE the slim `decbench-compile` image
(`docker/compile.Dockerfile` — ARM + mingw + decbench's light compile deps;
the host has no cross/mingw gcc). Decompilation runs on the HOST for all of
them (the raw backends + executor discover ELF *and* PE; PE malware decompiles
via ghidra/ida/binja/angr). Steps:

```bash
# 1) host-compile sailr:
python scripts/compile_all.py results/full_run 20
# 2) one-time image build:
docker build -f docker/compile.Dockerfile -t decbench-compile .
# 3) docker-compile cps+malware INTO the same tree (run as host user;
#    /.dockerenv satisfies the is_malware guard):
docker run --rm -v "$PWD":/workspace -w /workspace -e PYTHONPATH=/workspace \
  -e HOME=/tmp -e DECBENCH_CC -e DECBENCH_TARGET_ARCH \
  --user "$(id -u):$(id -g)" decbench-compile \
  python3 scripts/compile_all.py results/full_run 8 <cps+malware stems...>
# 4) one decompile+evaluate+report pass over everything (resumes per-project):
DECBENCH_WORKERS=40 \
  DECBENCH_DECOMPILERS=angr,ghidra,ida,kuna,r2dec,dewolf,revng,zword,dq \
  GHIDRA_INSTALL_DIR=/home/mahaloz/bin/ghidra_12.2 \
  JAVA_HOME=/home/mahaloz/.local/opt/jdk-25 \
  python scripts/run_benchmark.py results/full_run
# 5) add Binary Ninja 6 with its own Python (see the backend list above):
DECBENCH_WORKERS=20 DECBENCH_BINJA_WORKER_THREADS=4 DECBENCH_DECOMPILERS=binja \
  /home/mahaloz/.virtualenvs/decbench-binja6/bin/python \
  scripts/run_benchmark.py results/full_run
```

Notes:

- Step 4 hands every decompiler a stripped copy of each binary
  (`<opt>/<project>/stripped/`). `binfmt.strip_copy` tries the target's prefixed
  binutils (`arm-none-eabi-strip`, `i686-w64-mingw32-strip`, ...), then the
  host `strip`, then `llvm-strip`/`llvm-objcopy` (versioned installs count). It
  keeps the first copy with no symbol table or debug section left and raises if
  none is clean. A host `strip` without binutils-multiarch cannot read ARM ELF,
  so such a host needs one of the other tools.
- dewolf is slow + BN-based; for it, prefer several concurrent instances on
  disjoint project groups + `DECBENCH_DEWOLF_SHARDS` to saturate cores — see
  the dewolf backend notes. r2dec runs via its Docker image. Resume is
  per-project AND per-decompiler, so a full run can be assembled
  decompiler-by-decompiler.
- byte_match ABSTAINS (no result, not 0) for ARM/PE on the host (no
  cross/mingw recompiler) — GED + type_match carry cps/malware. The summary
  column is Union (perfect on ≥1 measurable metric, over functions with ≥1
  measurable metric), so abstained byte_match isn't a failure and ARM/PE still
  count via GED/types.
- Glaurung, RetDec, Reko, and the LLM backends run in separate
  sample-set-gated invocations — see [decompilers.md](decompilers.md).

## Overlays, finalize, and rebuilds — where the published numbers come from

**The published metric numbers are the reeval OVERLAYS, not the checkpoint
inline values — and `function_results.json` is only ever written through
`decbench/results_store.py`.**

`results/<tree>/{ged,type_match,byte_match}_new.json` (from
`scripts/reeval_{ged,typematch}.py` / `reeval_bytematch.py`) carry the
corrected values (sanitized decompiled parses, DWARF-owned per-TU source
matching, non-finite dropped, compilability fixup). Older checkpoints may also
hold original inline values; decompile-only checkpoints rely entirely on these
overlays, including for the scoreboard's metric list.

The type_match refresh additionally rebinds every checkpoint's binary path to
the selected results tree, validates decompiler occurrence addresses against
that compiled binary, and passes the tree's preprocessed translation units to
the source-side address extractor:

```bash
python scripts/reeval_typematch.py results/full_run --emit
```

A project-scoped invocation merges its rows into an existing
`type_match_new.json`; it does not replace other projects. Old checkpoints that
predate `VariableInfo.line_numbers` / `.addresses` cannot manufacture native
provenance during reevaluation. Re-run the affected decompiler first when its
producer data is missing or wrong.

`reeval_ged.py` signs each per-slice checkpoint with the GED cache version,
node limit, audit schema, historical source basis, and frozen-score evidence
digest, so a metric, provenance, or baseline change invalidates the old
reevaluation instead of silently reusing it. A semantic refresh promotes
`ged_new.json` only after every current artifact slice has a matching
checkpoint. Its source CFG caches are keyed by optimization level and by the
content of the stripped `.i` input; O0 source CFGs must never be reused for O2
or O2-noinline merely because the project is the same. Neither key names the
parser, so a parser change must bump both `CHECKPOINT_SCHEMA_VERSION` and
`SOURCE_CACHE_SCHEMA_VERSION` (the Rust Joern switch moved them to 8 and 2;
caches live under `ged_src/v<N>/`). A change to how `decbench/utils/cfg.py`
rewrites source text must bump `SOURCE_CACHE_SCHEMA_VERSION` as well as GED's
`cache_version`, or cached source CFGs are compared with decompiled CFGs built
under the new rules (it is 3 since constant-true loops are rewritten). It also writes
`ged_large_graph_audit.json`, containing separate per-decompiler censuses for
the CFG inputs seen by the historical 60-node evaluator and the corrected
same-optimization/macro-expanded inputs, graph sizes and methods, and old/new
score changes against the required frozen `DECBENCH_GED_BASELINE`.

The canonical rebuild is `scripts/finalize_results.py <tree>` (also what
`run_benchmark.py`'s finalize calls): ALL checkpoints (never scoped — a
`-- project` resume finalizes the whole tree and writes a full
`scoreboard.toml`, so the old "additive resume leaves a SCOPED scoreboard"
gotcha is fixed), overlays applied SLICE-scoped (a (opt×proj×bin×dec) slice
with no overlay entries keeps its inline values; `ged_new.slices.json` marks
evaluated-but-empty GED slices so they clear instead — the 2026-07-22
kuna@betaflight wipe class), sample-set pinned to `sample_set_manifest.json`,
and a COVERAGE GUARD that refuses any unexplained shrink of published
coverage (`--allow-drops` / `DECBENCH_ALLOW_DROPS=1` overrides;
`--exclude-project`/`--exclude-decompiler` whitelist intended removals).
`--audit` scans checkpoints/artifacts/overlays/published for silent gaps.
After adding a decompiler, refresh the overlays and re-finalize before
publishing.
A scoped `reeval_bytematch.py` pass retains unselected columns from the existing
overlay. If a prior partial pass already removed them, set
`DECBENCH_REEVAL_BASELINE` to a saved full `byte_match_new.json` while rerunning.

**A reeval can only fix what the checkpoint recorded.** `reeval_typematch.py`
recomputes the METRIC from `FunctionDecompilation.variables`, line mappings,
and native occurrence addresses; it cannot repair a backend that stored the
wrong thing. The live case: PR #60 fix 3 corrected IDA's
`arg_index` from Hex-Rays allocation order to `cfunc.argidx`, but every
`checkpoints/*.pkl` in `results/full_run` was written BEFORE that fix and still
carries the scrambled indices, so re-scoring from checkpoints reproduces the old
IDA numbers exactly. **The published IDA type_match column can only be corrected
by re-running IDA** (`run_benchmark.py ... --decompilers ida`, then refresh the
overlays and finalize). The same reasoning applies to any future backend-side
fix: ask whether the change is in the metric (reeval is enough) or in what the
decompiler recorded (re-run required).

```bash
# Recompute ONLY byte_match over an existing tree WITHOUT re-decompiling
# (uses stored decompiled/*.c + compiled binaries); parallel, resumable.
# Used to refresh after a byte_match metric change:
python scripts/reeval_bytematch.py results/sailr_full 40   # -> byte_match_new.json
python scripts/rebuild_function_data.py results/sailr_full # -> function_results.json +
#   scoreboard.toml (merges the new byte_match, rebuilds view samples + compile
#   rates + sample sources, recomputes the scoreboard)

# CANONICAL rebuild of the derived files from ALL checkpoints + overlays
# (guarded). --audit scans for silent coverage gaps:
python scripts/finalize_results.py results/full_run [--audit|--render]
#   [--exclude-project N] [--exclude-decompiler N] [--allow-drops]

# Info writers — re-run after ANY function_results rebuild (the rebuild does
# NOT repopulate them):
python scripts/compute_dataset_info.py results/sailr_full  # FunctionData.dataset_info (sole
#   writer: About-page corpus LOC + Joern parse-health stats)
python scripts/compute_cost_info.py results/full_run llm_traces  # FunctionData.cost_info (sole
#   writer: the data page's cost section FACTS — batch decompile times from decompiled/*.toml
#   headers + LLM per-fn times/tokens via scoring/cost.py, structured fields preferred
#   when at least as many calls are covered). Prices are NOT stored: content/pricing.toml
#   is applied at render time, so a price fix needs only a re-render.

# Re-render: decbench report results/sailr_full/scoreboard.toml
```

Notes:

- The on-disk results tree may be a PARTIAL snapshot (some projects have no
  decompiled .c); rebuild DROPS byte_match for functions whose artifact is
  gone so the column is uniformly the new metric (per-metric denominators
  already differ).
- Sample source extraction needs `.c`/`.i` next to the binary. Compile now
  `rglob`s `.c` sources; older trees' samples used the preprocessed `.i`
  fallback (`SampleEntry.source_status` `"preprocessed"`). A rebuild via
  `scripts/rebuild_function_data.py` re-extracts sample sources.

## Finding improvement targets

Functions where a BASE decompiler beats a TARGET on a metric (respects each
metric's direction; `--perfect-only` = base is a perfect match, e.g. GED 0).
Reads a results tree's `function_results.json` and resolves each case to its
binary path + function symbol/address on disk:

```bash
decbench improvements results/full_run -b angr -t kuna -m ged --perfect-only
```
