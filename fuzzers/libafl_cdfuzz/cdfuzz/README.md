# libafl_cdfuzz: CDFuzz on libafl_vanilla

CDFuzz (ICSE'25, arXiv 2409.14541) ported onto `libafl_vanilla`, the same
fuzzer every other LibAFL arm here is built on. The port is meant to be
checkable: CDFuzz's own code is compiled from the authors' repositories at
pinned commits, not rewritten, and everything written for the port is glue
whose job is stated next to it.

## Sources (pinned, checked by sha256 at build time)

| What | Repository @ commit | File |
|---|---|---|
| Fuzzing stages | github.com/GhabiX/CDFuzz @ `cd97b5b1` | `CDFuzz/afl-fuzz.c` (sha256 `03e47345…`), `config.h types.h debug.h alloc-inl.h dict_enhance.h` |
| Dictionary analysis | github.com/SophrosyneX/Fuzzing-empirical-study @ `0e76a18d` | `CDFuzz/llvm_mode/afl-llvm-dict-analysis.cpp` (sha256 `5402cb7d…`) |

GhabiX/CDFuzz is the repository the paper links. Its `llvm_mode/` does not
hold the analysis pass, only an older `llvm_mode.bkp`. The authors' pass is
in SophrosyneX/Fuzzing-empirical-study, and that repository's `afl-fuzz.c`
is byte-identical to GhabiX's.

## Files

| File | Kind | Role |
|---|---|---|
| `afl-llvm-dict-analysis.cpp` | **upstream, unmodified** | finds icmp / strcmp-like / switch constants and the edges around them; prints CDFuzz's dictionary lines |
| `afl-llvm-dict-analysis.h` | stand-in header | same declarations as upstream's header, without the legacy-PM includes LLVM 17 lacks, so the .cpp compiles as is |
| `cdfuzz-pass.cc` | glue (LLVM pass) | numbers basic blocks, runs upstream `generateDictionary(M)`, gives every edge a dictionary line names its own byte counter, records the lines in the binary |
| `gen_cdfuzz_afl.py` | generator | builds `cdfuzz_afl.c` by copying line ranges of `afl-fuzz.c` **verbatim**; refuses any other `afl-fuzz.c` and checks the first line of every range; `--check` re-derives and compares |
| `cdfuzz_glue_*.c` | glue (C) | what those ranges need from the rest of `afl-fuzz.c`: execution, randomness, queue, and the havoc-stage prologue |
| `cdfuzz.rs` | glue (Rust) | the LibAFL side: observer, feedback, two stages, callbacks |
| `../libafl-stats_cdfuzz.patch` | wiring | registers the pass in libafl_cc, adds the stages / observer / feedback / tokens to the fuzzbench fuzzer, compiles `cdfuzz_afl.c` |

Verbatim ranges of `afl-fuzz.c` (see `RANGES` in `gen_cdfuzz_afl.py`): the
counters and globals, `struct queue_entry`/`extra_data` and CDFuzz's switch
structures, `locate_diffs`, `DI`, `DMS`, `add_to_queue`, the extras
comparators, `load_extras_file` (CDFuzz's dictionary format), `load_extras`,
and in `fuzz_one`: its locals, the **targeted_dict and switch_dict stages**
(lines 6735–6997) and the **splice loop** (7025–7102). Every CDFuzz decision
— which tokens are targeted (`trace_bits[silbing_edge]`, `use_cnt` against
`seed_avg_len << (4 + UR(5))`), stacking, overwrite vs. insert, byte order,
which switch is chosen, the uncovered-case traversal — runs as the
authors' code.

## How it runs

Per testcase: `calibration → CdfuzzScoreStage → power (LibAFL havoc) → CdfuzzStage`.

* **Edges.** AFL's `trace_bits`/`virgin_bits` in the copied code point at
  CDFuzz's own byte array (`__cdfuzz_cnts`, one byte per edge a dictionary
  line names) and its never-hit map. An observer zeroes the bytes before
  every execution, as `run_target` clears `trace_bits`.
* **After every evaluated execution** a feedback (never interesting by
  itself) does what `save_if_interesting` does for CDFuzz:
  `seed_avg_len = (seed_avg_len + len) >> 1` and the never-hit update.
* **CdfuzzStage** runs `fuzz_one` from `havoc_stage:` on.
  * `write_to_testcase`/`run_target` become `fuzzer.execute_input`: run with
    the observers, no feedback, no corpus — as AFL, where those
    executions are not saved.
  * `common_fuzz_stuff` becomes `fuzzer.evaluate_input`: the input is
    judged by vanilla's feedbacks and may enter the corpus.
  * `UR()` is LibAFL's state RNG.
  * The queue CDFuzz reads (splicing, `queued_paths`) mirrors LibAFL's
    corpus through the verbatim `add_to_queue`.
* **Sizes.** AFL sets `stage_max` from `perf_score` in `havoc_stage` and
  CDFuzz's stages reuse it. Here the havoc round gets the power stage's
  iteration count for that testcase (recorded by `CdfuzzScoreStage`) and a
  splice round `× SPLICE_HAVOC / HAVOC_CYCLES`, floored at `HAVOC_MIN`. So
  CDFuzz executes as much per havoc execution as in AFL.
* **Dictionary.** The pass's lines are written, with edge numbers, to
  `<out>/cdfuzz_dict` and loaded by the verbatim `load_extras`. Its
  icmp/strcmp tokens are also added to LibAFL's `Tokens`, alongside the
  FuzzBench `-x` dictionary, because AFL's havoc draws from them too.
* **Restarts.** LibAFL's in-process fuzzer restarts after a crash or
  timeout. CDFuzz's state (never-hit map, token use counts, switch
  coverage, `seed_avg_len`) is kept in the LibAFL state and restored.

Output, beside `stats.toml`:
* `cdfuzz_dict` — the dictionary as loaded.
* `cdfuzz_load.log` — `load_extras`' messages.
* `dict_debug.log` — CDFuzz's own log of new paths found by its stages.
* `cdfuzz_stats.log` — targeted/switch executions, token and switch counts.

## Differences from CDFuzz as published, and why

1. **Exact edges.** CDFuzz numbers blocks with `AFL_R(MAP_SIZE)` and uses
   `cur>>1 ^ succ` in AFL's 64 KiB map, where edges can collide. Here each
   edge has its own byte, so a token is targeted only when its own edge
   was hit. Upstream's analysis still sees block ids (sequential, distinct)
   and prints its lines from them; the pass checks that every line's edge
   number equals `cur>>1 ^ succ` of the blocks it names.
2. **Per module, at PipelineStart**, instead of a whole-program LTO run at
   FullLTOEarly (LLVM 13, legacy PM). CDFuzz's afl-clang-fast replaces
   -O1/-O2/-O3 with -O0, so its analysis sees unoptimized IR; here it sees
   the front end's output before any optimization, and the binary is still
   built at -O3 (the edge stores survive the pipeline). Against the original
   build on 19 FuzzBench targets (on mbedtls the original pass aborts: an
   LLVM assertion in upstream's getSExtValue() on a >64-bit constant),
   97.9–100% of the original's distinct tokens are in this dictionary; this one has more lines (per-module
   analysis: header/inline code is seen once per file, and upstream's string
   handler depends on use-list order, which differs from the LTO module).
   An analysis after optimization (OptimizerLast, the first version of this
   port) kept only 68–92% of the original's tokens.
3. **LLVM 17.** Opaque pointers: upstream's `bitcast` path in its string
   handler can no longer occur. Everything else is the same API.
4. **Havoc is LibAFL's.** AFL's havoc mutations — including the havoc
   inside each splice round — are vanilla's `StdPowerMutationalStage`, as
   for every LibAFL arm. CDFuzz's stages and splicing are CDFuzz's.
5. **No doubling.** AFL doubles `stage_max` during havoc when it finds a
   path; CDFuzz's stages then see the doubled value. LibAFL's power stage
   does not double, so neither does CDFuzz's count here.
6. **Both dictionaries.** With AFL, CDFuzz's dictionary is passed as the
   one `-x`. Here the FuzzBench dictionary stays, as in every arm, and
   CDFuzz's is added.
7. **Crash executions** skip the feedback (LibAFL evaluates crashes only
   with the objective), so they don't update `seed_avg_len` or the
   never-hit map. AFL's `save_if_interesting` does both before checking for
   a crash.
8. **Empty dictionary.** `load_extras` FATALs if a target has only switch
   lines. Here those are loaded with `load_extras_file` alone, and a target
   with no lines runs as vanilla.
9. **Lines the pass can't instrument.** Edges into EH pads and out of
   `indirectbr`/`callbr` can't be split. Their lines are still loaded, but
   their bytes are never set, so they are never targeted. The pass log
   (`CDFUZZ_PASS_LOG`) counts them.

`dict_new_cov`/`dict_cov_fname` feed only CDFuzz's log.

## Validation

* `gen_cdfuzz_afl.py --check <CDFuzz checkout> cdfuzz_afl.c`: the
  generated file is reproduced from the pinned sources.
* Toy target (`tests/toy.c`: `x == 0xdeadbeef`, `strncmp(.., "MAGI", 4)`, a
  3-case switch). The pass emits 5 lines on 6 edges, all live. On
  `deadbeef XXXX`, only the failed strcmp's sibling byte and the switch
  default's byte are set. In a 30 s run, a
  targeted-dict mutant took the 0xdeadbeef branch, switch_dict took the
  uncovered cases 0x7A and 0x99, and the crash was found. The state
  survived 100+ crash restarts.
* To do: same dictionary from the original (LLVM 13, LTO) build and from
  this pass on FuzzBench targets, compared by (kind, value, source
  location); stage differential test (same input, map and RNG stream →
  same mutants as the original `fuzz_one`).
