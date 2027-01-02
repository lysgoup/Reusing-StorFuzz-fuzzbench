#!/bin/bash
# Two-phase bug-finding experiment over the same seed corpus:
#   1) reusing_scanner: one taint scan per benchmark (trials: 1), written to
#      {experiment_filestore}/<scan experiment>/taint_scan/<benchmark>/trial-*
#   2) libafl_reusing (reads that scan through reusing_scan_experiment) and
#      storfuzz, TRIALS trials each, MAX_CYCLES fuzzing cycles of
#      snapshot_period seconds (900 unless the base config sets it). Cycles
#      are counted from the end of the dry run, so the seeds' execution is
#      not part of the budget, and the measurer stops at that cycle too.
# Phase 2 starts only once every benchmark has exactly one finished scan.
#
# Usage (repo root, after setup_bug_server.sh):
#   bash benchmarks/run_scan_reusing_experiment.sh [-r RUNNERS_CPUS]
#        [-m MEASURERS_CPUS] [-o RUNNERS_CPUS_OFFSET]
#   -r  CPUs for runners (1 per trial; the scan phase runs 1 per benchmark)
#   -m  CPUs for measurers, placed right after the runners' CPUs
#   -o  first CPU index: runners use OFFSET..OFFSET+r-1
#   e.g. 42 runners on CPUs 100-141, 6 measurers after them:
#   FUZZERS=libafl_reusing MAX_CYCLES=192 \
#     bash benchmarks/run_scan_reusing_experiment.sh -r 42 -m 6 -o 100
# Env:
#   BASE_CONFIG     config.yaml        filestores etc. are taken from it
#   SEED_DIR        ./_data            <SEED_DIR>/<benchmark>/ seeds
#   BENCHMARKS      the 41 below       comma-separated (the bug
#                                      benchmarks reusing_scanner builds)
#   FUZZERS         libafl_reusing,storfuzz
#   TRIALS          1                  phase-2 trials per fuzzer/benchmark
#   MAX_CYCLES      96 (24h at 900s)   phase-2 fuzzing cycles per trial
#   DRY_RUN_MARGIN  21600 (6h)         phase-2 time allowed for the dry run
#   MAX_TOTAL_TIME  MAX_CYCLES * snapshot_period + DRY_RUN_MARGIN
#                                      phase-2 hard limit per trial: the
#                                      runner kills the fuzzer and the
#                                      scheduler ends the trial at it, so it
#                                      must exceed the dry run plus the cycles
#   SCAN_TIME       86400              phase-1 upper bound per scan
#   TAG             MMDD-HHMM          experiment names: scan-<TAG>, fuzz-<TAG>
#   RUNNERS_CPUS / MEASURERS_CPUS / RUNNERS_CPUS_OFFSET   as -r / -m / -o
#   CONCURRENT_BUILDS  30              images built at once (lower it if
#                                      builds are OOM-killed)
#   SKIP_SCAN=1     reuse scan-<TAG> from an earlier run
#   SCAN_EXP / FUZZ_EXP   override the two experiment names
set -euo pipefail

while getopts 'r:m:o:h' opt; do
  case "$opt" in
    r) RUNNERS_CPUS="$OPTARG" ;;
    m) MEASURERS_CPUS="$OPTARG" ;;
    o) RUNNERS_CPUS_OFFSET="$OPTARG" ;;
    *) sed -n '2,/^set -euo/p' "$0" | sed '$d'; exit 2 ;;
  esac
done
for v in RUNNERS_CPUS MEASURERS_CPUS RUNNERS_CPUS_OFFSET; do
  [[ -z "${!v:-}" || "${!v}" =~ ^[0-9]+$ ]] ||
    { echo "[!] $v must be a number: ${!v}" >&2; exit 2; }
done
if [[ -n "${MEASURERS_CPUS:-}" && -z "${RUNNERS_CPUS:-}" ]]; then
  echo "[!] -m needs -r" >&2; exit 2
fi
if [[ -n "${RUNNERS_CPUS:-}" ]]; then
  first=${RUNNERS_CPUS_OFFSET:-0}
  echo "[+] CPUs: runners $first-$((first + RUNNERS_CPUS - 1))${MEASURERS_CPUS:+, measurers $((first + RUNNERS_CPUS))-$((first + RUNNERS_CPUS + MEASURERS_CPUS - 1))} (of $(nproc))"
fi

cd "$(dirname "$0")/.."
BASE_CONFIG="${BASE_CONFIG:-config.yaml}"
SEED_DIR="$(realpath -m "${SEED_DIR:-$PWD/_data}")"
BENCHMARKS="${BENCHMARKS:-bug_capstone_711734,bug_coturn_ff7034,\
bug_cpp-httplib_543d05,bug_cpython3_92dbd0,bug_duckdb_cab8be,\
bug_flatbuffers_0eece1,bug_fmt_d71483,bug_freerdp_2cdf01,bug_git_b8df99,\
bug_imagemagick_f9454c,bug_janus-gateway_0ff90f,bug_json_e6074a,\
bug_leveldb_294655,bug_libgit2_8ec354,bug_libphonenumber_ab26fc,\
bug_libsodium_6168c1,bug_libzmq_464933,bug_llamacpp_2836c2,bug_llvm_39daf4,\
bug_mariadb_a31c18,bug_monero_a9f6af,bug_mongoose_cc0d81,bug_ninja_c81aa3,\
bug_opencv_1f6d72,bug_openssl_f70aa6,bug_openvpn_cc46e0,\
bug_pcl_d80bc8,bug_php_690a86,bug_postgresql_8a892d,bug_pybind11_99472b,\
bug_radare2_8be89a,bug_rapidjson_297637,bug_spdlog_c8143c,bug_sqlite3_d30fb6,\
bug_stb_218669,bug_tdengine_1318da,bug_thrift-cpp_afa85a,\
bug_uwebsockets_830999,bug_vlc_ed2f14,bug_wazuh_d33e9a,bug_zstd_9943ea}"
FUZZERS="${FUZZERS:-libafl_reusing,storfuzz}"
TRIALS="${TRIALS:-1}"
MAX_CYCLES="${MAX_CYCLES:-96}"
DRY_RUN_MARGIN="${DRY_RUN_MARGIN:-21600}"
MAX_TOTAL_TIME="${MAX_TOTAL_TIME:-}"
SCAN_TIME="${SCAN_TIME:-86400}"
TAG="${TAG:-$(date +%m%d-%H%M)}"
SCAN_EXP="${SCAN_EXP:-scan-$TAG}"
FUZZ_EXP="${FUZZ_EXP:-fuzz-$TAG}"
CONF_DIR="$PWD/experiment-configs"

if [[ -f .venv/bin/activate ]]; then
  source .venv/bin/activate
fi
export PYTHONPATH=.

IFS=',' read -ra BENCH_LIST <<<"$BENCHMARKS"
IFS=',' read -ra FUZZER_LIST <<<"$FUZZERS"

# Every benchmark needs seeds: the scan's .dtaint files are keyed by the sha1
# names the runner gives them, which phase 2 must see identically.
for b in "${BENCH_LIST[@]}"; do
  [[ -d benchmarks/$b ]] || { echo "[!] Not integrated: $b" >&2; exit 1; }
  [[ -n "$(ls -A "$SEED_DIR/$b" 2>/dev/null)" ]] ||
    { echo "[!] No seeds in $SEED_DIR/$b" >&2; exit 1; }
done

# The dispatcher runs from these local images (as start.sh builds them); a
# missing one makes docker try gcr.io and the dispatcher exit 125.
if [[ -z "$(docker images -q gcr.io/fuzzbench/base-image 2>/dev/null)" ]]; then
  echo "[+] Building base-image"
  docker build -f docker/base-image/Dockerfile -t gcr.io/fuzzbench/base-image .
fi
if [[ -z "$(docker images -q gcr.io/fuzzbench/dispatcher-image 2>/dev/null)" ]]; then
  echo "[+] Building dispatcher-image"
  docker build -f docker/dispatcher-image/Dockerfile \
    -t gcr.io/fuzzbench/dispatcher-image docker/dispatcher-image
fi

mkdir -p "$CONF_DIR"
SCAN_CONFIG="$CONF_DIR/$SCAN_EXP.yaml"
FUZZ_CONFIG="$CONF_DIR/$FUZZ_EXP.yaml"
python3 - "$BASE_CONFIG" "$SCAN_CONFIG" "$FUZZ_CONFIG" "$SCAN_EXP" \
  "$TRIALS" "$MAX_CYCLES" "$DRY_RUN_MARGIN" "$MAX_TOTAL_TIME" \
  "$SCAN_TIME" <<'EOF'
import sys, yaml
(base, scan_path, fuzz_path, scan_exp, trials, cycles, margin, total,
 scan_time) = sys.argv[1:]
with open(base) as f:
    config = yaml.safe_load(f)
for key in ('max_cycles', 'reusing_scan_experiment', 'saturation_mode',
            'only_dryrun', 'micro_experiment'):
    config.pop(key, None)
config['local_experiment'] = True
period = int(config.get('snapshot_period', 15 * 60))
cycles = int(cycles)
budget = cycles * period
total = int(total) if total else budget + int(margin)
if total <= budget:
    sys.exit(f'[!] MAX_TOTAL_TIME={total} does not exceed MAX_CYCLES * '
             f'snapshot_period = {budget}: the trial would end first.')
# The scan never finishes its dry run, so it counts no cycles: no max_cycles.
scan = dict(config, trials=1, max_total_time=int(scan_time))
fuzz = dict(config, trials=int(trials), max_cycles=cycles,
            max_total_time=total, reusing_scan_experiment=scan_exp)
for path, conf in ((scan_path, scan), (fuzz_path, fuzz)):
    with open(path, 'w') as f:
        yaml.safe_dump(conf, f, sort_keys=False)
print(f'experiment_filestore: {config["experiment_filestore"]}')
print(f'phase 2: {cycles} cycles x {period}s = {budget / 3600:g}h of fuzzing,'
      f' hard limit {total / 3600:g}h per trial')
EOF
FILESTORE="$(python3 -c "import yaml,sys; print(yaml.safe_load(open(sys.argv[1]))['experiment_filestore'])" "$BASE_CONFIG")"

cpu_args=()
[[ -n "${RUNNERS_CPUS:-}" ]] && cpu_args+=(--runners-cpus "$RUNNERS_CPUS")
[[ -n "${MEASURERS_CPUS:-}" ]] && cpu_args+=(--measurers-cpus "$MEASURERS_CPUS")
[[ -n "${RUNNERS_CPUS_OFFSET:-}" ]] &&
  cpu_args+=(--runners-cpus-offset "$RUNNERS_CPUS_OFFSET")
[[ -n "${CONCURRENT_BUILDS:-}" ]] && cpu_args+=(--concurrent-builds "$CONCURRENT_BUILDS")

run_experiment() {  # <config> <name> <fuzzers...>
  local config="$1" name="$2"
  shift 2
  echo "[$(date +%T)] Starting $name: fuzzers=$* benchmarks=${BENCH_LIST[*]}"
  python3 experiment/run_experiment.py \
    --experiment-config "$config" \
    --experiment-name "$name" \
    --fuzzers "$@" \
    --benchmarks "${BENCH_LIST[@]}" \
    --custom-seed-corpus-dir "$SEED_DIR" \
    "${cpu_args[@]}"
  echo "[$(date +%T)] $name ended."
}

if [[ "${SKIP_SCAN:-0}" != 1 ]]; then
  run_experiment "$SCAN_CONFIG" "$SCAN_EXP" reusing_scanner
fi

# One finished scan (value_pool.dict) per benchmark, as libafl_reusing checks.
bad=0
for b in "${BENCH_LIST[@]}"; do
  scans=("$FILESTORE/$SCAN_EXP/taint_scan/$b"/trial-*)
  if [[ ${#scans[@]} -ne 1 || ! -f "${scans[0]}/value_pool.dict" ]]; then
    echo "[!] $b: expected one finished scan, found: ${scans[*]}" >&2
    bad=1
  else
    echo "    $b: $(ls "${scans[0]}" | grep -c '\.dtaint$') .dtaint in ${scans[0]}"
  fi
done
((bad == 0)) || { echo "[!] Scan incomplete; not starting $FUZZ_EXP." >&2; exit 1; }

run_experiment "$FUZZ_CONFIG" "$FUZZ_EXP" "${FUZZER_LIST[@]}"
echo "Reports: $(python3 -c "import yaml,sys; print(yaml.safe_load(open(sys.argv[1]))['report_filestore'])" "$BASE_CONFIG")/$FUZZ_EXP"
