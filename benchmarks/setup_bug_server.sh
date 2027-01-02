#!/bin/bash
# Final server setup for the 44 bug-finding benchmarks (public corpus available,
# systemd and osquery excluded): integrate, build with libafl_reusing and storfuzz, and
# download the public ClusterFuzz corpora as seeds.
#
# Usage (from the repo root, after `git pull`):
#   bash benchmarks/setup_bug_server.sh [SEED_DIR]   (default: ./_data)
# Env: JOBS (benchmarks built at once, default 24), TIMEOUT (hours, default 6),
#      FUZZERS (default libafl_reusing,storfuzz), SKIP_BUILD=1, SKIP_SEEDS=1.
set -euo pipefail

cd "$(dirname "$0")/.."
SEED_DIR="$(realpath -m "${1:-$PWD/_data}")"
JOBS="${JOBS:-24}"
TIMEOUT="${TIMEOUT:-6}"
FUZZERS="${FUZZERS:-libafl_reusing,storfuzz}"
STAMP="$(date +%Y%m%d-%H%M%S)"
LOG_DIR="$PWD/bug-build-logs/$STAMP"

PROJECTS=arrow,capstone,coturn,cpp-httplib,cpython3,duckdb,flatbuffers,fmt,\
freerdp,git,imagemagick,janus-gateway,json,leveldb,libgit2,libphonenumber,\
libsodium,libzmq,llamacpp,llvm,mariadb,monero,mongoose,mysql-server,ninja,\
opencv,openssl,openvpn,pcl,php,poco,postgresql,pybind11,radare2,\
rapidjson,spdlog,sqlite3,stb,tdengine,thrift-cpp,uwebsockets,vlc,wazuh,zstd

if [[ -f .venv/bin/activate ]]; then
  source .venv/bin/activate
fi
export PYTHONPATH=.

echo "[1/4] Integrating 44 benchmarks"
python3 benchmarks/integrate_bug_benchmarks.py -o "$PROJECTS"

# Benchmark names (bug_<project>_<hash6>) of exactly these projects.
BENCHMARKS="$(python3 benchmarks/integrate_bug_benchmarks.py -o "$PROJECTS" -n 2>/dev/null |
  cut -f1 | paste -sd,)"
COUNT="$(tr ',' '\n' <<<"$BENCHMARKS" | grep -c .)"
echo "$BENCHMARKS" | tr ',' '\n' > bug-benchmarks-45.txt
echo "      $COUNT benchmarks -> bug-benchmarks-45.txt"

if [[ "${SKIP_SEEDS:-0}" != 1 ]]; then
  echo "[2/4] Downloading public corpora into $SEED_DIR"
  python3 benchmarks/check_public_corpora.py -d "$SEED_DIR" -j 16
  date -u +%FT%TZ > "$SEED_DIR/DOWNLOADED_AT"
  missing=()
  while read -r b; do
    [[ -n "$(ls -A "$SEED_DIR/$b" 2>/dev/null)" ]] || missing+=("$b")
  done < bug-benchmarks-45.txt
  if ((${#missing[@]})); then
    echo "[!] No seeds for: ${missing[*]}" >&2
    exit 1
  fi
fi

if [[ "${SKIP_BUILD:-0}" != 1 ]]; then
  echo "[3/4] Building ($FUZZERS, jobs=$JOBS, timeout=${TIMEOUT}h); logs: $LOG_DIR"
  python3 benchmarks/build_bug_benchmarks.py --fuzzers "$FUZZERS" \
    --benchmarks "$BENCHMARKS" --jobs "$JOBS" --timeout "$TIMEOUT" \
    --log-dir "$LOG_DIR"
  echo "      Failures:"
  awk -F'\t' 'NR > 1 && $3 != "ok"' \
    "$LOG_DIR/results.tsv" || true
fi

echo "[4/4] Done. Run the experiment with:"
cat <<EOF
  PYTHONPATH=. python3 experiment/run_experiment.py \\
    --experiment-config config.yaml \\
    --experiment-name bug45-$STAMP \\
    --fuzzers ${FUZZERS//,/ } \\
    --benchmarks \$(cat bug-benchmarks-45.txt | tr '\n' ' ') \\
    --custom-seed-corpus-dir $SEED_DIR
EOF
