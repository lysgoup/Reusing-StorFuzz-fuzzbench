#!/usr/bin/env python3
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Builds the bug_* benchmarks with our fuzzers in parallel and logs which
builds pass.

Runs `make build-<fuzzer>-<benchmark>` for every pair. Each build writes its
output to <log-dir>/<benchmark>.<fuzzer>.log and one row to
<log-dir>/results.tsv as it finishes.

Usage (from the repo root):
  python3 benchmarks/build_bug_benchmarks.py --jobs 16
  python3 benchmarks/build_bug_benchmarks.py --fuzzers libafl_reusing \
      --benchmarks bug_cjson_6d9f24,bug_jq_9ec630
"""
import argparse
import concurrent.futures
import datetime
import glob
import os
import re
import signal
import subprocess
import sys
import threading
import time

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_FUZZERS = 'libafl_reusing,storfuzz,reusing_scanner'
# A build runs its own make -j$(nproc), so this many builds at once already
# oversubscribes the machine during compile steps.
DEFAULT_JOBS = max(1, (os.cpu_count() or 1) // 32)
RESULT_COLUMNS = ('benchmark', 'fuzzer', 'status', 'seconds', 'log', 'error')

# The last such line in a failed log is the closest to the cause: BuildKit
# repeats the failing step's output at the end.
ERROR_REGEX = re.compile(r'fatal error|\berror:|^ERROR:|undefined reference|'
                         r'No such file or directory')
ERROR_NOISE = ('registry cache importer', 'failed to solve',
               'cannot install while Rust is installed', 'message bus')

_print_lock = threading.Lock()


def log(message):
    """Prints |message| with a timestamp."""
    with _print_lock:
        print(f'[{datetime.datetime.now():%H:%M:%S}] {message}', flush=True)


def get_benchmarks():
    """Returns the integrated bug_* benchmarks."""
    pattern = os.path.join(ROOT_DIR, 'benchmarks', 'bug_*', 'benchmark.yaml')
    return sorted(
        os.path.basename(os.path.dirname(path)) for path in glob.glob(pattern))


def get_error(log_path):
    """Returns the line of |log_path| that best explains a failed build."""
    error = ''
    with open(log_path, encoding='utf-8', errors='replace') as handle:
        for line in handle:
            if ERROR_REGEX.search(line) and not any(noise in line
                                                    for noise in ERROR_NOISE):
                error = line
    # Drop BuildKit's "#12 34.56 " prefix and anything that breaks the TSV.
    error = re.sub(r'^#\d+ [\d.]+ ', '', error.strip())
    return re.sub(r'\s+', ' ', error)[:300]


def run_make(target, log_path, timeout):
    """Runs `make |target|`, writing its output to |log_path|. Returns
    (status, seconds)."""
    start = time.time()
    with open(log_path, 'wb') as log_file:
        # Its own session, so that a timeout kills make and the docker client
        # under it, which cancels the build.
        process = subprocess.Popen(['make', target],
                                   cwd=ROOT_DIR,
                                   stdout=log_file,
                                   stderr=subprocess.STDOUT,
                                   stdin=subprocess.DEVNULL,
                                   start_new_session=True)
        try:
            status = 'ok' if process.wait(timeout=timeout) == 0 else 'fail'
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=60)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
            status = 'timeout'
    return status, int(time.time() - start)


class Results:
    """The results file, appended to as builds finish."""

    def __init__(self, path, total):
        self.path = path
        self.total = total
        self.rows = []
        self.lock = threading.Lock()
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write('\t'.join(RESULT_COLUMNS) + '\n')

    def add(self, row):
        """Records |row| and reports it."""
        with self.lock:
            self.rows.append(row)
            with open(self.path, 'a', encoding='utf-8') as handle:
                handle.write('\t'.join(str(row[column])
                                       for column in RESULT_COLUMNS) + '\n')
            count = len(self.rows)
        message = (f'({count}/{self.total}) {row["status"].upper():7} '
                   f'{row["fuzzer"]} {row["benchmark"]} {row["seconds"]}s')
        if row['error']:
            message += f'  {row["error"]}'
        log(message)


def build(benchmark, fuzzer, log_dir, timeout):
    """Builds |benchmark| with |fuzzer|. Returns the result row."""
    log_path = os.path.join(log_dir, f'{benchmark}.{fuzzer}.log')
    status, seconds = run_make(f'build-{fuzzer}-{benchmark}', log_path,
                               timeout)
    return {
        'benchmark': benchmark,
        'fuzzer': fuzzer,
        'status': status,
        'seconds': seconds,
        'log': log_path,
        'error': '' if status == 'ok' else get_error(log_path),
    }


def build_benchmark(benchmark, fuzzers, log_dir, timeout, results):
    """Builds |benchmark| with each of |fuzzers| in turn. Not concurrently:
    they all tag the same benchmark image, and two builds exporting one tag at
    once fail with "already exists"."""
    for fuzzer in fuzzers:
        results.add(build(benchmark, fuzzer, log_dir, timeout))


def prepare(log_dir):
    """Builds what every build shares, so that the parallel builds neither
    regenerate the makefile nor race to tag base-image."""
    for target in ('docker/generated.mk', 'base-image'):
        log(f'Preparing {target}.')
        log_path = os.path.join(log_dir, f'_{os.path.basename(target)}.log')
        status, _ = run_make(target, log_path, None)
        if status != 'ok':
            sys.exit(f'make {target} failed; see {log_path}')


def print_summary(results, fuzzers):
    """Prints pass counts per fuzzer and the failed builds."""
    print('\nfuzzer\tok\tfail\ttimeout')
    for fuzzer in fuzzers:
        counts = {status: 0 for status in ('ok', 'fail', 'timeout')}
        for row in results.rows:
            if row['fuzzer'] == fuzzer:
                counts[row['status']] += 1
        print(f'{fuzzer}\t{counts["ok"]}\t{counts["fail"]}\t'
              f'{counts["timeout"]}')

    by_benchmark = {}
    for row in results.rows:
        by_benchmark.setdefault(row['benchmark'], []).append(row)
    passed = sorted(benchmark for benchmark, rows in by_benchmark.items()
                    if all(row['status'] == 'ok' for row in rows))
    print(f'\n{len(passed)}/{len(by_benchmark)} benchmarks built with every '
          'fuzzer:')
    print(' '.join(passed))
    print(f'\nResults: {results.path}')


def main():
    """Builds the benchmarks and reports the results."""
    parser = argparse.ArgumentParser(
        description='Build the bug_* benchmarks in parallel.')
    parser.add_argument('-f',
                        '--fuzzers',
                        default=DEFAULT_FUZZERS,
                        help='Comma-separated fuzzers. Default: %(default)s')
    parser.add_argument(
        '-b',
        '--benchmarks',
        help='Comma-separated benchmarks. Default: every benchmarks/bug_*.')
    parser.add_argument(
        '-j',
        '--jobs',
        type=int,
        default=DEFAULT_JOBS,
        help='Benchmarks to build at once. Default: cores/32 = %(default)s')
    parser.add_argument('-t',
                        '--timeout',
                        type=float,
                        default=4,
                        help='Hours allowed per build. Default: %(default)s')
    parser.add_argument(
        '-l',
        '--log-dir',
        help='Where to write logs and results.tsv. Default: '
        'bug-build-logs/<timestamp> in the repo root.')
    args = parser.parse_args()

    fuzzers = args.fuzzers.split(',')
    for fuzzer in fuzzers:
        if not os.path.isfile(
                os.path.join(ROOT_DIR, 'fuzzers', fuzzer, 'fuzzer.py')):
            parser.error(f'No such fuzzer: {fuzzer}')
    benchmarks = get_benchmarks()
    if args.benchmarks:
        unknown = set(args.benchmarks.split(',')) - set(benchmarks)
        if unknown:
            parser.error(f'Not integrated: {sorted(unknown)}')
        benchmarks = args.benchmarks.split(',')
    if not benchmarks:
        parser.error('No bug_* benchmarks; run integrate_bug_benchmarks.py.')

    log_dir = os.path.abspath(args.log_dir or os.path.join(
        ROOT_DIR, 'bug-build-logs',
        datetime.datetime.now().strftime('%Y%m%d-%H%M%S')))
    os.makedirs(log_dir, exist_ok=True)
    timeout = args.timeout * 3600
    results = Results(os.path.join(log_dir, 'results.tsv'),
                      len(benchmarks) * len(fuzzers))
    log(f'{len(benchmarks)} benchmarks x {len(fuzzers)} fuzzers, '
        f'{args.jobs} at once. Logs: {log_dir}')

    prepare(log_dir)
    # The first benchmark alone: it compiles each fuzzer once, and the rest
    # reuse those cached layers instead of all compiling them at the start.
    build_benchmark(benchmarks[0], fuzzers, log_dir, timeout, results)
    with concurrent.futures.ThreadPoolExecutor(args.jobs) as executor:
        futures = [
            executor.submit(build_benchmark, benchmark, fuzzers, log_dir,
                            timeout, results) for benchmark in benchmarks[1:]
        ]
        for future in concurrent.futures.as_completed(futures):
            future.result()

    print_summary(results, fuzzers)
    return 0 if all(row['status'] == 'ok' for row in results.rows) else 1


if __name__ == '__main__':
    sys.exit(main())
