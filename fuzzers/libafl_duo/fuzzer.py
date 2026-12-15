# Copyright 2020 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
"""Integration code for the LibAFL duo: two clients on one trial (in-process).

LibAFL_reusing's reusing_duo_fuzzbench_in_process: a LibAFL Launcher with one
client per core of the trial's cpuset, sharing the output queue and passing
new testcases through an LLMP broker. The client roles come from --duo-mode:
  libafl_duo           duo      first core reusing, second core cmplog
  libafl_duo_reusing2  reusing2 reusing on both cores
  libafl_duo_cmplog2   cmplog2  cmplog on both cores
A reusing client is libafl_reusing's fuzzer, a cmplog client libafl_cmplog's.
Run with runner_num_cpu_cores: 2 in the experiment config.

The reusing client reads the taint scan a reusing_scanner experiment wrote over
the same seed corpus, named by the experiment config's reusing_scan_experiment,
as libafl_reusing does.
"""

import os
import subprocess
import threading
from pathlib import Path

from fuzzers import utils
from fuzzers.libafl_reusing import fuzzer as libafl_reusing_fuzzer
from fuzzers.libafl_stats import fuzzer as libafl_stats_fuzzer

LIBAFL_DIR = '/libafl-reusing'
FUZZER_DIR = f'{LIBAFL_DIR}/fuzzers/reusing_duo_fuzzbench_in_process'

# The cores a trial's two clients run on.
DUO_CORES = 2


def get_stats(output_corpus, fuzzer_log):
    """Gets fuzzer stats for LibAFL."""
    return libafl_stats_fuzzer.get_stats(output_corpus, fuzzer_log)


def build():
    """Build benchmark."""
    new_env = os.environ.copy()
    new_env['CC'] = f'{FUZZER_DIR}/target/release-fuzzbench/libafl_cc'
    new_env['CXX'] = f'{FUZZER_DIR}/target/release-fuzzbench/libafl_cxx'

    new_env['ASAN_OPTIONS'] = 'abort_on_error=0:allocator_may_return_null=1'
    new_env['UBSAN_OPTIONS'] = 'abort_on_error=0'

    cflags = ['--libafl']
    cxxflags = ['--libafl', '--std=c++14']
    utils.append_flags('CFLAGS', cflags, new_env)
    utils.append_flags('CXXFLAGS', cxxflags, new_env)
    utils.append_flags('LDFLAGS', cflags, new_env)

    new_env['FUZZER_LIB'] = f'{LIBAFL_DIR}/stub_rt.a'
    utils.build_benchmark(new_env)


def _trial_cores():
    """The trial's cores, from its cpuset.

    Fails loudly: one core would run a single client, and the arm would quietly
    be something else.
    """
    cores = sorted(os.sched_getaffinity(0))
    if len(cores) != DUO_CORES:
        raise RuntimeError(f'The duo needs {DUO_CORES} cores, the trial has '
                           f'{cores}; set runner_num_cpu_cores: {DUO_CORES}.')
    return cores


def _watch_duo_dry_run(output_corpus, cores, sentinel_path, stop_event):
    """Posts the runner's dry-run sentinel once every client has loaded the
    seeds: each writes queue/signal/dryrun_finish_core<N> when done."""
    signal_dir = Path(output_corpus) / 'queue' / 'signal'
    finish = [signal_dir / f'dryrun_finish_core{core}' for core in cores]
    print(f'[DRY_RUN] Duo dry run watcher started. Watching: '
          f'{[str(f) for f in finish]}')
    while not stop_event.is_set():
        if all(f.exists() for f in finish):
            Path(sentinel_path).touch()
            print(f'[DRY_RUN] Duo dry run complete (all clients). '
                  f'Sentinel created: {sentinel_path}')
            return
        stop_event.wait(2)
    print('[DRY_RUN] Duo dry run watcher stopped (fuzzer exited).')


def fuzz(input_corpus, output_corpus, target_binary, duo_mode='duo'):
    """Run fuzzer."""
    libafl_stats_fuzzer.prepare_fuzz_environment(input_corpus)
    cores = _trial_cores()
    # Every mode gets the scan: the binary requires -r, and only a reusing
    # client reads it.
    scan_dir = libafl_reusing_fuzzer.get_scan_dir()

    dictionary_path = utils.get_dictionary_path(target_binary)
    command = [target_binary]
    if dictionary_path:
        command += (['-x', dictionary_path])
    command += (['-o', output_corpus, '-i', input_corpus, '-r', str(scan_dir)])
    command += (['--cores', ','.join(str(c) for c in cores)])
    command += (['--duo-mode', duo_mode])
    # The reusing stage's periodic counters and the broker's monitor lines go
    # to the logfile; keep it out of the measured corpus but in the filestore,
    # next to the runner logs.
    log_dir = Path(os.environ['EXPERIMENT_FILESTORE']) / \
        os.environ['EXPERIMENT'] / 'reusing_log' / os.environ['BENCHMARK']
    log_dir.mkdir(parents=True, exist_ok=True)
    command += (['-l', str(log_dir / f'trial-{os.environ["TRIAL_ID"]}.log')])
    fuzzer_env = os.environ.copy()
    fuzzer_env['LD_PRELOAD'] = '/usr/lib/x86_64-linux-gnu/libjemalloc.so.2'
    print(command)

    dry_run_opt_in_path, dry_run_sentinel_path = \
        libafl_stats_fuzzer._get_dry_run_paths()  # pylint: disable=protected-access
    Path(dry_run_opt_in_path).touch()
    print(f'[DRY_RUN] LibAFL dry run opt-in marker created: '
          f'{dry_run_opt_in_path}')

    watcher_stop = threading.Event()
    watcher = threading.Thread(
        target=_watch_duo_dry_run,
        args=(output_corpus, cores, dry_run_sentinel_path, watcher_stop),
        daemon=True,
    )
    watcher.start()

    try:
        subprocess.check_call(command, cwd=os.environ['OUT'], env=fuzzer_env)
    finally:
        watcher_stop.set()
        watcher.join(timeout=5)
