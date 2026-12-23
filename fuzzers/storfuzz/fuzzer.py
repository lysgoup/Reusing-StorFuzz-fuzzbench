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

import os
import subprocess
import threading

import toml
import json
import re

from pathlib import Path
from fuzzers import utils

def _get_dry_run_paths():
    """runner.py와 동일한 규칙으로 dry run 마커/sentinel 경로를 반환한다.

    형식: {EXPERIMENT_FILESTORE}/{EXPERIMENT}/dryrun/dry_run_{opt_in|done}_{TRIAL_ID}
    """
    filestore = os.environ.get('EXPERIMENT_FILESTORE', '/tmp')
    experiment = os.environ.get('EXPERIMENT', 'unknown')
    trial_id = os.environ.get('TRIAL_ID', 'unknown')
    dryrun_dir = os.path.join(filestore, experiment, 'dryrun')
    os.makedirs(dryrun_dir, exist_ok=True)
    opt_in = os.path.join(dryrun_dir, f'dry_run_opt_in_{trial_id}')
    sentinel = os.path.join(dryrun_dir, f'dry_run_done_{trial_id}')
    return opt_in, sentinel


def _watch_storfuzz_dry_run(output_corpus, sentinel_path, stop_event):
    """Storfuzz의 dry run 완료를 감지하는 백그라운드 스레드.

    Storfuzz는 dry run 완료 후 output_corpus/queue/signal/dryrun_finish 를 생성한다.
    파일이 감지되면 sentinel을 생성해 runner.py에 알린다.
    """
    dryrun_finish = Path(output_corpus) / 'queue' / 'signal' / 'dryrun_finish'
    print(f'[DRY_RUN] Storfuzz dry run watcher started. '
          f'Watching: {dryrun_finish}')
    while not stop_event.is_set():
        if dryrun_finish.exists():
            Path(sentinel_path).touch()
            print(f'[DRY_RUN] Storfuzz dry run complete (dryrun_finish found). '
                  f'Sentinel created: {sentinel_path}')
            return
        stop_event.wait(2)
    print('[DRY_RUN] Storfuzz dry run watcher stopped (fuzzer exited).')

def parse_stats_toml(stats_file):
    stats = {}

    if os.path.exists(stats_file):
        try:
            stats.update(toml.load(stats_file)['client_0'])
        except Exception as exception:
            print(f'Error while parsing client part of stats.toml: {exception}')
        try:
            stats.update(toml.load(stats_file)['global'])
        except Exception as exception:
            print(f'Error while parsing global part of stats.toml: {exception}')

        ratio_regex = re.compile(r'(?P<hit_count>\d+)/(?P<total>\d+)')
        for coverage in ['data', 'edges']:
            if coverage in stats:
                match = ratio_regex.search(stats[coverage])
                if match is not None:
                    stats.update({f'{coverage}_{key}': int(match.groupdict()[key]) for key in match.groupdict()})

        # Rename to conform to fuzzbench excpectations
        stats['crashes'] = stats['objectives']
        stats['corpus_count'] = stats['corpus']
    else:
        print(f'WARNING: Could not find {stats_file}. Maybe it has not been written yet')


    return stats


def get_stats(output_corpus, _fuzzer_log):
    """Gets fuzzer stats for LibAFL-based fuzzers with stats.toml."""
    stats_file = os.path.join(output_corpus, 'stats.toml')
    stats = parse_stats_toml(stats_file)

    # Report to FuzzBench the stats it accepts.
    return json.dumps(stats)


def prepare_fuzz_environment(input_corpus):
    """Prepare to fuzz with a LibAFL-based fuzzer."""
    os.environ['ASAN_OPTIONS'] = 'abort_on_error=1:detect_leaks=0:'\
                                 'malloc_context_size=0:symbolize=0:'\
                                 'allocator_may_return_null=1:'\
                                 'detect_odr_violation=0:handle_segv=0:'\
                                 'handle_sigbus=0:handle_abort=0:'\
                                 'handle_sigfpe=0:handle_sigill=0'
    os.environ['UBSAN_OPTIONS'] =  'abort_on_error=1:'\
                                   'allocator_release_to_os_interval_ms=500:'\
                                   'handle_abort=0:handle_segv=0:'\
                                   'handle_sigbus=0:handle_sigfpe=0:'\
                                   'handle_sigill=0:print_stacktrace=0:'\
                                   'symbolize=0:symbolize_inline_frames=0'
    
    os.environ.pop('CONFIGURE', None)

    # Create at least one non-empty seed to start.
    utils.create_seed_file_for_empty_corpus(input_corpus)

# OSS-Fuzz's base-builder demotes these to warnings for every project; a HEAD
# harness that relies on that (openvpn, wazuh) does not compile with clang 17
# otherwise. Only what clang 17 knows: an unknown -W option is itself an error
# under -Werror.
BUG_BENCHMARK_CFLAGS = [
    '-Wno-error=implicit-function-declaration',
    '-Wno-error=implicit-int',
    '-Wno-error=int-conversion',
    '-Wno-error=incompatible-function-pointer-types',
    '-Wno-error=enum-constexpr-conversion',
    '-Wno-error=deprecated-declarations',
]


def is_bug_hunting_benchmark():
    """Whether this is a bug_<project>_<hash> benchmark, an OSS-Fuzz project
    at its HEAD commit (benchmarks/integrate_bug_benchmarks.py)."""
    return os.environ.get('BENCHMARK', '').startswith('bug_')


def build(): # pylint: disable=too-many-branches,too-many-statements
    """Build benchmark."""
    new_env = os.environ.copy()
    new_env[
        'CC'] = '/StorFuzz/fuzzers/storfuzz_fuzzbench_in_process/target/release/libafl_cc'
    new_env[
        'CXX'] = '/StorFuzz/fuzzers/storfuzz_fuzzbench_in_process/target/release/libafl_cxx'

    # Do NOT set this. In case of fuzzbench we want to behave like libfuzzer even at build-time
    #os.environ['CONFIGURE'] = '1'

    new_env['ASAN_OPTIONS'] = 'abort_on_error=0:allocator_may_return_null=1'
    new_env['UBSAN_OPTIONS'] = 'abort_on_error=0'

    # DISABLED FOR FAIR COMPARISON
    # new_env['AFL_LLVM_DICT2FILE'] = '/out/storfuzz.dict'

    cflags = ['--libafl']
    cxxflags = ['--libafl', '--std=c++14']
    if is_bug_hunting_benchmark():
        # No -std: these projects pick their own, mostly C++17 or later, and
        # some hand CXXFLAGS to the C compiler, which rejects it.
        cflags = ['--libafl'] + BUG_BENCHMARK_CFLAGS
        cxxflags = cflags
    utils.append_flags('CFLAGS', cflags, new_env)
    utils.append_flags('CXXFLAGS', cxxflags, new_env)
    utils.append_flags('LDFLAGS', ['--libafl'], new_env)

    new_env['FUZZER_LIB'] = '/StorFuzz/stub_rt.a'
    utils.build_benchmark(new_env)


def fuzz(input_corpus, output_corpus, target_binary):
    """Run fuzzer."""
    prepare_fuzz_environment(input_corpus)
    dictionary_path = utils.get_dictionary_path(target_binary)
    command = [target_binary]
    if dictionary_path:
        command += (['-x', dictionary_path])
    elif os.path.exists('/out/libafl.dict'):
        command += (['-x', '/out/libafl.dict'])

    command += (['-o', output_corpus, '-i', input_corpus])
    fuzzer_env = os.environ.copy()
    fuzzer_env['LD_PRELOAD'] = '/usr/lib/x86_64-linux-gnu/libjemalloc.so.2'
    print(command)

    # Dry run opt-in: runner.py에 dry run이 있음을 알림
    dry_run_opt_in_path, dry_run_sentinel_path = _get_dry_run_paths()
    Path(dry_run_opt_in_path).touch()
    print(f'[DRY_RUN] StorFuzz dry run opt-in marker created: {dry_run_opt_in_path}')

    # Dry run 완료 감지 watcher 시작 (dryrun_finish 파일 감시)
    watcher_stop = threading.Event()
    watcher = threading.Thread(
        target=_watch_storfuzz_dry_run,
        args=(output_corpus, dry_run_sentinel_path, watcher_stop),
        daemon=True,
    )
    watcher.start()

    try:
        subprocess.check_call(command, cwd=os.environ['OUT'], env=fuzzer_env)
    finally:
        watcher_stop.set()
        watcher.join(timeout=5)
