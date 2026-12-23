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
"""Integration code for the reusing scanner.

Not a fuzzer: a trial scans its seed corpus once with taint_scan and ends.
The scan cache -- value_pool.dict, unsolved_condition and one .dtaint per
seed -- is what a reusing fuzzer later reads with -r. It is written to
  {EXPERIMENT_FILESTORE}/{EXPERIMENT}/taint_scan/{BENCHMARK}/trial-{TRIAL_ID}
and not to the output corpus, which the runner snapshots and measures.

The .dtaint keys are the seed filenames the runner hands the trial: the custom
corpus renamed to each file's sha1 (runner._clean_seed_corpus), which a later
fuzzing trial over the same corpus sees identically.

Run with trials: 1. The scan opts into the runner's dry-run protocol and never
reports it finished, so no fuzzing cycles are counted and max_cycles cannot
cut it short; max_total_time still bounds it.
"""

import os
import shutil
import subprocess
from pathlib import Path

from fuzzers import utils
# The per-benchmark uninstrumented-symbol tables found for the angora builds
# apply unchanged: same LLVM 11 DFSan, same benchmarks.
from fuzzers.angora import fuzzer as angora_fuzzer

SCANNER_BIN = '/reusing-scanner/bin'
SCANNER_TOOLS = '/reusing-scanner/tools'
ABILIST_PATH = '/tmp/reusing_scanner_abilist.txt'

# System-package static archives a benchmark links (-Wl,-Bstatic), which ldd on
# the fast binary cannot see. They are uninstrumented, so the taint build --
# its configure link tests included -- must not rename their symbols to dfs$*.
_SYSTEM_LIB_DIR = '/usr/lib/x86_64-linux-gnu'
_STATIC_SYSTEM_LIBS = {
    'proj4_proj_crs_to_crs_fuzzer':
        ['libssl.a', 'libcrypto.a', 'libsqlite3.a', 'libz.a'],
}

# Libraries already covered by Angora's built-in abilists. libc++ and libc++abi
# are in it because the taint build links the scanner's own DFSan-instrumented
# copies: marking the system .so's symbols uninstrumented split one C++ runtime
# in two -- the target's __cxa_throw/__cxa_allocate_exception/__cxa_begin_catch
# went to the uninstrumented libc++abi.so while the personality routine was the
# instrumented copy, so every thrown exception crashed in can_catch (bloaty: 35
# of 16,243 seeds scanned, the ones that never throw).
_ABILIST_SKIP = {
    'libgcc_s.so', 'libstdc++.so', 'libc.so', 'libm.so', 'libpthread.so',
    'libdl.so', 'librt.so', 'ld-linux-x86-64.so', 'libc++.so', 'libc++abi.so'
}


# glibc functions newer than clang 11's built-in DFSan abilist. Without an
# entry the taint build calls dfs$<name>, which nothing defines: libc++'s
# condition_variable uses pthread_cond_clockwait (glibc 2.30), and
# -D_FORTIFY_SOURCE turns explicit_bzero into __explicit_bzero_chk.
_COMMON_DISCARD_SYMBOLS = ('pthread_cond_clockwait', '__explicit_bzero_chk')


def _ldd_paths(binary):
    """Paths of every shared library |binary| loads at run time (ldd: the
    whole closure, dependencies of dependencies included)."""
    result = subprocess.run(['ldd', binary],
                            capture_output=True,
                            text=True,
                            check=False)
    paths = []
    for line in result.stdout.splitlines():
        # "libz.so.1 => /lib/x86_64-linux-gnu/libz.so.1 (0x...)"
        parts = line.split('=>')
        if len(parts) != 2:
            continue
        path = parts[1].split('(')[0].strip()
        if path and os.path.isfile(path):
            paths.append(path)
    return paths


def _in_dir(path, directory):
    return os.path.realpath(path).startswith(os.path.realpath(directory) + '/')


_SYSTEM_SO_DIRS = ('/lib/x86_64-linux-gnu', '/usr/lib/x86_64-linux-gnu')


def _system_copy(path):
    """The system library |path| is a copy of, or None."""
    for directory in _SYSTEM_SO_DIRS:
        candidate = os.path.join(directory, os.path.basename(path))
        if os.path.isfile(candidate):
            return candidate
    return None


def _linked_libraries(binary, out):
    """Uninstrumented shared libraries |binary| loads at run time.

    A library under |out| the benchmark built itself (systemd's
    libsystemd-shared: no system library of that name) is left out, since the
    taint build instruments it. A library under |out| that is a copy of a
    system one stays, as that system library: systemd's build copies libmount,
    libcap, libblkid, ... into $OUT/src/shared beside libsystemd-shared.
    """
    libs = []
    for path in _ldd_paths(binary):
        base = os.path.basename(path).split('.so')[0] + '.so'
        if base in _ABILIST_SKIP:
            continue
        if _in_dir(path, out):
            path = _system_copy(path)
            if path is None:
                continue
        if path not in libs:
            libs.append(path)
    return libs


def _keep_fast_libraries(fast_binary, out):
    """Give the fast binary its own copy of the shared libraries the benchmark
    built into |out|.

    The taint build writes the same libraries to the same paths (systemd:
    $OUT/src/shared/libsystemd-shared-251.so, found through the fuzzer's
    RUNPATH $ORIGIN/src/shared), so without this the fast binary would load the
    DFSan-instrumented copy and die at once on __dfsan_retval_tls, with
    taint_scan waiting for its forkserver forever. The copies go to
    $OUT/fast_libs (they find each other there through their own RUNPATH
    $ORIGIN) and the fast binary's RUNPATH is pointed at it.
    """
    libs = [p for p in _ldd_paths(fast_binary) if _in_dir(p, out)]
    if not libs:
        return
    keep_dir = os.path.join(out, 'fast_libs')
    os.makedirs(keep_dir, exist_ok=True)
    for path in libs:
        shutil.copy2(path, os.path.join(keep_dir, os.path.basename(path)))
    subprocess.run(['patchelf', '--set-rpath', '$ORIGIN/fast_libs', fast_binary],
                   check=True)
    print(f'[reusing-scanner] fast binary loads {len(libs)} libs from $OUT; '
          f'kept in {keep_dir}: {[os.path.basename(p) for p in libs]}')


def generate_abilist(fast_binary, out):
    """DFSan abilist for the taint build.

    Discard for every shared library the fast build actually loads -- those
    stay uninstrumented, so their symbols must not be renamed to dfs$*. Only
    the loaded ones: a system copy of a library the benchmark also builds from
    source (zlib, libxml2, ...) must not mark the instrumented copy's symbols
    uninstrumented. Then the angora tables for what links statically from
    system packages or assembly. Must run while the fast build's libraries are
    still in |out|, so that ldd follows them to their system dependencies.
    """
    gen_script = os.path.join(SCANNER_TOOLS, 'gen_library_abilist.sh')
    benchmark = os.environ['BENCHMARK']
    libs = _linked_libraries(fast_binary, out)
    for archive in _STATIC_SYSTEM_LIBS.get(benchmark, []):
        path = os.path.join(_SYSTEM_LIB_DIR, archive)
        if os.path.isfile(path):
            libs.append(path)
        else:
            print(f'[reusing-scanner] WARNING: {path} listed for {benchmark} '
                  'does not exist; skipped.')

    with open(ABILIST_PATH, 'w') as out_f:
        out_f.write('# glibc functions missing from the built-in abilist\n')
        for symbol in _COMMON_DISCARD_SYMBOLS:
            out_f.write(f'fun:{symbol}=uninstrumented\n'
                        f'fun:{symbol}=discard\n')
        for lib in libs:
            result = subprocess.run([gen_script, lib, 'discard'],
                                    capture_output=True,
                                    text=True,
                                    timeout=60,
                                    check=False)
            out_f.write(f'# {lib}\n{result.stdout}\n')

        for abilist_path in angora_fuzzer.BENCHMARK_TO_ABILISTS.get(
                benchmark, []):
            if not abilist_path.exists():
                print(f'[reusing-scanner] WARNING: {abilist_path} listed for '
                      f'{benchmark} does not exist; skipped.')
                continue
            out_f.write(f'# {abilist_path}\n{abilist_path.read_text()}\n')

        inline = angora_fuzzer._append_inline_abilist(out_f, benchmark)  # pylint: disable=protected-access

    print(f'[reusing-scanner] abilist {ABILIST_PATH}: discard for '
          f'{len(libs)} linked libs {libs}, {inline} inline symbols')
    return ABILIST_PATH


def build():
    """Build the benchmark twice with the scanner's angora-clang: fast, then
    taint."""
    fuzz_target = utils.get_config_value('fuzz_target')
    out = os.environ['OUT']

    base_env = os.environ.copy()
    base_env['CC'] = f'{SCANNER_BIN}/angora-clang'
    base_env['CXX'] = f'{SCANNER_BIN}/angora-clang++'
    base_env['LD'] = f'{SCANNER_BIN}/angora-clang'
    # Let angora-clang manage its own flags; clear FuzzBench defaults -- all
    # but FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION, which every fuzzing arm
    # builds with. Without it the scanned binary is not the fuzzed one:
    # openthread keeps its UDP checksum and MAC/MLE decryption (seed packets
    # never reach CoAP), libxml2 randomizes its hash seed, and libjpeg-turbo
    # does not compile (cdjpeg.h's max_pixels).
    base_env['CFLAGS'] = '-DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION'
    base_env['CXXFLAGS'] = '-DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION'
    base_env['ANGORA_PASS_LOG_DIR'] = out

    # --- fast binary ---
    fast_env = base_env.copy()
    fast_env['USE_FAST'] = '1'
    fast_env['FUZZER_LIB'] = '/libfuzzer-harness-fast.a'
    print('[build] Building fast binary')
    out_before = set(os.listdir(out))
    with utils.restore_directory(os.environ['SRC']):
        utils.build_benchmark(fast_env)
    fast_binary = os.path.join(out, fuzz_target + '.fast')
    shutil.move(os.path.join(out, fuzz_target), fast_binary)
    # Both need the fast build's libraries still in $OUT.
    abilist = generate_abilist(fast_binary, out)
    _keep_fast_libraries(fast_binary, out)

    # Remove what the first build added to $OUT so the second build.sh does
    # not trip on already-existing paths (e.g. mkdir /out/seeds/).
    for item in os.listdir(out):
        if item in out_before or item in (fuzz_target + '.fast',
                                          'cmpid_fast.txt', 'cmpid_fast.map',
                                          'fast_libs'):
            continue
        item_path = os.path.join(out, item)
        if os.path.isdir(item_path):
            shutil.rmtree(item_path)
        else:
            os.remove(item_path)

    # --- taint binary ---
    taint_env = base_env.copy()
    taint_env['USE_TRACK'] = '1'
    taint_env['FUZZER_LIB'] = '/libfuzzer-harness-taint.a'
    taint_env['ANGORA_TAINT_RULE_LIST'] = abilist
    print('[build] Building taint binary')
    # The builder image's /usr/local/lib/libc++{,abi}.a conflict with the
    # DFSan-instrumented libc++ the track link brings; hide them meanwhile.
    conflicting_libs = ['/usr/local/lib/libc++.a', '/usr/local/lib/libc++abi.a']
    renamed = []
    for lib in conflicting_libs:
        if os.path.exists(lib):
            os.rename(lib, lib + '.bak')
            renamed.append(lib)
    try:
        utils.build_benchmark(taint_env)
    finally:
        for lib in renamed:
            os.rename(lib + '.bak', lib)
    shutil.move(os.path.join(out, fuzz_target),
                os.path.join(out, fuzz_target + '.taint'))
    # The pass's cmpid -> source map of the taint build, where taint_scan
    # looks for it (beside the track binary) to write the scan's
    # cmpid_map.tsv.
    shutil.move(os.path.join(out, 'cmpid_track.map'),
                os.path.join(out, fuzz_target + '.taint.cmpid.map'))

    shutil.copy(f'{SCANNER_BIN}/taint_scan', os.path.join(out, 'taint_scan'))
    shutil.copy(ABILIST_PATH, os.path.join(out, 'reusing_scanner_abilist.txt'))

    # The runner finds the target under its canonical name; fuzz() derives
    # .fast/.taint from it.
    shutil.copy(fast_binary, os.path.join(out, fuzz_target))


def _scan_output_dir():
    filestore = os.environ['EXPERIMENT_FILESTORE']
    experiment = os.environ['EXPERIMENT']
    benchmark = os.environ['BENCHMARK']
    trial_id = os.environ['TRIAL_ID']
    return Path(filestore) / experiment / 'taint_scan' / benchmark / \
        f'trial-{trial_id}'


def fuzz(input_corpus, output_corpus, target_binary):
    """Scan |input_corpus| once. |output_corpus| keeps the seeds the runner
    copied in, so the measured corpus is the scanned one."""
    del output_corpus  # The scan writes to the filestore instead.
    out = os.environ['OUT']
    scan_dir = _scan_output_dir()
    scan_dir.mkdir(parents=True, exist_ok=True)

    for name in ('cmpid_fast.txt', 'cmpid_track.txt',
                 'reusing_scanner_abilist.txt'):
        if os.path.exists(os.path.join(out, name)):
            shutil.copy(os.path.join(out, name), scan_dir / name)

    # Opt into the runner's dry-run wait and never post its sentinel: the
    # runner then counts no cycles while the scan runs, and moves straight to
    # its final sync and runner_done once this returns.
    dry_run_opt_in_path, _ = angora_fuzzer._get_dry_run_paths()  # pylint: disable=protected-access
    Path(dry_run_opt_in_path).touch()

    command = [
        os.path.join(out, 'taint_scan'),
        '-i', input_corpus,
        '-o', str(scan_dir),
        '-t', target_binary + '.taint',
        '--',
        target_binary + '.fast', '@@',
    ]  # yapf: disable
    print(f'[reusing-scanner] Seeds: {input_corpus} '
          f'({len(os.listdir(input_corpus))} files)')
    print(f'[reusing-scanner] Output: {scan_dir}')
    print(f'[reusing-scanner] Running: {" ".join(command)}')
    env = os.environ.copy()
    env['RUST_LOG'] = env.get('RUST_LOG', 'info')
    result = subprocess.run(command, env=env, check=False)
    print(f'[reusing-scanner] taint_scan exited with {result.returncode}; '
          f'{len(list(scan_dir.glob("*.dtaint")))} .dtaint written')
