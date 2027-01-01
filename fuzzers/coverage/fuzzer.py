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
"""Integration code for clang source-based coverage builds."""

import os
import shutil
import subprocess

from fuzzers import utils


LIBFUZZER = '/usr/lib/libFuzzer.a'

# bug-benchmark: the bug_<project>_<hash6> benchmarks
# (benchmarks/integrate_bug_benchmarks.py) run OSS-Fuzz build scripts of
# today's HEAD, written for a newer clang than this image's clang 15.
# libFuzzer.a here is built against libc++, which a target linked by $CC
# does not bring in: this linker script, their FUZZER_LIB, adds it.
BUG_BENCHMARK_PREFIX = 'bug_'
BUG_BENCHMARK_LIBFUZZER = '/usr/lib/libFuzzer-bug-benchmark.a'
BUG_BENCHMARK_LIBFUZZER_SCRIPT = 'INPUT({} -lc++ -lpthread)\n'
# With 'weak_main', the script names a copy of libFuzzer.a whose main is
# weak, for programs with a main of their own, and in which a weak
# LLVMFuzzerTestOneInput stands in for the one those programs lack.
BUG_BENCHMARK_LIBFUZZER_WEAK_MAIN = '/usr/lib/libFuzzer-weak-main.a'
BUG_BENCHMARK_NO_TARGET_STUB = (
    '__attribute__((weak)) int LLVMFuzzerTestOneInput('
    'const unsigned char *data, unsigned long size) { return 0; }\n')

# bug-benchmark: programs built with coverage that the build runs (osquery's
# protoc, several at once) write their profiles here rather than all to
# default.profraw in the working directory, which crashes them (%m merges,
# under a lock). The measurer sets its own LLVM_PROFILE_FILE.
BUG_BENCHMARK_BUILD_PROFILES = '/tmp/bug-benchmark-build-profiles'

# bug-benchmark: flags appended to CFLAGS and CXXFLAGS ('flags') or to
# CXXFLAGS only ('cxxflags'), for what clang 15 does differently, and
# 'weak_main' (above).
BUG_BENCHMARK_FLAGS = {
    # Compiles its fuzz target without -std; clang 15 defaults to C++14.
    'bug_ninja_c81aa3': {'cxxflags': ['-std=c++17']},
    # Its CMake requires PIE links, which clang 15 does not default to, and
    # it links $LIB_FUZZING_ENGINE into every program it builds, protoc
    # among them, which have a main of their own.
    'bug_osquery_29f0ef': {'flags': ['-fPIC'], 'weak_main': True},
    # _freeze_module, run during the build, trips array-bounds in
    # Python/typecache.c and -fno-sanitize-recover stops the build.
    'bug_cpython3_8eace6': {'flags': ['-fno-sanitize=array-bounds']},
}


def _weak_main_libfuzzer():
    """Returns a copy of libFuzzer.a with a weak main and a weak
    LLVMFuzzerTestOneInput."""
    libfuzzer = BUG_BENCHMARK_LIBFUZZER_WEAK_MAIN
    shutil.copy(LIBFUZZER, libfuzzer)
    subprocess.check_call(['objcopy', '--weaken-symbol=main', libfuzzer])
    stub = libfuzzer + '-no-target.o'
    subprocess.run(['clang', '-x', 'c', '-c', '-O2', '-fPIC', '-', '-o', stub],
                   input=BUG_BENCHMARK_NO_TARGET_STUB.encode(),
                   check=True)
    subprocess.check_call(['ar', 'rs', libfuzzer, stub])
    return libfuzzer


def _set_up_bug_benchmark(benchmark):
    """Applies the bug-benchmark settings above to the environment."""
    fixes = BUG_BENCHMARK_FLAGS.get(benchmark, {})
    libfuzzer = _weak_main_libfuzzer() if fixes.get('weak_main') else LIBFUZZER
    with open(BUG_BENCHMARK_LIBFUZZER, 'w', encoding='utf-8') as file:
        file.write(BUG_BENCHMARK_LIBFUZZER_SCRIPT.format(libfuzzer))
    os.environ['FUZZER_LIB'] = BUG_BENCHMARK_LIBFUZZER
    utils.append_flags('CFLAGS', fixes.get('flags', []))
    utils.append_flags('CXXFLAGS',
                       fixes.get('flags', []) + fixes.get('cxxflags', []))
    os.environ['LLVM_PROFILE_FILE'] = os.path.join(BUG_BENCHMARK_BUILD_PROFILES,
                                                   '%m.profraw')


def build():
    """Build benchmark."""
    cflags = [
        '-fprofile-instr-generate', '-fcoverage-mapping', '-gline-tables-only'
    ]
    utils.append_flags('CFLAGS', cflags)
    utils.append_flags('CXXFLAGS', cflags)

    os.environ['CC'] = 'clang'
    os.environ['CXX'] = 'clang++'
    os.environ['FUZZER_LIB'] = LIBFUZZER

    if not os.getenv('BENCHMARK', '').startswith(BUG_BENCHMARK_PREFIX):
        utils.build_benchmark()
        return
    _set_up_bug_benchmark(os.environ['BENCHMARK'])
    try:
        utils.build_benchmark()
    finally:
        shutil.rmtree(BUG_BENCHMARK_BUILD_PROFILES, ignore_errors=True)
