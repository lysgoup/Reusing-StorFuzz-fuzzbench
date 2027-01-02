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

# bug-benchmark: flags appended to CFLAGS and CXXFLAGS ('flags') or to
# CXXFLAGS only ('cxxflags'), for what clang 15 does differently.
BUG_BENCHMARK_FLAGS = {
    # Compiles its fuzz target without -std; clang 15 defaults to C++14.
    'bug_ninja_c81aa3': {'cxxflags': ['-std=c++17']},
    # Same for its harnesses, which build.sh compiles with $CXX $CXXFLAGS
    # after the CMake build (which sets its own -std).
    'bug_duckdb_cab8be': {'cxxflags': ['-std=c++17']},
    # _freeze_module, run during the build, trips array-bounds in
    # Python/typecache.c and -fno-sanitize-recover stops the build.
    'bug_cpython3_92dbd0': {'flags': ['-fno-sanitize=array-bounds']},
}


def _set_up_bug_benchmark(benchmark):
    """Applies the bug-benchmark settings above to the environment."""
    fixes = BUG_BENCHMARK_FLAGS.get(benchmark, {})
    with open(BUG_BENCHMARK_LIBFUZZER, 'w', encoding='utf-8') as file:
        file.write(BUG_BENCHMARK_LIBFUZZER_SCRIPT.format(LIBFUZZER))
    os.environ['FUZZER_LIB'] = BUG_BENCHMARK_LIBFUZZER
    utils.append_flags('CFLAGS', fixes.get('flags', []))
    utils.append_flags('CXXFLAGS',
                       fixes.get('flags', []) + fixes.get('cxxflags', []))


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

    benchmark = os.getenv('BENCHMARK', '')
    if benchmark.startswith(BUG_BENCHMARK_PREFIX):
        _set_up_bug_benchmark(benchmark)

    utils.build_benchmark()
