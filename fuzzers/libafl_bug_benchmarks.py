# Copyright 2026 Google LLC
#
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
"""What the in-process LibAFL fuzzers (libafl_reusing, storfuzz) change to
build a bug_<project>_<hash> benchmark: an OSS-Fuzz project at its HEAD commit
(benchmarks/integrate_bug_benchmarks.py), written for OSS-Fuzz's own compiler
flags and built here with clang 17 and FuzzBench's bug flags."""

import glob
import os
import shutil
import subprocess
import tempfile

from fuzzers import utils

# OSS-Fuzz's base-builder demotes these to warnings for every project; a HEAD
# harness that relies on that (openvpn, wazuh) does not compile with clang 17
# otherwise. -Wno-unknown-warning-option: a project that asks for a warning
# clang 17 does not have (systemd's -Wnonnull-compare) under -Werror.
#
# -fno-sanitize=function: clang 17 checks indirect calls in C too, and
# FuzzBench's bug flags make every UBSan report fatal, so a program that the
# build itself runs dies on its first mismatched callback (php's
# generate_all.php, tdengine's lemon) and no fuzz target is ever linked.
CFLAGS = [
    '-fno-sanitize=function',
    '-Wno-unknown-warning-option',
    '-Wno-error=implicit-function-declaration',
    '-Wno-error=implicit-int',
    '-Wno-error=int-conversion',
    '-Wno-error=incompatible-function-pointer-types',
    '-Wno-error=enum-constexpr-conversion',
    '-Wno-error=deprecated-declarations',
]

# Defined by the fuzzer's runtime archive, which is linked whole, and also by
# some projects: their sanitizer defaults (ruby, mariadb) or a Rust static
# library of their own with its copy of std (monero). Weak in the runtime, the
# project's definition wins and the link no longer fails. The sanitizer options
# that matter are in the runner's ASAN_OPTIONS/UBSAN_OPTIONS, which override
# either default.
RUNTIME_SYMBOLS_TO_WEAKEN = [
    '__asan_default_options',
    '__ubsan_default_options',
    '__lsan_default_options',
    'rust_eh_personality',
]

OBJCOPY = '/usr/bin/llvm-objcopy-17'

# The pinned base-builder's libc++ is an LLVM 15 snapshot without most C++20
# ranges algorithms, which these projects' HEAD uses. They build against clang
# 17's libc++ instead, kept apart in LIBCXX17_DIR: installed where clang 17
# looks first, it would replace the image's libc++ headers for every project
# while the libc++.a that links stays the image's. Static only, so that the
# fuzz target needs nothing at run time.
LIBCXX17_PROJECTS = ('arrow', 'mysql-server', 'poco')
LIBCXX17_DIR = '/opt/libcxx17'
LIBCXX17_PACKAGES = ('libc++-17-dev', 'libc++abi-17-dev')


def is_bug_hunting_benchmark():
    """Whether this is a bug_<project>_<hash> benchmark."""
    return os.environ.get('BENCHMARK', '').startswith('bug_')


def _weaken_runtime_symbols(compiler_dir):
    """Makes RUNTIME_SYMBOLS_TO_WEAKEN weak in the runtime archives that sit
    beside libafl_cc."""
    args = [f'--weaken-symbol={symbol}' for symbol in RUNTIME_SYMBOLS_TO_WEAKEN]
    for archive in glob.glob(os.path.join(compiler_dir, 'lib*.a')):
        subprocess.run([OBJCOPY] + args + [archive], check=True)
        print(f'[bug-benchmark] weakened {RUNTIME_SYMBOLS_TO_WEAKEN} in '
              f'{archive}')


def _weaken_stub_main(stub):
    """Makes main weak in |stub|, the LIB_FUZZING_ENGINE archive. Its object
    also defines the coverage callbacks, so any instrumented program linked
    with LIB_FUZZING_ENGINE pulls it in: a build tool with a main of its own
    (osquery's protoc) then has two. libFuzzer's main does not clash, being
    in an object that only an undefined main pulls in."""
    if stub and os.path.isfile(stub):
        subprocess.run([OBJCOPY, '--weaken-symbol=main', stub], check=True)
        print(f'[bug-benchmark] weakened main in {stub}')


def project():
    """The OSS-Fuzz project of this bug_<project>_<hash> benchmark."""
    return os.environ['BENCHMARK'][len('bug_'):].rsplit('_', 1)[0]


def _install_libcxx17():
    """Unpacks clang 17's libc++ headers and static libraries into
    LIBCXX17_DIR, from the apt.llvm.org packages the builder has clang from."""
    with tempfile.TemporaryDirectory() as temp_dir:
        subprocess.run(['apt-get', 'update'], check=True)
        subprocess.run(['apt-get', 'download'] + list(LIBCXX17_PACKAGES),
                       cwd=temp_dir,
                       check=True)
        unpacked = os.path.join(temp_dir, 'root')
        for deb in glob.glob(os.path.join(temp_dir, '*.deb')):
            subprocess.run(['dpkg', '-x', deb, unpacked], check=True)
        llvm_dir = os.path.join(unpacked, 'usr/lib/llvm-17')
        shutil.copytree(os.path.join(llvm_dir, 'include'),
                        os.path.join(LIBCXX17_DIR, 'include'))
        os.makedirs(os.path.join(LIBCXX17_DIR, 'lib'))
        for lib in ('libc++.a', 'libc++abi.a'):
            shutil.copy(os.path.join(llvm_dir, 'lib', lib),
                        os.path.join(LIBCXX17_DIR, 'lib', lib))


def _use_libcxx17(env):
    """Builds C++ in |env| against LIBCXX17_DIR."""
    if not os.path.isdir(LIBCXX17_DIR):
        _install_libcxx17()
    utils.append_flags(
        'CXXFLAGS',
        # -nostdinc++ leaves -stdlib=libc++ unused when compiling, and the
        # warning about that fails flag checks such as mysql-server's.
        [
            '-nostdinc++', '-isystem', f'{LIBCXX17_DIR}/include/c++/v1',
            '-Wno-unused-command-line-argument'
        ],
        env)
    env['LIBRARY_PATH'] = f'{LIBCXX17_DIR}/lib:{env["LIBRARY_PATH"]}'
    print(f'[bug-benchmark] building against the libc++ in {LIBCXX17_DIR}')


def set_up_build(env, weaken_stub_main=True):
    """Sets CFLAGS/CXXFLAGS/LDFLAGS in |env|, whose CC is libafl_cc, for a bug
    benchmark; also changes the fuzzer's runtime archives. |weaken_stub_main|
    is for a fuzzer whose compiler leaves the program's main as it is: StorFuzz
    weakens that main itself, its stub's strong main then being the one that
    links (and, with CONFIGURE set, calls the program's)."""
    # No -std: these projects pick their own, mostly C++17 or later, and some
    # hand CXXFLAGS to the C compiler, which rejects one.
    flags = ['--libafl'] + CFLAGS
    utils.append_flags('CFLAGS', flags, env)
    utils.append_flags('CXXFLAGS', flags, env)
    utils.append_flags('LDFLAGS', ['--libafl'], env)
    # libc++ is in /usr/local/lib, which GNU ld searches by itself and lld does
    # not: a project that links with -fuse-ld=lld (flatbuffers, imagemagick,
    # llvm, mysql-server) fails on -lc++ otherwise.
    env['LIBRARY_PATH'] = ':'.join(
        filter(None, ['/usr/local/lib', env.get('LIBRARY_PATH')]))
    _weaken_runtime_symbols(os.path.dirname(env['CC']))
    if weaken_stub_main:
        _weaken_stub_main(env.get('FUZZER_LIB'))
    if project() in LIBCXX17_PROJECTS:
        _use_libcxx17(env)
