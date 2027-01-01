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

import glob
import os
import re
import resource
import shutil
import subprocess
import sys
import tempfile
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
    # The fuzzers link -l:libicu*.a; configure also links readline.
    'bug_postgresql_dee477':
        ['libicui18n.a', 'libicuuc.a', 'libicudata.a', 'libreadline.so'],
    # Only configure links it (--enable-plugin-auth-pam); the fuzzers do not.
    'bug_openvpn_730aac': ['libpam.so'],
    # Too many functions for the taint build to learn in _MAX_TAINT_BUILDS:
    # GNU ld names a few per object and then says "more undefined references".
    'bug_freerdp_e6bf43': ['libssl.a', 'libcrypto.a'],
    'bug_mariadb_d38f97': ['libssl.a', 'libcrypto.a'],
    # OpenSSL and Boost, which its Dockerfile builds into /usr/local.
    'bug_monero_83d90c': ['/usr/local/lib/' + lib for lib in (
        'libssl.a', 'libcrypto.a', 'libboost_chrono.a', 'libboost_date_time.a',
        'libboost_filesystem.a', 'libboost_locale.a',
        'libboost_program_options.a', 'libboost_regex.a',
        'libboost_serialization.a', 'libboost_system.a', 'libboost_thread.a')],
    'bug_pybind11_a348fd': [
        '/usr/local/lib/python3.10/config-3.10-x86_64-linux-gnu/'
        'libpython3.10.a'
    ],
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


# --- bug_ benchmarks: OSS-Fuzz projects at HEAD, written for clang 15+ ---
#
# Their build systems pass -W options clang 11 does not know, which -Werror
# turns into errors (assimp, rapidjson), and narrow in constexpr-if conditions,
# which only clang 11 rejects (duckdb).
_BUG_BENCHMARK_CFLAGS = ' -Wno-unknown-warning-option'
_BUG_BENCHMARK_CXXFLAGS = _BUG_BENCHMARK_CFLAGS + ' -Wno-c++11-narrowing'
# They also assume the gnu++17 default of clang 16+ (ninja: std::optional);
# clang 11 defaults to gnu++14. A wrapper rather than CXXFLAGS, so that the
# option comes first and a -std of the project's own still wins, and so that
# it never reaches a C compile.
_CXX17_WRAPPER = '/usr/local/bin/angora-clang++-gnu17'

# How often the taint build of a bug_ benchmark may run. Each failed link names
# the uninstrumented functions the abilist lacks -- assembly (zstd, libsodium,
# openssl), system static archives and libraries only a test program links
# (libevent, janus-gateway, wazuh) -- and the next run has them.
_MAX_TAINT_BUILDS = 4
_TAINT_LOG_PATH = '/tmp/reusing_scanner_taint_build.log'
# dfs$<name>: an uninstrumented function called as if instrumented.
# __wrap_<name>: a -Wl,--wrap wrapper that the uninstrumented runtime must
# reach under its own name (uwebsockets). The closing quote keeps out names
# that parallel linkers cut short by writing over each other. lld says
# "undefined symbol: <name>", one name to a line (flatbuffers).
_UNDEFINED_REGEX = re.compile(
    r"undefined reference to `(?:dfs\$([A-Za-z_][\w.]*)|(__wrap_\w+))'"
    r"|undefined (?:hidden )?symbol: (?:dfs\$([A-Za-z_][\w.]*)|(__wrap_\w+))$",
    re.MULTILINE)

# --- bug_ benchmarks the scanner did not build before: what each one needs ---
#
# Only the benchmarks listed here get any of it; one not listed takes the same
# path as before. Every listed one gets the base fixes, which make the taint
# build see what the fast build saw:
#  * glibc functions the scanner's rules do not list are marked
#    uninstrumented. Without that a configure/CMake link test of the taint
#    build fails on dfs$<name> where the fast build's passed, and the two
#    builds disagree about the system (php: no reallocarray, so php_glob.c
#    defines its own and clashes with stdlib.h).
#  * std::filesystem is marked uninstrumented: the taint link takes it from
#    the clang 11 package's plain libc++.a, as the scanner's instrumented
#    libc++ has none, and a CMake check of the taint build that links it
#    failed where the fast build's passed (freerdp).
#  * ccache is off. It keys on the command line, not on USE_FAST/USE_TRACK, so
#    the taint build got the fast build's objects (freerdp: __angora_* of the
#    fast runtime undefined in the taint link).
#  * $WORK is restored after the fast build, as $SRC is, so that a build
#    directory there starts empty again (opencv's $WORK/build-address).
# The keys of an entry add, for that benchmark:
#  link_flags: given to angora-clang{,++} when it links (postgresql: the system
#    static ICU needs libstdc++; monero: its Rust library and the scanner's
#    runtime both define rust_eh_personality; tdengine: linked by
#    angora-clang++, whose fast link adds no -lrt).
#  flags: given to angora-clang{,++} last, every time, for a build that sets
#    its compiler flags itself instead of taking CFLAGS/CXXFLAGS (rapidjson's
#    CMAKE_CXX_FLAGS: -Wno-error=<options clang 11 does not know> with
#    -Werror).
#  hide_openmp: the clang 11 package's libomp is hidden while building, so the
#    project finds no OpenMP, as under the OSS-Fuzz clang, which has none
#    (imagemagick, llamacpp: -fopenmp objects linked without -fopenmp).
#  env: set for both builds (php: MAKEFLAGS=BUILD_CC=clang, so the generator
#    the build runs is native; instrumented for the taint build it ran for
#    hours; vlc: an autoconf result the fast build found).
#  stack_mb: the stack limit of the builds, for a program of the project that
#    the build runs and that overflows the default 8 MiB once instrumented
#    (cpython's _freeze_module, llvm's tblgen).
#  fast_programs: programs the fast build installs and the taint build runs;
#    the taint build finds the fast build's copies first on its PATH, as an
#    instrumented one dies under DFSan (libphonenumber's protoc: "unsupported
#    indirect call to vararg function open"). Glob patterns; osquery's, built
#    in its build tree, it names by their copies' path in its build.sh.
#  abilist: lines added to the abilist (osquery: libdevmapper's versioned
#    functions, named *_v1_02_* and *_base, stay uninstrumented, as DFSan
#    renaming them rewrites their .symver into "dfs$ name@VERSION", which
#    does not assemble; and libaudit is not instrumented, as the taint build
#    otherwise leaves its functions, defined as aliases, under neither
#    name).
#  taint_builds: how often the taint build may run instead of
#    _MAX_TAINT_BUILDS, for one that links many system libraries, a few of
#    whose functions each failed link names (freerdp: X11, ffmpeg, ICU, ...).
#  weak_main: the harness's main is made weak, so that a program of the
#    project with its own main still links (osquery's protoc gets the fuzzing
#    engine library as well).
_BUG_BENCHMARK_FIXES = {
    'bug_arrow_24c34b': {},
    'bug_capstone_111bc1': {},
    'bug_coturn_ccfeaa': {},
    # SANITIZER=address would make its build.sh configure with ASan, which
    # angora-clang cannot link: every configure link test fails.
    'bug_cpython3_8eace6': {'env': {'SANITIZER': 'none'}, 'stack_mb': 256},
    # Clang 11's thread safety analysis does not follow a deferred lock.
    'bug_duckdb_1855fd': {'flags': '-Wno-thread-safety-analysis'},
    'bug_flatbuffers_0eece1': {},
    'bug_freerdp_e6bf43': {'taint_builds': 10},
    'bug_git_dec13a': {},
    'bug_imagemagick_b2a132': {'hide_openmp': True},
    'bug_janus-gateway_0ff90f': {},
    'bug_json_8b44d8': {},
    'bug_leveldb_294655': {},
    'bug_libphonenumber_48eba2': {'fast_programs': ['/usr/local/bin/protoc']},
    'bug_libsodium_790619': {},
    'bug_llamacpp_a1798c': {'hide_openmp': True},
    # SANITIZER=address would make it build LLVM with ASan, under which the
    # instrumented tblgen its build runs crashes.
    'bug_llvm_8f6f63': {'env': {'SANITIZER': 'none'},
                        'fast_programs': ['/src/build/bin/*-tblgen'],
                        'stack_mb': 256},
    'bug_mariadb_d38f97': {'taint_builds': 10},
    'bug_monero_83d90c': {'link_flags': '-Wl,--allow-multiple-definition',
                          'taint_builds': 10},
    'bug_ninja_c81aa3': {},
    'bug_opencv_da5593': {},
    'bug_openssl_6bff03': {},
    'bug_openvpn_730aac': {},
    'bug_osquery_29f0ef': {
        'fast_programs': [
            '/src/osquery/build/libs/src/grpc/**/' + program
            for program in ('protoc', 'grpc_cpp_plugin')
        ],
        'abilist': [f'fun:dm_*_{suffix}={kind}'
                    for suffix in ('v1_0[0-9]_*', 'base')
                    for kind in ('uninstrumented', 'discard')] +
                   ['src:*/libaudit/src/*=skip'],
        'taint_builds': 10,
        'weak_main': True,
    },
    'bug_pcl_5d67c6': {},
    'bug_php_cca7f6': {'env': {'MAKEFLAGS': 'BUILD_CC=clang'}},
    # By path: angora-clang++ drops -lstdc++.
    # The libpq it builds exports only its plain names: the taint link learns
    # those a few at a time.
    'bug_postgresql_dee477': {
        'link_flags': '/usr/lib/x86_64-linux-gnu/libstdc++.so.6',
        'taint_builds': 10,
    },
    'bug_pybind11_a348fd': {},
    'bug_radare2_7cb654': {},
    'bug_rapidjson_297637': {'flags': '-Wno-unknown-warning-option'},
    'bug_sqlite3_aa5734': {},
    'bug_tdengine_e31c91': {'link_flags': '-lrt'},
    'bug_thrift-cpp_60b518': {},
    'bug_uwebsockets_05e6c8': {},
    # The taint build's configure found no png_set_alpha_mode in -lpng where
    # the fast build's did, and left libpng_plugin out.
    'bug_vlc_c71895': {'env': {'ac_cv_lib_png_png_set_alpha_mode': 'yes'}},
    'bug_wazuh_89f2b8': {},
    'bug_zstd_960cfc': {},
}

_GLIBC_DIR = '/lib/x86_64-linux-gnu'
_GLIBC_LIBS = ('libc.so.6', 'libm.so.6', 'libpthread.so.0', 'librt.so.1',
               'libdl.so.2', 'libresolv.so.2', 'libutil.so.1')
_SCANNER_RULES = ('angora_abilist.txt', 'dfsan_abilist.txt')
_RULE_REGEX = re.compile(r'^fun:([^=\s]+)=(\w+)', re.MULTILINE)
_OPENMP_FILES = ('/clang+llvm/lib/libomp.so', '/clang+llvm/lib/libiomp5.so',
                 '/clang+llvm/lib/libgomp.so', '/clang+llvm/lib/libomp.a',
                 '/clang+llvm/lib/clang/11.1.0/include/omp.h')
_LINK_WRAPPER_DIR = '/usr/local/bin/reusing-scanner-link'
_FAST_PROGRAMS_DIR = '/usr/local/bin/reusing-scanner-fast-programs'


def _bug_benchmark_fixes():
    """The entry of _BUG_BENCHMARK_FIXES for this benchmark, or None."""
    return _BUG_BENCHMARK_FIXES.get(os.environ.get('BENCHMARK', ''))


def _glibc_abilist_lines():
    """Abilist lines for the glibc functions the scanner's rules leave out:
    uninstrumented and discard for one they do not name at all, uninstrumented
    for one they name only as custom (reallocarray, whose __dfsw_ wrapper the
    runtime has)."""
    rules = {}
    for name in _SCANNER_RULES:
        text = Path(SCANNER_BIN, 'rules', name).read_text(errors='replace')
        for function, kind in _RULE_REGEX.findall(text):
            rules.setdefault(function, set()).add(kind)
    functions = set()
    for lib in _GLIBC_LIBS:
        path = os.path.join(_GLIBC_DIR, lib)
        if not os.path.exists(path):
            continue
        result = subprocess.run(['nm', '-D', '--defined-only', path],
                                capture_output=True,
                                text=True,
                                check=False)
        for line in result.stdout.splitlines():
            parts = line.split()
            if len(parts) == 3 and parts[1] in ('T', 'W', 'i'):
                functions.add(parts[2].split('@')[0])
    lines = []
    for function in sorted(functions):
        kinds = rules.get(function)
        if kinds is None:
            lines += [f'fun:{function}=uninstrumented', f'fun:{function}=discard']
        elif 'uninstrumented' not in kinds:
            lines.append(f'fun:{function}=uninstrumented')
    return lines


_CLANG_LIBCXX = '/clang+llvm/lib/libc++.a'


def _libcxx_filesystem_abilist_lines():
    """Abilist lines for the std::filesystem functions of _CLANG_LIBCXX."""
    result = subprocess.run(['nm', '--defined-only', _CLANG_LIBCXX],
                            capture_output=True,
                            text=True,
                            check=False)
    functions = sorted({
        parts[2]
        for parts in (line.split() for line in result.stdout.splitlines())
        if len(parts) == 3 and parts[1] == 'T' and
        '__fs10filesystem' in parts[2]
    })
    return [
        line for function in functions
        for line in (f'fun:{function}=uninstrumented', f'fun:{function}=discard')
    ]


def _write_link_wrapper(name, command, flags, link_flags):
    """A compiler wrapper at _LINK_WRAPPER_DIR/|name| that runs |command|
    with |flags| last and, when it links, |link_flags| after them."""
    os.makedirs(_LINK_WRAPPER_DIR, exist_ok=True)
    path = os.path.join(_LINK_WRAPPER_DIR, name)
    with open(path, 'w', encoding='utf-8') as wrapper:
        wrapper.write('#!/bin/bash\n'
                      'for arg in "$@"; do\n'
                      '  case "$arg" in\n'
                      f'    -c|-E|-S|-M|-MM) exec {command} "$@" {flags} ;;\n'
                      '  esac\n'
                      'done\n'
                      f'exec {command} "$@" {flags} {link_flags}\n')
    os.chmod(path, 0o755)
    return path


def _copy_fast_programs():
    """Copies the fast build's programs that the benchmark's fast_programs
    name (glob patterns) to _FAST_PROGRAMS_DIR, before the build tree they
    may be in is restored."""
    for pattern in (_bug_benchmark_fixes() or {}).get('fast_programs', []):
        programs = [
            path for path in glob.glob(pattern, recursive=True)
            if os.path.isfile(path) and os.access(path, os.X_OK)
        ]
        if not programs:
            raise RuntimeError(f'fast build made no {pattern}')
        os.makedirs(_FAST_PROGRAMS_DIR, exist_ok=True)
        for program in programs:
            shutil.copy2(program, _FAST_PROGRAMS_DIR)


def _weak_main_copy(archive):
    """A copy of the harness |archive| with main weak, and its reference to
    the fuzz target too: the taint harness also defines symbols that the
    instrumented code of every program uses, so it is linked into programs
    with no fuzz target, which keep their own main."""
    copy = archive[:-len('.a')] + '-weak-main.a'
    subprocess.run(['objcopy', '--weaken-symbol=main', archive, copy],
                   check=True)
    stub = archive[:-len('.a')] + '-no-target.o'
    subprocess.run(['clang', '-x', 'c', '-c', '-O2', '-fPIC', '-', '-o', stub],
                   input=_NO_TARGET_STUB,
                   text=True,
                   check=True)
    subprocess.run(['ar', 'rs', copy, stub], check=True)
    return copy


# Weak fuzz targets, for a program that the weak-main harness is linked into
# but which has none; a fuzzer's own definition wins.
_NO_TARGET_STUB = '''
__attribute__((weak)) int LLVMFuzzerTestOneInput(const char *d, long n) {
  return 0;
}
__attribute__((weak)) int dfs_target(const char *d, long n)
    __asm__("dfs$LLVMFuzzerTestOneInput");
int dfs_target(const char *d, long n) { return 0; }
'''


def _hide_files(paths):
    """Renames each of |paths| that exists; returns the renamed ones."""
    hidden = []
    for path in paths:
        for match in sorted(Path(path).parent.glob(Path(path).name + '*')):
            if match.suffix == '.hidden-by-scanner':
                continue
            os.rename(match, str(match) + '.hidden-by-scanner')
            hidden.append(str(match))
    return hidden


def _unhide_files(hidden):
    for path in hidden:
        os.rename(path + '.hidden-by-scanner', path)


def _is_bug_hunting_benchmark():
    return os.environ.get('BENCHMARK', '').startswith('bug_')


def _write_cxx17_wrapper():
    with open(_CXX17_WRAPPER, 'w', encoding='utf-8') as wrapper:
        wrapper.write('#!/bin/sh\n'
                      f'exec {SCANNER_BIN}/angora-clang++ -std=gnu++17 "$@"\n')
    os.chmod(_CXX17_WRAPPER, 0o755)
    return _CXX17_WRAPPER


def _build_logged(env, log_path):
    """utils.build_benchmark with its output also written to |log_path|."""
    sys.stdout.flush()
    sys.stderr.flush()
    saved = os.dup(1), os.dup(2)
    with subprocess.Popen(['tee', log_path], stdin=subprocess.PIPE) as tee:
        os.dup2(tee.stdin.fileno(), 1)
        os.dup2(tee.stdin.fileno(), 2)
        try:
            utils.build_benchmark(env)
        finally:
            sys.stdout.flush()
            sys.stderr.flush()
            os.dup2(saved[0], 1)
            os.dup2(saved[1], 2)
            os.close(saved[0])
            os.close(saved[1])
            tee.stdin.close()


def _missing_from_abilist(log_path, abilist):
    """Functions the failed taint build in |log_path| needs uninstrumented and
    |abilist| does not list yet."""
    with open(log_path, errors='replace') as log:
        found = {
            next(name for name in names if name)
            for names in _UNDEFINED_REGEX.findall(log.read())
        }
    with open(abilist, encoding='utf-8') as handle:
        listed = handle.read()
    return sorted(s for s in found if f'fun:{s}=uninstrumented\n' not in listed)


def _remove_new(directory, before):
    """Removes what was added to |directory| since its listing |before|."""
    for item in set(os.listdir(directory)) - before:
        item_path = os.path.join(directory, item)
        if os.path.isdir(item_path) and not os.path.islink(item_path):
            shutil.rmtree(item_path)
        else:
            os.remove(item_path)


def _build_taint_learning_abilist(env, abilist, out):
    """Taint build of a bug_ benchmark: built again, from clean sources, for
    as long as a failed link names functions to add to |abilist|."""
    src = os.environ['SRC']
    # Usually the project's checkout under |src|, where build.sh expects to
    # start.
    cwd = os.getcwd()
    out_before = set(os.listdir(out))
    with tempfile.TemporaryDirectory() as temp_dir:
        backup = os.path.join(temp_dir, 'src')
        shutil.copytree(src, backup, symlinks=True)
        work = os.environ.get('WORK')
        work_backup = None
        if _bug_benchmark_fixes() is not None and work and os.path.isdir(work):
            work_backup = os.path.join(temp_dir, 'work')
            shutil.copytree(work, work_backup, symlinks=True)
        max_builds = (_bug_benchmark_fixes() or
                      {}).get('taint_builds', _MAX_TAINT_BUILDS)
        for attempt in range(1, max_builds + 1):
            try:
                _build_logged(env, _TAINT_LOG_PATH)
                return
            except subprocess.CalledProcessError:
                missing = _missing_from_abilist(_TAINT_LOG_PATH, abilist)
                if not missing or attempt == max_builds:
                    raise
            print(f'[reusing-scanner] taint build {attempt} failed; adding '
                  f'{len(missing)} uninstrumented functions to the abilist '
                  f'and building again: {missing}')
            with open(abilist, 'a', encoding='utf-8') as handle:
                handle.write(f'# learned from taint build {attempt}\n')
                for symbol in missing:
                    handle.write(f'fun:{symbol}=uninstrumented\n'
                                 f'fun:{symbol}=discard\n')
            _remove_new(out, out_before)
            os.chdir('/')
            shutil.rmtree(src)
            shutil.copytree(backup, src, symlinks=True)
            if work_backup is not None:
                shutil.rmtree(work, ignore_errors=True)
                shutil.copytree(work_backup, work, symlinks=True)
            os.chdir(cwd)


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
        if _bug_benchmark_fixes() is not None:
            glibc_lines = _glibc_abilist_lines()
            glibc_lines += _libcxx_filesystem_abilist_lines()
            glibc_lines += _bug_benchmark_fixes().get('abilist', [])
            out_f.write('# glibc functions the scanner rules leave out, '
                        'and libc++\'s std::filesystem\n')
            out_f.write(''.join(f'{line}\n' for line in glibc_lines))
            print(f'[reusing-scanner] abilist: {len(glibc_lines)} lines for '
                  'glibc functions the scanner rules leave out and '
                  'std::filesystem')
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
    if _is_bug_hunting_benchmark():
        base_env['CFLAGS'] += _BUG_BENCHMARK_CFLAGS
        base_env['CXXFLAGS'] += _BUG_BENCHMARK_CXXFLAGS
        base_env['CXX'] = _write_cxx17_wrapper()
    fixes = _bug_benchmark_fixes()
    fast_lib = '/libfuzzer-harness-fast.a'
    taint_lib = '/libfuzzer-harness-taint.a'
    hidden = []
    if fixes is not None:
        base_env['CCACHE_DISABLE'] = '1'
        base_env.update(fixes.get('env', {}))
        if fixes.get('flags') or fixes.get('link_flags'):
            flags = fixes.get('flags', '')
            link_flags = fixes.get('link_flags', '')
            base_env['CC'] = _write_link_wrapper('angora-clang', base_env['CC'],
                                                 flags, link_flags)
            base_env['CXX'] = _write_link_wrapper('angora-clang++',
                                                  base_env['CXX'], flags,
                                                  link_flags)
            base_env['LD'] = base_env['CC']
        if fixes.get('weak_main'):
            fast_lib = _weak_main_copy(fast_lib)
            taint_lib = _weak_main_copy(taint_lib)
        if fixes.get('hide_openmp'):
            hidden = _hide_files(_OPENMP_FILES)
        if fixes.get('stack_mb'):
            _, hard = resource.getrlimit(resource.RLIMIT_STACK)
            soft = fixes['stack_mb'] << 20
            if hard != resource.RLIM_INFINITY:
                soft = min(soft, hard)
            resource.setrlimit(resource.RLIMIT_STACK, (soft, hard))
        print(f'[reusing-scanner] fixes for {os.environ["BENCHMARK"]}: '
              f'{fixes}; hidden: {hidden}')
    try:
        _build_both(base_env, fuzz_target, out, fast_lib, taint_lib)
    finally:
        _unhide_files(hidden)


def _build_both(base_env, fuzz_target, out, fast_lib, taint_lib):
    """The fast build, then the taint build, from |base_env|."""
    # --- fast binary ---
    fast_env = base_env.copy()
    fast_env['USE_FAST'] = '1'
    fast_env['FUZZER_LIB'] = fast_lib
    print('[build] Building fast binary')
    out_before = set(os.listdir(out))
    work = os.environ.get('WORK')
    if _bug_benchmark_fixes() is None or not work or not os.path.isdir(work):
        work = None
    with utils.restore_directory(os.environ['SRC']), \
            utils.restore_directory(work):
        utils.build_benchmark(fast_env)
        _copy_fast_programs()
    fast_binary = os.path.join(out, fuzz_target + '.fast')
    shutil.move(os.path.join(out, fuzz_target), fast_binary)
    # Both need the fast build's libraries still in $OUT.
    abilist = generate_abilist(fast_binary, out)
    _keep_fast_libraries(fast_binary, out)
    fixes = _bug_benchmark_fixes() or {}
    if fixes.get('fast_programs'):
        base_env = base_env.copy()
        base_env['PATH'] = _FAST_PROGRAMS_DIR + ':' + base_env['PATH']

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
    taint_env['FUZZER_LIB'] = taint_lib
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
        if _is_bug_hunting_benchmark():
            _build_taint_learning_abilist(taint_env, abilist, out)
        else:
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

    # taint_scan binds its forkserver socket at
    # <out>/.taint_scan/tmp/forksrv_socket_0, which under the filestore path
    # exceeds the 108-byte unix socket limit ("path must be shorter than
    # SUN_LEN"). Hand it a short symlink to the same directory instead; the
    # results still land in the filestore as the scan goes.
    short_dir = Path('/tmp/ts')
    if short_dir.is_symlink() or short_dir.exists():
        short_dir.unlink()
    short_dir.symlink_to(scan_dir, target_is_directory=True)

    command = [
        os.path.join(out, 'taint_scan'),
        '-i', input_corpus,
        '-o', str(short_dir),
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
