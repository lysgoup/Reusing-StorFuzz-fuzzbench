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
"""Integrates the OSS-Fuzz projects listed in a targets file as bug benchmarks.

Each row becomes benchmarks/bug_<project>_<hash>/, made by
oss_fuzz_benchmark_integration.integrate_benchmark and then marked
`type: bug`. Rows whose benchmark directory already exists are not integrated
again, so the script can be rerun after a partial failure; their Dockerfile is
only brought up to date (patch_benchmark).

Usage (from the repo root):
  PYTHONPATH=. python3 benchmarks/integrate_bug_benchmarks.py
  PYTHONPATH=. python3 benchmarks/integrate_bug_benchmarks.py --only cjson,jq
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile

from benchmarks import oss_fuzz_benchmark_integration as integration
from common import benchmark_utils
from common import logs
from common import yaml_utils

DEFAULT_TARGETS = os.path.join(benchmark_utils.BENCHMARKS_DIR,
                               'bug_targets.tsv')
COLUMNS = ('project', 'repo', 'commit', 'commit_date', 'fuzz_target')
HASH_LENGTH = 6


def read_targets(path):
    """Returns the rows of the targets file as dicts."""
    targets = []
    with open(path, encoding='utf-8') as handle:
        for number, line in enumerate(handle, 1):
            line = line.rstrip('\n')
            if not line.strip() or line.startswith('#'):
                continue
            fields = line.split('\t')
            if len(fields) != len(COLUMNS):
                raise ValueError(f'{path}:{number}: expected {len(COLUMNS)} '
                                 f'tab-separated columns, got {len(fields)}.')
            targets.append(dict(zip(COLUMNS, fields)))
    return targets


def get_benchmark_name(target):
    """Returns bug_<project>_<hash> for |target|."""
    name = (f'bug_{target["project"].lower()}_'
            f'{target["commit"][:HASH_LENGTH].lower()}')
    if not benchmark_utils.VALID_BENCHMARK_REGEX.match(name):
        raise ValueError(f'{name} is not a valid benchmark name.')
    return name


def get_commit_date(repo, commit):
    """Returns the committer date of |commit| in the GitHub repo |repo|,
    fetching only that commit object."""
    with tempfile.TemporaryDirectory() as repo_dir:
        subprocess.run(['git', 'init', '-q', '--bare', repo_dir], check=True)
        subprocess.run([
            'git', 'fetch', '-q', '--depth', '1', '--filter=tree:0',
            f'https://github.com/{repo}', commit
        ],
                       cwd=repo_dir,
                       check=True)
        return subprocess.run(
            ['git', 'show', '-s', '--format=%cI', commit],
            cwd=repo_dir,
            check=True,
            capture_output=True,
            text=True).stdout.strip()


def use_local_oss_fuzz(oss_fuzz_dir):
    """Makes integrate_benchmark clone OSS-Fuzz from |oss_fuzz_dir| instead of
    GitHub, which it otherwise does in full for every benchmark."""
    if not os.path.isdir(os.path.join(oss_fuzz_dir, '.git')):
        logs.info('Cloning OSS-Fuzz to %s.', oss_fuzz_dir)
        subprocess.run(
            ['git', 'clone', '-q', integration.OSS_FUZZ_REPO_URL, oss_fuzz_dir],
            check=True)
    integration.OSS_FUZZ_REPO_URL = oss_fuzz_dir


TOOLCHAIN_MARKER = '# bug-benchmark toolchain'
# The pinned base-builder is Ubuntu 20.04 with CMake 3.21 and autoconf 2.69,
# while the projects' HEAD commits are written for OSS-Fuzz's 24.04 image:
# arrow, assimp, leveldb, osquery and poco ask for CMake 3.22 to 3.26, and
# imagemagick and php for autoconf 2.71. Both go to /usr/local, ahead of any
# copy the project's own Dockerfile installs with apt.
TOOLCHAIN_STEP = f"""{TOOLCHAIN_MARKER}
RUN apt-get update && apt-get install -y curl m4 perl make && \\
    curl -fsSL https://github.com/Kitware/CMake/releases/download/v3.29.6/cmake-3.29.6-linux-x86_64.tar.gz | \\
        tar -xz -C /usr/local --strip-components=1 && \\
    curl -fsSL https://ftp.gnu.org/gnu/autoconf/autoconf-2.71.tar.gz | \\
        tar -xz -C /tmp && \\
    cd /tmp/autoconf-2.71 && ./configure --prefix=/usr/local > /dev/null && \\
    make install > /dev/null && cd / && rm -rf /tmp/autoconf-2.71
"""
FROM_REGEX = re.compile(
    r'^FROM gcr\.io/oss-fuzz-base/base-builder([^@\s:]*)[^@\s]*@(\S+)[^\n]*\n',
    re.MULTILINE)


# base-builder-rust is base-builder plus this; the pinned base-builder has the
# cargo wrapper but no toolchain behind it.
RUST_MARKER = '# bug-benchmark rust'
RUST_STEP = f"""{RUST_MARKER}
ENV CARGO_HOME=/rust RUSTUP_HOME=/rust/rustup PATH=$PATH:/rust/bin
RUN install_rust.sh
"""
# Projects on base-builder-rust whose Dockerfile lost that name to an earlier
# run of this script, which rewrote FROM without adding RUST_STEP.
RUST_PROJECTS = ('git', 'monero', 'mpv')

# Dockerfiles and build scripts written for the ubuntu-24-04 base-builder copy
# libc++'s __config_site from a path that the pinned image does not have; there
# the file is already at the destination.
CONFIG_SITE_REGEX = re.compile(
    r'^((?:RUN )?cp [^\n]*x86_64-unknown-linux-gnu/c\+\+/v1/__config_site'
    r'[^\n|]*)$', re.MULTILINE)


# After the project's own steps, FuzzBench's benchmark-builder deletes the
# image's Python 3.8 and puts its own 3.10 in /usr/local, so a tool that the
# project's Dockerfile installed with pip (meson) is gone by the time build.sh
# runs: build.sh installs it again first. An earlier version of this script
# left a step behind that pointed such tools at python3.8; it is removed.
_OLD_PYTHON_TOOLS_STEP = re.compile(
    r'\n# bug-benchmark python tools\nRUN for f in /usr/local/bin/\*; do .*?'
    r'done\n', re.DOTALL)
PYTHON_TOOLS_MARKER = '# bug-benchmark python tools'


def _pip_install(packages):
    """A build.sh patch that pip installs |packages| for the builder's Python
    before anything else."""
    line = f'python3 -m pip install -q {packages}  {PYTHON_TOOLS_MARKER}\n'
    return (r'\A((?:#[^\n]*\n|[ \t]*\n)*)', lambda m: m.group(1) + line,
            PYTHON_TOOLS_MARKER)

# libevent built by the project's Dockerfile with the image's clang 15, which
# makes non-PIE code, for a fuzz target that clang 17 links as PIE.
_PIC_LIBEVENT = (r'-DEVENT__LIBRARY_TYPE=STATIC ',
                 '-DEVENT__LIBRARY_TYPE=STATIC '
                 '-DCMAKE_POSITION_INDEPENDENT_CODE=ON ',
                 'CMAKE_POSITION_INDEPENDENT_CODE')


COTURN_OPENSSL3_STEP = r"""RUN curl -fsSL https://github.com/openssl/openssl/releases/download/openssl-3.0.15/openssl-3.0.15.tar.gz | tar -xz -C /tmp && \\
    cd /tmp/openssl-3.0.15 && \\
    ./Configure no-shared no-tests -fPIC --prefix=/usr/local --libdir=lib > /dev/null && \\
    make -j$(nproc) > /dev/null && make install_sw > /dev/null && \\
    curl -fsSL https://github.com/libevent/libevent/releases/download/release-2.1.12-stable/libevent-2.1.12-stable.tar.gz | tar -xz -C /tmp && \\
    cd /tmp/libevent-2.1.12-stable && mkdir build && cd build && \\
    cmake -DEVENT__LIBRARY_TYPE=STATIC -DCMAKE_POSITION_INDEPENDENT_CODE=ON \\
        -DEVENT__DISABLE_TESTS=ON -DEVENT__DISABLE_SAMPLES=ON \\
        -DEVENT__DISABLE_BENCHMARK=ON -DEVENT__DISABLE_MBEDTLS=ON \\
        -DOPENSSL_ROOT_DIR=/usr/local .. > /dev/null && \\
    make -j$(nproc) > /dev/null && make install > /dev/null && \\
    cd / && rm -rf /tmp/openssl-3.0.15 /tmp/libevent-2.1.12-stable
"""


SYSTEMD_KERNEL_HEADERS_STEP = (
    'RUN curl -fsSLo /tmp/linux-libc-dev.deb http://archive.ubuntu.com/ubuntu/'
    'pool/main/l/linux/linux-libc-dev_6.8.0-31.31_amd64.deb && \\\n'
    '    dpkg -x /tmp/linux-libc-dev.deb /opt/linux-uapi && '
    'rm /tmp/linux-libc-dev.deb\n')


AUTOMAKE_STEP = (
    'RUN curl -fsSL https://ftp.gnu.org/gnu/automake/automake-1.16.5.tar.gz | '
    'tar -xz -C /tmp && \\\n'
    '    cd /tmp/automake-1.16.5 && ./configure --prefix=/usr/local > /dev/null '
    '&& \\\n'
    '    make install > /dev/null && cd / && rm -rf /tmp/automake-1.16.5\n')


def _extra_flags(*flags):
    """A build.sh patch that adds |flags| to CFLAGS and CXXFLAGS first."""
    joined = ' '.join(flags)
    exports = (f'export CFLAGS="$CFLAGS {joined}"\n'
               f'export CXXFLAGS="$CXXFLAGS {joined}"\n')
    return (r'\A((?:#[^\n]*\n|[ \t]*\n)*)', lambda m: m.group(1) + exports,
            exports)


# The protoc that osquery builds and runs is instrumented too: with CONFIGURE
# set, StorFuzz's stub main calls protoc's own instead of the fuzzer's.
_OSQUERY_EXPORTS = 'export CONFIGURE=1\n'

# StorFuzz's pass writes notes to stderr on every compile, which postgres's
# configure probe for undeclared builtins takes as a failure ("cannot detect
# from compiler exit status or warnings"), as would every check that treats a
# warning as an error. Its configure gets the compiler minus those notes; real
# warnings and the exit status pass through.
_QUIET_CC = r"""cat > /tmp/cc-quiet <<EOF  # bug-benchmark
#!/bin/bash
{ $CC "\$@" 2>&1 1>&3 3>&- | grep -vE '^(Dropping linkage of |Cannot weaken |FUNCTION: |Ignoring function |StorFuzz on |DEBUG: )' >&2; exit \${PIPESTATUS[0]}; } 3>&1
EOF
chmod +x /tmp/cc-quiet
CC=/tmp/cc-quiet ../configure
"""


# vlc: the cmake toolchain and meson cross file, made again with $CC.
_VLC_REGEN = """# bug-benchmark: regenerate the toolchain files with $CC, keeping their times
for f in toolchain.cmake crossfile.meson; do
    if [ -e "$f" ]; then touch -r "$f" "$f.time"; rm -f "$f"; fi
done
make toolchain.cmake crossfile.meson
for f in toolchain.cmake crossfile.meson; do
    if [ -e "$f.time" ]; then touch -r "$f.time" "$f"; rm -f "$f.time"; fi
done
"""


# bug-benchmark: what mysql-server's sources need to build against libc++ 17.
# mysql_json_encode_imp.cc calls sprintf without <cstdio>, which libc++ does
# not bring in through other headers; rest_host_cache_entries.cc hands
# rapidjson a std::chrono::seconds count, a long long in libc++, for which
# rapidjson has no exact constructor.
_MYSQL_LIBCXX_FIXES = """\
f=sql/server_component/mysql_json_encode_imp.cc  # bug-benchmark
grep -q '<cstdio>' $f || sed -i '0,/^#include/s//#include <cstdio>\\n#include/' $f
sed -i 's/object\\.AddMember("secondsRemainingTtl",/object.AddMember<int64_t>("secondsRemainingTtl",/' \\
    router/src/rest_host_cache/src/rest_host_cache_entries.cc
"""

# bug-benchmark: what llvm's build.sh does once llvm-isel-fuzzer is built.
_LLVM_TARGET_ONLY = """\
mv $OUT/llvm-isel-fuzzer $OUT/llvm-isel-fuzzer--riscv64-O2  # bug-benchmark
exit 0
"""

# What the pinned image or our fuzzers need changed in a project's HEAD, per
# project and file: (pattern, replacement, done) regex substitutions, done
# being text that is there once the substitution is. A pattern that matches
# nothing in a file without |done| fails the integration, so that an upstream
# change is noticed.
PROJECT_PATCHES = {
    'brpc': {
        # Its fuzz_thrift needs thrift, and CMake runs the thrift compiler to
        # learn the version.
        'Dockerfile': [(r'libsnappy-dev(?: libthrift-dev thrift-compiler|'
                        r' libthrift-dev)?',
                        'libsnappy-dev libthrift-dev thrift-compiler '
                        'libboost-dev', 'libboost-dev')],
    },
    'capstone': {
        # The Python binding the build imports to make its seeds must not
        # carry the fuzzer's instrumentation, or it cannot be loaded.
        'build.sh': [(r'export CFLAGS=""(?: CC=clang CXX=clang\+\+ LDFLAGS="")?\n',
                      'export CFLAGS="" CXXFLAGS="" CC=clang CXX=clang++ '
                      'LDFLAGS=""\n', 'CXXFLAGS="" CC=clang')],
    },
    'coturn': {
        # Its HEAD needs OpenSSL 3; the image has 1.1. Static OpenSSL 3 and a
        # libevent built on it go to /usr/local, ahead of the apt copies.
        'Dockerfile': [(r'(RUN apt-get update && apt-get install -y cmake '
                        r'libssl-dev libevent-dev\n)',
                        r'\1' + COTURN_OPENSSL3_STEP, 'openssl-3.0.15')],
    },
    'cpython3': {
        # Its mimalloc clashes with the one in the fuzzer's runtime.
        'build.sh': [(r'(\./configure "\$\{FLAGS\[@\]:-\}")',
                      r'\1 --without-mimalloc', '--without-mimalloc'),
                     # The reusing scanner's taint build names its extension
                     # modules' init functions dfs$PyInit_*, so they fail to
                     # import and are renamed; their install then finds them
                     # gone, and ensurepip, which needs them, fails. The
                     # fuzzers do not import them.
                     (r'\n(\./configure "\$\{FLAGS\[@\]:-\}")',
                      '\nif [ "$FUZZER" = reusing_scanner ]; then  '
                      '# bug-benchmark\n'
                      "  sed -i 's/if test $$i != X; then/"
                      "if test $$i != X -a -e $$i; then/' Makefile.pre.in\n"
                      '  FLAGS+=("--without-ensurepip")\n'
                      'fi\n\\1',
                      'if test $$i != X -a -e $$i')],
    },
    'duckdb': {
        # The reusing scanner's libc++ 11 does not convert reference_wrapper<T>
        # to reference_wrapper<const T>, the key of expression_map_t: give
        # it the T& instead.
        'build.sh': [(r'\nmake relassert ',
                      '\nif [ "$FUZZER" = reusing_scanner ]; then  '
                      '# bug-benchmark\n'
                      "  sed -i -e 's/group_ids\\[member\\] = /"
                      "group_ids[member.get()] = /' \\\n"
                      "      -e 's/equivalence_set_map\\[right_expr\\] = /"
                      "equivalence_set_map[right_expr.get()] = /' \\\n"
                      '      src/optimizer/filter_combiner.cpp\n'
                      "  sed -i 's/non_repeatable_operators\\.find(op)/"
                      "non_repeatable_operators.find(op.get())/' \\\n"
                      '      src/execution/operator/set/'
                      'recursive_cte_scheduling.cpp\n'
                      'fi\nmake relassert ', 'group_ids[member.get()]')],
    },
    'ffmpeg': {
        # A dependency's configure.ac asks for Automake 1.16.3; the image has
        # 1.16.1.
        'Dockerfile': [(r'\Z', '\n' + AUTOMAKE_STEP, 'automake-1.16.5')],
        'build.sh': [_pip_install('meson==1.11.1 ninja')],
    },
    'freerdp': {
        # Our fuzzers set LDFLAGS, which keeps it from defaulting to CXXFLAGS
        # and so from linking the sanitizer runtime.
        'build.sh': [(r': \$\{LDFLAGS:="\$\{CXXFLAGS\}"\}',
                      'LDFLAGS="${CXXFLAGS} ${LDFLAGS:-}"',
                      'LDFLAGS="${CXXFLAGS} ${LDFLAGS:-}"'),
                     # Its OSS-Fuzz mode links C++ with -static, which the
                     # pinned image's static glibc cannot do with ASan (clang
                     # 17 asks for _DYNAMIC).
                     (r'\ncmake "\$\{cmake_args\[@\]\}"',
                      "\nsed -i 's/set(CMAKE_CXX_FLAGS \"-static "
                      "${CMAKE_CXX_FLAGS}\")//' cmake/ConfigOptions.cmake"
                      '\ncmake "${cmake_args[@]}"',
                      # Not the file name alone, which build.sh already has.
                      "${CMAKE_CXX_FLAGS}\")//' cmake/ConfigOptions.cmake"),
                     # Its OSS-Fuzz preload asks for C23, which clang 17 calls
                     # 202000L: WinPR then defines nullptr as a macro, against
                     # the nullptr_t of clang's stddef.h. C11 is its default.
                     (r'\ncmake "\$\{cmake_args\[@\]\}"',
                      "\nsed -i 's/CMAKE_C_STANDARD 23/CMAKE_C_STANDARD 11/' "
                      'ci/cmake-preloads/config-oss-fuzz.cmake'
                      '\ncmake "${cmake_args[@]}"', 'CMAKE_C_STANDARD 11/'),
                     # The reusing scanner's taint build would run the seed
                     # generator instrumented, for hours. The experiments
                     # bring their own seeds.
                     (r'\n(\./build/Testing/TestFuzzServerSeedGen [^\n]*\n'
                      r'(?:(?:#|\./build/Testing/TestFuzzServerSeedGen |cp )'
                      r'[^\n]*\n)*'
                      r'zip [^\n]*TestFuzzServer_seed_corpus\.zip[^\n]*\n)',
                      lambda m: '\nif [ "$FUZZER" != reusing_scanner ] || '
                      '[ -z "$USE_TRACK" ]; then  # bug-benchmark\n' +
                      m.group(1) + 'fi\n', '[ -z "$USE_TRACK" ]; then')],
    },
    'json': {
        # Its unit tests, built only to download test data, take the reusing
        # scanner's instrumentation hours per file; the fuzzers do not need
        # them. FUZZER is kept first: build.sh reuses the name in a loop.
        'build.sh': [(r'\A((?:#[^\n]*\n|[ \t]*\n)*)',
                      lambda m: m.group(1) +
                      'BUILD_FUZZER=$FUZZER  # bug-benchmark\n',
                      'BUILD_FUZZER=$FUZZER  # bug-benchmark'),
                     (r'\n(mkdir build-tests\n(?:[^\n]*\n)*?'
                      r'ctest --test-dir build-tests -R download_test_data\n)',
                      lambda m: '\nif [ "$BUILD_FUZZER" != reusing_scanner ]; '
                      'then  # bug-benchmark\n' + m.group(1) + 'fi\n',
                      'then  # bug-benchmark\nmkdir build-tests')],
    },
    'llvm': {
        # -fsanitize=vptr needs RTTI, which LLVM builds without.
        'build.sh': [_extra_flags('-fno-sanitize=vptr'),
                     # Only llvm-isel-fuzzer, which the benchmark's
                     # llvm-isel-fuzzer--riscv64-O2 is: all of its fuzzers
                     # and their copies, ASan builds of LLVM each, take more
                     # disk than an image layer can hold.
                     (r'\nfor fuzzer in "\$\{FUZZERS\[@\]\}"; do\n',
                      '\nfor fuzzer in llvm-isel-fuzzer; do  # bug-benchmark\n',
                      'for fuzzer in llvm-isel-fuzzer; do'),
                     (r'(\n  cp bin/\$fuzzer \$OUT\ndone\n)',
                      lambda m: m.group(1) + _LLVM_TARGET_ONLY,
                      _LLVM_TARGET_ONLY),
                     # The reusing scanner's instrumentation takes hours on
                     # each backend's tables: it builds the one riscv64 needs.
                     (r'\ncase "\$\{LIB_FUZZING_ENGINE\}" in\n',
                      '\nif [ "$FUZZER" = reusing_scanner ]; then  '
                      '# bug-benchmark\n'
                      '  CMAKE_EXTRA_ARGS+=(-DLLVM_TARGETS_TO_BUILD=RISCV\n'
                      # whose assembly (BLAKE3) calls C by names the taint
                      # build renames.
                      '      -DLLVM_DISABLE_ASSEMBLY_FILES=ON)\n'
                      # Built for the taint build, its tablegens misread the
                      # .td files: it runs the fast build's, which the
                      # scanner keeps there.
                      '  if [ -n "$USE_TRACK" ]; then\n'
                      '    CMAKE_EXTRA_ARGS+=(-DLLVM_NATIVE_TOOL_DIR='
                      '/usr/local/bin/reusing-scanner-fast-programs)\n'
                      '  fi\n'
                      'fi\ncase "${LIB_FUZZING_ENGINE}" in\n',
                      '-DLLVM_TARGETS_TO_BUILD=RISCV')],
    },
    'mysql-server': {
        # Its HEAD wants libcurl and libudev, which base-builder-24.04 has.
        'Dockerfile': [(r'(apt-get install -y build-essential libssl-dev)',
                        r'\1 libcurl4-openssl-dev', 'libcurl4-openssl-dev'),
                       (r'libcurl4-openssl-dev', 'libcurl4-openssl-dev libudev-dev',
                        'libudev-dev')],
        # -fsanitize=vptr makes xplugin_unit_tests need the typeinfo of THD,
        # which nothing it links defines.
        'build.sh': [_extra_flags('-fno-sanitize=vptr'),
                     # Its sources and the libc++ 17 it builds against.
                     (r'\ncd mysql-server\n',
                      lambda m: '\ncd mysql-server\n' + _MYSQL_LIBCXX_FIXES,
                      'f=sql/server_component/mysql_json_encode_imp.cc  '
                      '# bug-benchmark')],
    },
    'mariadb': {
        # -fsanitize=vptr needs the RTTI that parts of mariadb build without.
        # Its shared modules link with --no-undefined unless WITH_ASAN is on,
        # and clang 15, the coverage build's, adds the static part of the
        # ASan runtime to them, whose __asan_* then stay undefined there.
        'build.sh': [_extra_flags('-fno-sanitize=vptr'),
                     ('\ncmake ../ -DDISABLE_SHARED=ON -LH\n',
                      '\nMARIADB_CMAKE_ARGS=  # bug-benchmark\n'
                      'if [ "$FUZZER" = coverage ]; then '
                      'MARIADB_CMAKE_ARGS=-DWITH_ASAN=ON; fi\n'
                      'cmake ../ -DDISABLE_SHARED=ON $MARIADB_CMAKE_ARGS -LH\n',
                      '$MARIADB_CMAKE_ARGS')],
        # json_locate_key() takes the json_engine_t to use first since
        # December 2026.
        'fuzz_json.c': [(r'\n  json_locate_key\(fuzz_str, ',
                         '\n  json_engine_t je;\n  json_locate_key(&je, fuzz_str, ',
                         'json_locate_key(&je, ')],
    },
    'memcached': {
        'Dockerfile': [_PIC_LIBEVENT],
        # automake now puts the object beside its source.
        'build.sh': [(r' memcached-mcmc\.o ',
                      ' $(ls memcached-mcmc.o vendor/mcmc/memcached-mcmc.o '
                      '2>/dev/null) ', 'vendor/mcmc/memcached-mcmc.o')],
    },
    'mpv': {
        # The image's Python 3.8 has no ensurepip for a venv.
        'Dockerfile': [(r'python -m venv \$VIRTUAL_ENV && \\\n(\s*)python -m pip',
                        r'python3 -m pip install --upgrade pip && \\\n\1'
                        r'python3 -m pip', 'python3 -m pip install --upgrade')],
        'build.sh': [_pip_install('meson ninja')],
    },
    'llamacpp': {
        # Fuzz targets other than the benchmark's that no longer compile
        # against llama.cpp's HEAD (fuzz_inference: llama_new_context_with_
        # model is gone) are skipped.
        'build.sh': [(rf'(-o \$OUT/{name} \$LIBS)\n', r'\1 || true\n',
                      f'-o $OUT/{name} $LIBS || true')
                     for name in ('fuzz_apply_template', 'fuzz_grammar',
                                  'fuzz_load_model', 'fuzz_inference',
                                  'fuzz_structured')],
        # nlohmann::json converts to llama.cpp's own common_json, which
        # json_schema_to_grammar takes since August 2026, in more than one way.
        'fuzzers/fuzz_json_to_grammar.cpp': [
            (r'json_schema_to_grammar\(json::parse\(data, data \+ size\)\);',
             'json_schema_to_grammar(common_json::parse('
             'std::string(reinterpret_cast<const char *>(data), size)));',
             'common_json::parse(')],
    },
    'openvpn': {
        # fuzz_packet_id.c uses the replay-persist file that openvpn removed
        # in November 2026, fuzz_list.c a hash_init() with one argument more
        # than openvpn's: neither is the benchmark's fuzz target.
        'build.sh': [(r'buffer route packet_id mroute', 'buffer route mroute',
                      'buffer route mroute'),
                     (r'route mroute list verify_cert', 'route mroute verify_cert',
                      'route mroute verify_cert')],
    },
    'monero': {
        # A program its build runs shifts a negative value, which FuzzBench's
        # unrecoverable UBSan turns into a failed build.
        'build.sh': [_extra_flags('-fno-sanitize=shift-base'),
                     # The build runs wallet-cache_fuzz_tests to make its seed,
                     # with libFuzzer's command line, which our fuzzers do not
                     # take. That target is not the benchmark's.
                     (r'if \[ -x "\$OUT/wallet-cache_fuzz_tests" \]',
                      'if false && [ -x "$OUT/wallet-cache_fuzz_tests" ]',
                      'if false && [ -x "$OUT/wallet-cache_fuzz_tests" ]'),
                     # The reusing scanner's taint build would run gen_corpus
                     # instrumented, for hours. The experiments bring their
                     # own seeds.
                     # gen_corpus also runs itself when built (POST_BUILD).
                     (r'\nmake -j\$\(nproc\) \$TARGETS\n',
                      '\nif [ "$FUZZER" = reusing_scanner ] && '
                      '[ -n "$USE_TRACK" ]; then  # bug-benchmark\n'
                      '  TARGETS=${TARGETS/gen_corpus/}\nfi\n'
                      'make -j$(nproc) $TARGETS\n',
                      'TARGETS=${TARGETS/gen_corpus/}'),
                     (r'\n\./gen_corpus/gen_corpus --force\n',
                      '\nif [ "$FUZZER" != reusing_scanner ] || '
                      '[ -z "$USE_TRACK" ]; then  # bug-benchmark\n'
                      '  ./gen_corpus/gen_corpus --force\nfi\n',
                      '[ -z "$USE_TRACK" ]; then')],
    },
    'opencv': {
        # -fsanitize=vptr needs RTTI, which opencv builds without.
        # Its HEAD is OpenCV 5, whose headers, libraries and their names
        # differ from the 4.x ones build.sh names: ask pkg-config.
        'build.sh': [_extra_flags('-fno-sanitize=vptr'),
                     (r'-I\$install_dir/include/opencv4 -L\$install_dir/lib \\\n'
                      r'(?:-[^\n]*\\\n)*',
                      '-Wl,--start-group '
                      '$(PKG_CONFIG_PATH=$install_dir/lib/pkgconfig pkg-config '
                      '--static --cflags --libs opencv5 2>/dev/null || '
                      'PKG_CONFIG_PATH=$install_dir/lib/pkgconfig pkg-config '
                      '--static --cflags --libs opencv4) -Wl,--end-group \\\n',
                      '-Wl,--end-group'),
                     # Fuzz targets other than the benchmark's (imread_fuzzer)
                     # that use APIs OpenCV 5 removed are skipped.
                     (r'(\n-o \$OUT/\$fuzzer)\n', r'\1 || true\n',
                      '-o $OUT/$fuzzer || true')],
    },
    'openssl': {
        # The reusing scanner's taint build renames C functions to dfs$*,
        # which the hand-written assembly still calls by the plain name
        # (OPENSSL_cpuid_setup): no-asm there, as for MSan and as
        # benchmarks/openssl_x509 does.
        'build.sh': [(r'(\nif \[\[ \$CFLAGS = \*sanitize=memory\* \]\]\nthen\n'
                      r'  CONFIGURE_FLAGS="\$CONFIGURE_FLAGS no-asm"\nfi\n)',
                      lambda m: m.group(1) +
                      'if [ "$FUZZER" = reusing_scanner ]; then  '
                      '# bug-benchmark\n'
                      '  CONFIGURE_FLAGS="$CONFIGURE_FLAGS no-asm"\nfi\n',
                      'if [ "$FUZZER" = reusing_scanner ]; then  '
                      '# bug-benchmark')],
    },
    'osquery': {
        # It installs a CMake of its own, older than its HEAD asks for.
        'Dockerfile': [(r'ENV cmakeVer 3\.21\.4', 'ENV cmakeVer 3.29.6',
                        'ENV cmakeVer 3.29.6'),
                       (r'cmake-\$\{cmakeVer\}-Linux-x86_64',
                        'cmake-${cmakeVer}-linux-x86_64',
                        'cmake-${cmakeVer}-linux-x86_64'),
                       (r'tar xvf cmake-\$\{cmakeVer\}-Linux',
                        'tar xvf cmake-${cmakeVer}-linux',
                        'tar xvf cmake-${cmakeVer}-linux'),
                       (r'rm cmake-\$\{cmakeVer\}-Linux',
                        'rm cmake-${cmakeVer}-linux',
                        'rm cmake-${cmakeVer}-linux')],
        'build.sh': [
            (r'\A((?:#[^\n]*\n|[ \t]*\n)*)',
             lambda m: m.group(1) + _OSQUERY_EXPORTS, _OSQUERY_EXPORTS),
            # Its static libraries are linked in an order that only lld, which
            # OSS-Fuzz's clang uses, resolves (sleuthkit's img before util).
            # The linker flags are set here, not in LDFLAGS, which only the
            # first cmake reads.
            (r'"-DCMAKE_EXE_LINKER_FLAGS=\$\{LIB_FUZZING_ENGINE\} ',
             '"-DCMAKE_EXE_LINKER_FLAGS=${LIB_FUZZING_ENGINE} -fuse-ld=lld ',
             '${LIB_FUZZING_ENGINE} -fuse-ld=lld'),
            # The reusing scanner runs build.sh twice in one image.
            (r'\nln -s /usr/include/locale\.h /usr/include/xlocale\.h\n',
             '\n[ -e /usr/include/xlocale.h ] || '
             'ln -s /usr/include/locale.h /usr/include/xlocale.h'
             '  # bug-benchmark\n', '[ -e /usr/include/xlocale.h ] ||'),
            # It turns ASan on itself. The reusing scanner builds without
            # sanitizers, and under ASan its grpc plugin dies at build time.
            # Its fuzzers then ask for Valgrind support instead, which sets
            # nothing else, and it adds libFuzzer's coverage flags itself.
            (r'\ncmake \\\n  -DOSQUERY_VERSION:string=0\.0\.0-fuzz \\\n'
             r'  -DOSQUERY_ENABLE_ADDRESS_SANITIZER:BOOL=ON \\\n',
             '\nOSQUERY_ASAN=ON  # bug-benchmark\n'
             'OSQUERY_VALGRIND=OFF\n'
             'if [ "$FUZZER" = reusing_scanner ]; then\n'
             '  OSQUERY_ASAN=OFF; OSQUERY_VALGRIND=ON\n'
             # Nor libFuzzer's coverage, whose runtime came with ASan.
             "  sed -i -e '/^ *-fsanitize=fuzzer-no-link$/d' "
             "-e '/^ *-fsanitize-coverage=edge,indirect-calls$/d' "
             '../cmake/flags.cmake\n'
             # Its OpenSSL's assembly calls C by names the taint build
             # renames.
             "  sed -i -e '/^    no-comp$/p' -e 's/^    no-comp$/    no-asm/' "
             '../libraries/cmake/formula/openssl/CMakeLists.txt\n'
             # Built for the taint build, they die under DFSan ("unsupported
             # indirect call to vararg function open"): it runs the fast
             # build's, which the scanner keeps there.
             # Nor libFuzzer itself, whose runtime clashes with DFSan's: the
             # scanner's harness library is the engine.
             "  sed -i '/PRIVATE -fsanitize=fuzzer)$/d' "
             '../osquery/main/harnesses/CMakeLists.txt\n'
             '  if [ -n "$USE_TRACK" ]; then\n'
             + ''.join(
                 "    sed -i 's|\"$<TARGET_FILE:%s>\"|"
                 "\"/usr/local/bin/reusing-scanner-fast-programs/%s\"|' "
                 '../osquery/proto/CMakeLists.txt\n' % (tool, tool)
                 for tool in ('protoc', 'grpc_cpp_plugin')) +
             '  fi\n'
             'fi\n'
             'cmake \\\n  -DOSQUERY_VERSION:string=0.0.0-fuzz \\\n'
             '  -DOSQUERY_ENABLE_ADDRESS_SANITIZER:BOOL=$OSQUERY_ASAN \\\n'
             '  -DOSQUERY_ENABLE_VALGRIND_SUPPORT:BOOL=$OSQUERY_VALGRIND \\\n',
             'OSQUERY_ASAN=ON  # bug-benchmark')],
    },
    'arrow': {
        # Tests and fuzz targets in one build: keep going past a test that the
        # pinned image cannot compile; a missing fuzz target still fails.
        'build.sh': [(r'cmake --build \. -j\$\(nproc\)\n',
                      'cmake --build . -j$(nproc) -- -k 0 || true\n',
                      '-- -k 0 || true')],
    },
    'postgresql': {
        # Its first configure is meant for the system gcc, which does not
        # know our fuzzers' LDFLAGS.
        'build.sh': [(r'CC="" CXX="" CFLAGS="" CXXFLAGS="" su',
                      'CC="" CXX="" CFLAGS="" CXXFLAGS="" LDFLAGS="" su',
                      'CXXFLAGS="" LDFLAGS="" su'),
                     (r'\n\.\./configure\n',
                      lambda m: '\n' + _QUIET_CC, 'CC=/tmp/cc-quiet'),
                     # The reusing scanner runs build.sh twice in one image.
                     (r'\nuseradd fuzzuser\n',
                      '\nid -u fuzzuser >/dev/null 2>&1 || useradd fuzzuser'
                      '  # bug-benchmark\n', '|| useradd fuzzuser')],
    },
    'pybind11': {
        # CMake looks for FuzzedDataProvider.h next to the first clang on PATH.
        'build.sh': [(r'-DPYBIND11_BUILD_FUZZERS=ON \\\n',
                      '-DPYBIND11_BUILD_FUZZERS=ON \\\n'
                      '  -DPYBIND11_FUZZER_INCLUDE_DIR="$(dirname "$(dirname '
                      '"$(ls /usr/lib/llvm-17/lib/clang/*/include/fuzzer/'
                      'FuzzedDataProvider.h /usr/local/lib/clang/*/include/'
                      'fuzzer/FuzzedDataProvider.h 2>/dev/null | head -n 1)")")" '
                      '\\\n', 'PYBIND11_FUZZER_INCLUDE_DIR'),
                     # FuzzBench's Python 3.10 is static: no libpython .so to
                     # ship, and none needed.
                     (r'(cp /usr/local/lib/libpython\$\{PYTHON_VERSION\}'
                      r'\.so\.1\.0 "\$OUT/")\n', r'\1 || true\n',
                      '.so.1.0 "$OUT/" || true')],
    },
    'radare2': {
        # Its make files are picked by the compiler's name. libr.o merges the
        # libraries with "$(CC) -r $(CFLAGS)", which with our compilers also
        # pulls the sanitizer runtime in; the plain clang does not.
        'build.sh': [(r'\nsys/static\.sh',
                      '\nfor c in libafl_cc libafl_cxx; do '
                      '[ -e mk/$c.mk ] || cp mk/clang.mk mk/$c.mk; done'
                      '\nsys/static.sh', 'for c in libafl_cc libafl_cxx'),
                     # The same for the reusing scanner's angora-clang{,++}.
                     (r'\nsys/static\.sh',
                      '\nif [ "$FUZZER" = reusing_scanner ]; then  '
                      '# bug-benchmark\n'
                      '  for c in angora-clang angora-clang++; do '
                      '[ -e mk/$c.mk ] || cp mk/clang.mk mk/$c.mk; done\n'
                      'fi\nsys/static.sh',
                      'for c in angora-clang angora-clang++'),
                     (r'\nsys/static\.sh',
                      "\nsed -i 's/$(CC) -r -nostdlib $(CFLAGS)/clang -r "
                      "-nostdlib/' libr/Makefile\nsys/static.sh",
                      'clang -r -nostdlib')],
    },
    'rapidjson': {
        # The coverage build's clang 15 does not know some warnings that
        # NO_ERROR names, and the tests' -Werror turns that into an error.
        'build.sh': [('\nexport LDFLAGS="-pthread"\n',
                      '\nif [ "$FUZZER" = coverage ]; then  # bug-benchmark\n'
                      '  NO_ERROR="$NO_ERROR -Wno-unknown-warning-option"\n'
                      'fi\nexport LDFLAGS="-pthread"\n',
                      'NO_ERROR -Wno-unknown-warning-option')],
    },
    'ruby': {
        # ruby dropped the vendored ryu.h that its fuzz_json.c includes, and
        # JSON_RAISE, which it uses: fuzz_json, not the benchmark's fuzz
        # target, is skipped if it does not build.
        'fuzz_json.c': [(r'#include "\.\./ruby/ext/json/vendor/ryu\.h"\n',
                         '/* ryu.h: no longer in ruby */\n',
                         '/* ryu.h: no longer in ruby */')],
        'build.sh': [(r'(echo "Building fuzz_json\.\.\."\n)((?:[^\n]*\n)*?'
                      r'[^\n]*-o "\$OUT/fuzz_json"\n)',
                      r'\1( set -e\n\2) || echo "fuzz_json skipped"\n',
                      'fuzz_json skipped')],
    },
    'sqlite3': {
        # sqlite.org turns automated tarball downloads away; the GitHub mirror
        # is also a git checkout, which the benchmark's commit needs.
        'Dockerfile': [(r'RUN mkdir \$SRC/sqlite3 && \\\n(?:[^\n]*\\\n)*'
                        r'[^\n]*tar xzf sqlite3\.tar\.gz\n',
                        'RUN git clone https://github.com/sqlite/sqlite.git '
                        '$SRC/sqlite3\n', 'github.com/sqlite/sqlite.git')],
    },
    'systemd': {
        # meson needs ninja, which base-builder-24.04 has; systemd calls
        # syscalls by numbers that only newer kernel headers than the
        # pinned image's (5.4) define, so it gets those of Ubuntu 24.04, kept
        # apart in /opt/linux-uapi, where the fuzzers' apt-get upgrade does
        # not overwrite them, and searched first.
        'Dockerfile': [(r'(RUN git clone [^\n]*systemd/systemd)',
                        'RUN apt-get update && apt-get install -y ninja-build\n'
                        r'\1', 'ninja-build'),
                       (r'(RUN git clone [^\n]*systemd/systemd)',
                        SYSTEMD_KERNEL_HEADERS_STEP + r'\1',
                        'linux-libc-dev_6.8.0')],
        # Only asm/: systemd ships its own linux/ headers. glibc 2.31 lacks
        # the si_code values of arm64's memory tagging, which it names.
        'build.sh': [_extra_flags(
            '-isystem /opt/linux-uapi/usr/include/x86_64-linux-gnu',
            '-DSEGV_MTEAERR=8', '-DSEGV_MTESERR=9')],
    },
    'thrift-cpp': {
        # Boost.Python finds no pyconfig.h for the image's Python, and neither
        # it nor Boost.MPI is used.
        'Dockerfile': [(r'--with-toolset=clang',
                        '--with-toolset=clang --without-libraries=python,mpi',
                        '--without-libraries=python,mpi')],
    },
    'tdengine': {
        # The fuzzer is linked by $CC with -lstdc++, but geos is C++ built
        # against libc++ under the reusing scanner, whose angora-clang adds
        # no C++ runtime: link with $CXX there.
        'build.sh': [(r'\n\$CC \$CFLAGS \$LIB_FUZZING_ENGINE sql-fuzzer\.o ',
                      '\nLINK_CC=$CC  # bug-benchmark\n'
                      'if [ "$FUZZER" = reusing_scanner ]; then LINK_CC=$CXX; fi\n'
                      '$LINK_CC $CFLAGS $LIB_FUZZING_ENGINE sql-fuzzer.o ',
                      'LINK_CC=$CC  # bug-benchmark'),
                     # The OpenSSL it builds needs no-asm under the reusing
                     # scanner, as benchmarks/openssl_x509 does: its taint
                     # build renames OPENSSL_cpuid_setup, which the assembly
                     # calls by the plain name.
                     (r'\n# Suppress deprecated literal operator warning',
                      '\nif [ "$FUZZER" = reusing_scanner ]; then  '
                      '# bug-benchmark\n'
                      "  sed -i 's|COMMAND ./Configure --prefix=${_ins} "
                      "no-shared --libdir=lib|COMMAND ./Configure "
                      "--prefix=${_ins} no-shared no-asm --libdir=lib|' "
                      './cmake/external.cmake\nfi'
                      '\n# Suppress deprecated literal operator warning',
                      'no-shared no-asm --libdir=lib')],
    },
    'tmux': {
        'Dockerfile': [_PIC_LIBEVENT],
    },
    'vlc': {
        # The image's pip 19 cannot build pillow.
        'Dockerfile': [(r'RUN pip3 install meson pillow',
                        'RUN pip3 install --upgrade pip && '
                        'pip3 install meson pillow', 'pip3 install --upgrade')],
        # Its contribs built with AFL_NOOPT are meant to be uninstrumented,
        # which our compilers do not honour (they define FUZZING_BUILD_MODE_
        # UNSAFE_FOR_PRODUCTION, making FLAC want its fuzzers' allocator
        # hooks): the plain clang builds them, as on OSS-Fuzz's libFuzzer.
        # Given to that make only: contrib's bootstrap records CC for the
        # instrumented contribs built after. LDFLAGS goes through the
        # environment, where contrib's own "LDFLAGS +=" still applies.
        'build.sh': [_pip_install('meson'),
                     (r'\nmake V=1 -j\$\(nproc\)(?: CC=clang CXX=clang\+\+ '
                      r'LDFLAGS=)? \\\n(\s*\.flac)',
                      r'\nLDFLAGS= make V=1 -j$(nproc) CC=clang CXX=clang++ \\\n\1',
                      'LDFLAGS= make V=1'),
                     # That make also writes the cmake toolchain and meson
                     # cross file with the plain clang; the instrumented
                     # contribs would reuse them (cmake: "clang: unsupported
                     # option '--libafl'"; meson: silently uninstrumented).
                     # They are made again with $CC, keeping their times:
                     # the stamps of the contribs built above depend on the
                     # cross file and would be out of date, rebuilding them
                     # instrumented (fribidi's codegen tools then fail).
                     (r'(# Build various contribs with instrumentation\n'
                      r'cd contrib/contrib-build\n)',
                      lambda m: m.group(1) + _VLC_REGEN, _VLC_REGEN)],
    },
}


def _apply_patches(text, patches, path):
    """Applies |patches| to |text|, the contents of |path|."""
    for pattern, replacement, done in patches:
        if done in text:
            continue
        text, count = re.subn(pattern, replacement, text, count=1)
        if not count:
            raise ValueError(f'{path}: {pattern!r} matches nothing.')
    return text

def _rewrite(path, transform):
    """Rewrites the file at |path| with |transform|. Returns whether it
    changed."""
    with open(path, encoding='utf-8') as handle:
        original = handle.read()
    updated = transform(original)
    if updated == original:
        return False
    with open(path, 'w', encoding='utf-8') as handle:
        handle.write(updated)
    return True


def patch_benchmark(benchmark_dir, project):
    """Makes the benchmark buildable on the pinned base-builder. Returns
    whether anything changed. Safe to run again.

    The digest that integrate_benchmark pins is a base-builder image, but it
    keeps the project's image name, so base-builder-python@<digest> and the
    like cannot be pulled: the FROM line is made to name base-builder itself.
    TOOLCHAIN_STEP is added right after it, and RUST_STEP for a project that
    was on base-builder-rust."""

    def patch_dockerfile(original):
        match = FROM_REGEX.search(original)
        if not match:
            raise ValueError(f'{benchmark_dir}: no pinned base-builder FROM.')
        from_line = f'FROM gcr.io/oss-fuzz-base/base-builder@{match.group(2)}\n'
        steps = '' if TOOLCHAIN_MARKER in original else TOOLCHAIN_STEP
        needs_rust = match.group(1) == '-rust' or project in RUST_PROJECTS
        if needs_rust and RUST_MARKER not in original:
            steps += RUST_STEP
        dockerfile = (original[:match.start()] + from_line + steps +
                      original[match.end():])
        dockerfile = _OLD_PYTHON_TOOLS_STEP.sub('\n', dockerfile)
        return CONFIG_SITE_REGEX.sub(r'\1 || true', dockerfile)

    patches = PROJECT_PATCHES.get(project, {})
    dockerfile_path = os.path.join(benchmark_dir, 'Dockerfile')
    changed = _rewrite(
        dockerfile_path, lambda text: _apply_patches(
            patch_dockerfile(text), patches.get('Dockerfile', []),
            dockerfile_path))
    build_script = os.path.join(benchmark_dir, 'build.sh')
    if os.path.exists(build_script):
        changed |= _rewrite(
            build_script, lambda text: _apply_patches(
                CONFIG_SITE_REGEX.sub(r'\1 || true', text),
                patches.get('build.sh', []), build_script))
    for name, file_patches in patches.items():
        if name in ('Dockerfile', 'build.sh'):
            continue
        path = os.path.join(benchmark_dir, name)
        changed |= _rewrite(
            path, lambda text, p=path, fp=file_patches: _apply_patches(
                text, fp, p))
    return changed


def integrate(target, name):
    """Integrates |target| as the bug benchmark |name|."""
    commit_date = target['commit_date'] or get_commit_date(
        target['repo'], target['commit'])
    integration.integrate_benchmark(target['project'], target['fuzz_target'],
                                    name, target['commit'], commit_date)
    benchmark_dir = os.path.join(benchmark_utils.BENCHMARKS_DIR, name)
    patch_benchmark(benchmark_dir, target['project'])
    yaml_path = os.path.join(benchmark_dir, 'benchmark.yaml')
    config = yaml_utils.read(yaml_path)
    config['type'] = benchmark_utils.BenchmarkType.BUG.value
    yaml_utils.write(yaml_path, config)


def main():
    """Integrates every target in the targets file."""
    parser = argparse.ArgumentParser(
        description='Integrate OSS-Fuzz projects as bug benchmarks.')
    parser.add_argument('-t',
                        '--targets',
                        default=DEFAULT_TARGETS,
                        help='Targets file. Default: %(default)s')
    parser.add_argument(
        '-o',
        '--only',
        help='Comma-separated OSS-Fuzz project names to integrate. '
        'Default: every row.')
    parser.add_argument(
        '--oss-fuzz-dir',
        help='Full OSS-Fuzz clone to reuse; cloned there if missing. '
        'Default: a temporary clone, on the same filesystem as the per-'
        'benchmark clones so that they are hardlinked.')
    parser.add_argument('-n',
                        '--dry-run',
                        action='store_true',
                        help='Print the benchmark names and exit.')
    args = parser.parse_args()
    logs.initialize()

    targets = read_targets(args.targets)
    if args.only:
        only = set(args.only.split(','))
        unknown = only - {target['project'] for target in targets}
        if unknown:
            parser.error(f'Not in {args.targets}: {sorted(unknown)}')
        targets = [target for target in targets if target['project'] in only]

    names = [get_benchmark_name(target) for target in targets]
    if len(set(names)) != len(names):
        parser.error('Two rows map to the same benchmark name.')
    if args.dry_run:
        for target, name in zip(targets, names):
            print(f'{name}\t{target["project"]}\t{target["fuzz_target"]}')
        return 0

    # The base-builder digest that integrate_benchmark pins is hardcoded, but
    # it only pins when this gcloud listing succeeds. Skip the listing so that
    # every benchmark is pinned whether or not gcloud is installed.
    integration._load_docker_repo = lambda _image: True  # pylint: disable=protected-access

    done, skipped, patched, failed = [], [], [], []
    with tempfile.TemporaryDirectory() as temp_dir:
        use_local_oss_fuzz(args.oss_fuzz_dir or temp_dir)
        for target, name in zip(targets, names):
            benchmark_dir = os.path.join(benchmark_utils.BENCHMARKS_DIR, name)
            if os.path.exists(benchmark_dir):
                # Integrated by an earlier version of this script, perhaps.
                if patch_benchmark(benchmark_dir, target['project']):
                    patched.append(name)
                skipped.append(name)
                continue
            try:
                integrate(target, name)
                done.append(name)
            except Exception as error:  # pylint: disable=broad-except
                # A half-made directory would be skipped on the next run.
                shutil.rmtree(benchmark_dir, ignore_errors=True)
                failed.append((name, error))
                logs.error('Failed to integrate %s: %s', name, error)

    print(f'\nIntegrated {len(done)}, skipped {len(skipped)} existing '
          f'({len(patched)} of them had their Dockerfile updated), '
          f'failed {len(failed)}.')
    for name in done:
        print(f'  + {name}')
    for name, error in failed:
        print(f'  ! {name}: {error}')
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
