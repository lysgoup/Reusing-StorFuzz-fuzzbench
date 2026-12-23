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
only brought up to date (patch_dockerfile).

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
    r'^FROM gcr\.io/oss-fuzz-base/base-builder[^@\s]*@(\S+)[^\n]*\n',
    re.MULTILINE)


def patch_dockerfile(dockerfile_path):
    """Makes the benchmark's Dockerfile buildable on the pinned base-builder.
    Returns whether it changed. Safe to run again.

    The digest that integrate_benchmark pins is a base-builder image, but it
    keeps the project's image name, so base-builder-python@<digest> and the
    like cannot be pulled: the FROM line is made to name base-builder itself.
    Then TOOLCHAIN_STEP is added right after it."""
    with open(dockerfile_path, encoding='utf-8') as handle:
        original = handle.read()
    match = FROM_REGEX.search(original)
    if not match:
        raise ValueError(f'{dockerfile_path}: no pinned base-builder FROM.')
    from_line = f'FROM gcr.io/oss-fuzz-base/base-builder@{match.group(1)}\n'
    step = '' if TOOLCHAIN_MARKER in original else TOOLCHAIN_STEP
    dockerfile = (original[:match.start()] + from_line + step +
                  original[match.end():])
    if dockerfile == original:
        return False
    with open(dockerfile_path, 'w', encoding='utf-8') as handle:
        handle.write(dockerfile)
    return True


def integrate(target, name):
    """Integrates |target| as the bug benchmark |name|."""
    commit_date = target['commit_date'] or get_commit_date(
        target['repo'], target['commit'])
    integration.integrate_benchmark(target['project'], target['fuzz_target'],
                                    name, target['commit'], commit_date)
    benchmark_dir = os.path.join(benchmark_utils.BENCHMARKS_DIR, name)
    patch_dockerfile(os.path.join(benchmark_dir, 'Dockerfile'))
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
                if patch_dockerfile(os.path.join(benchmark_dir, 'Dockerfile')):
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
