#!/usr/bin/env python3
"""Checks, and optionally downloads, the public ClusterFuzz corpus of every
bug benchmark (benchmarks/bug_*).

OSS-Fuzz publishes the latest corpus backup of a fuzz target at
  https://storage.googleapis.com/<project>-backup.clusterfuzz-external.appspot.com/
      corpus/libFuzzer/<project>_<fuzz_target>/public.zip
for projects that allow it; others answer 403, and a target that ClusterFuzz
does not know (or that has no backup yet) answers 404.

Usage:
  python3 benchmarks/check_public_corpora.py            # report only
  python3 benchmarks/check_public_corpora.py -d seeds   # also download
  python3 benchmarks/check_public_corpora.py -t         # every row of
                                                        # bug_targets.tsv

With --download, each available corpus is unpacked into
<dir>/<benchmark>/, the layout that run_experiment.py's
--custom-seed-corpus-dir expects. A results TSV is written to
<dir or .>/public_corpora.tsv.
"""

import argparse
import concurrent.futures
import glob
import os
import shutil
import sys
import tempfile
import urllib.error
import urllib.request
import zipfile

import yaml

BENCHMARKS_DIR = os.path.dirname(os.path.abspath(__file__))
URL = ('https://storage.googleapis.com/{project}-backup.clusterfuzz-external'
       '.appspot.com/corpus/libFuzzer/{project}_{target}/public.zip')
# FuzzBench's runner drops seed files over 1 MB (CORPUS_ELEMENT_BYTES_LIMIT).
SEED_BYTES_LIMIT = 1 * 1024 * 1024
TIMEOUT = 60


def read_benchmarks(pattern):
    """Returns (benchmark, project, fuzz_target) for each bug benchmark."""
    benchmarks = []
    for path in sorted(glob.glob(os.path.join(BENCHMARKS_DIR, pattern))):
        yaml_path = os.path.join(path, 'benchmark.yaml')
        if not os.path.isfile(yaml_path):
            continue
        with open(yaml_path, encoding='utf-8') as handle:
            config = yaml.safe_load(handle)
        benchmarks.append((os.path.basename(path), config['project'],
                           config['fuzz_target']))
    return benchmarks


def read_targets_file(path):
    """Returns (benchmark, project, fuzz_target) for each row of the targets
    file that integrate_bug_benchmarks.py reads, integrated or not."""
    sys.path.insert(0, os.path.dirname(BENCHMARKS_DIR))
    from benchmarks import integrate_bug_benchmarks as integrate  # pylint: disable=import-outside-toplevel
    return [(integrate.get_benchmark_name(t), t['project'], t['fuzz_target'])
            for t in integrate.read_targets(path)]


def probe(url):
    """Returns (HTTP status, total size in bytes or None) of |url|, fetching
    one byte only."""
    request = urllib.request.Request(url, headers={'Range': 'bytes=0-0'})
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            content_range = response.headers.get('Content-Range', '')
            size = content_range.rsplit('/', 1)[-1]
            return response.status, int(size) if size.isdigit() else None
    except urllib.error.HTTPError as error:
        return error.code, None
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        return f'error: {error}', None


def download(url, destination):
    """Unpacks the corpus at |url| into |destination|, keeping only files
    FuzzBench would use. Returns (files kept, files dropped as too large)."""
    with tempfile.TemporaryDirectory() as tmp:
        archive = os.path.join(tmp, 'public.zip')
        with urllib.request.urlopen(url, timeout=TIMEOUT) as response, \
                open(archive, 'wb') as handle:
            shutil.copyfileobj(response, handle)
        if os.path.isdir(destination):
            shutil.rmtree(destination)
        os.makedirs(destination)
        kept = dropped = 0
        with zipfile.ZipFile(archive) as corpus:
            for info in corpus.infolist():
                if info.is_dir():
                    continue
                if info.file_size > SEED_BYTES_LIMIT:
                    dropped += 1
                    continue
                # Flatten names: never write outside |destination|.
                name = f'{kept:07d}_{os.path.basename(info.filename)}'
                with corpus.open(info) as source, \
                        open(os.path.join(destination, name), 'wb') as target:
                    shutil.copyfileobj(source, target)
                kept += 1
    return kept, dropped


def check(benchmark, project, target, download_dir):
    """Returns the TSV row for one benchmark."""
    url = URL.format(project=project, target=target)
    status, size = probe(url)
    row = {
        'benchmark': benchmark,
        'project': project,
        'fuzz_target': target,
        'status': status,
        'zip_bytes': '' if size is None else size,
        'seeds': '',
        'dropped_over_1mb': '',
        'url': url,
    }
    if download_dir and status in (200, 206):
        try:
            kept, dropped = download(url, os.path.join(download_dir,
                                                       benchmark))
            row['seeds'], row['dropped_over_1mb'] = kept, dropped
        except (urllib.error.URLError, zipfile.BadZipFile, OSError) as error:
            row['status'] = f'download failed: {error}'
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('-d', '--download', metavar='DIR',
                        help='Download available corpora into DIR/<benchmark>.')
    parser.add_argument('-b', '--benchmarks', default='bug_*',
                        help='Glob of benchmark directories. '
                        'Default: %(default)s')
    parser.add_argument('-t', '--targets', nargs='?', metavar='TSV',
                        const=os.path.join(BENCHMARKS_DIR, 'bug_targets.tsv'),
                        help='Read the targets file (default: '
                        'benchmarks/bug_targets.tsv) instead of benchmark '
                        'directories, so that targets not integrated yet are '
                        'included.')
    parser.add_argument('-j', '--jobs', type=int, default=8,
                        help='Parallel requests. Default: %(default)s')
    args = parser.parse_args()

    benchmarks = (read_targets_file(args.targets)
                  if args.targets else read_benchmarks(args.benchmarks))
    if not benchmarks:
        sys.exit(f'No benchmarks match {args.benchmarks} in {BENCHMARKS_DIR}.')
    if args.download:
        os.makedirs(args.download, exist_ok=True)

    with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
        rows = list(
            pool.map(lambda b: check(*b, args.download), benchmarks))

    columns = list(rows[0])
    out_path = os.path.join(args.download or '.', 'public_corpora.tsv')
    with open(out_path, 'w', encoding='utf-8') as handle:
        handle.write('\t'.join(columns) + '\n')
        for row in rows:
            handle.write('\t'.join(str(row[c]) for c in columns) + '\n')

    available = [r for r in rows if r['status'] in (200, 206)]
    for row in rows:
        mark = 'OK ' if row in available else '-- '
        size = (f"{int(row['zip_bytes']) / 1e6:8.1f} MB"
                if row['zip_bytes'] != '' else ' ' * 11)
        seeds = f"  {row['seeds']} seeds" if row['seeds'] != '' else ''
        print(f"{mark}{row['benchmark']:32} {str(row['status']):>4} "
              f"{size}{seeds}")
    print(f'\n{len(available)}/{len(rows)} have a public corpus. '
          f'Results: {out_path}')


if __name__ == '__main__':
    main()
