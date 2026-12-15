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
"""The LibAFL duo with a reusing client on both cores: libafl_duo's build,
run with --duo-mode reusing2 (see fuzzers/libafl_duo)."""

from fuzzers.libafl_duo import fuzzer as libafl_duo_fuzzer


def get_stats(output_corpus, fuzzer_log):
    """Gets fuzzer stats for LibAFL."""
    return libafl_duo_fuzzer.get_stats(output_corpus, fuzzer_log)


def build():
    """Build benchmark."""
    libafl_duo_fuzzer.build()


def fuzz(input_corpus, output_corpus, target_binary):
    """Run fuzzer."""
    libafl_duo_fuzzer.fuzz(input_corpus,
                           output_corpus,
                           target_binary,
                           duo_mode='reusing2')
