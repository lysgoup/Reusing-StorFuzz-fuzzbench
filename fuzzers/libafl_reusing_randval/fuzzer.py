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
"""Ablation of libafl_reusing: --reusing-ablation random-val.

libafl_reusing (same LibAFL_reusing commit, same build, same scan) with one
ingredient removed: random bytes of the pool values' lengths at the tainted
ranges (the scan's values removed). Everything else is the real arm's, so the
difference from libafl_reusing is that one ingredient.
"""

from fuzzers.libafl_reusing import fuzzer as libafl_reusing_fuzzer

# libafl_reusing.fuzz() reads this when it builds the command line.
libafl_reusing_fuzzer.ABLATION = 'random-val'

build = libafl_reusing_fuzzer.build
fuzz = libafl_reusing_fuzzer.fuzz
get_stats = libafl_reusing_fuzzer.get_stats
