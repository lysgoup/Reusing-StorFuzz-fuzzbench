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

ARG parent_image

FROM gcr.io/oss-fuzz-base/base-builder@sha256:87ca1e9e19235e731fac8de8d1892ebe8d55caf18e7aa131346fc582a2034fdd AS fuzzer_builder
RUN apt-get update && \
    apt-get upgrade -yq

    SHELL [ "/bin/bash", "-c" ]
    # Install dependencies.
    RUN apt-get update && \
        apt-get remove -y llvm-10 && \
        apt-get install -y \
            build-essential \
            lsb-release wget software-properties-common gnupg && \
        apt-get install -y wget libstdc++5 libtool-bin automake flex bison \
            libglib2.0-dev libpixman-1-dev python3-setuptools unzip \
            apt-utils apt-transport-https ca-certificates joe curl && \
        wget https://apt.llvm.org/llvm.sh && chmod +x llvm.sh && ./llvm.sh 17
    
    RUN wget https://gist.githubusercontent.com/tokatoka/26f4ba95991c6e33139999976332aa8e/raw/698ac2087d58ce5c7a6ad59adce58dbfdc32bd46/createAliases.sh && chmod u+x ./createAliases.sh && ./createAliases.sh
    
    # Uninstall old Rust & Install the latest one.
    RUN if which rustup; then rustup self uninstall -y; fi && \
        curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs > /rustup.sh && \
        sh /rustup.sh --default-toolchain 1.90.0 -y && \
        rm /rustup.sh

# libafl_reusing plus both pool-aware scheduling changes (reusing_core):
# the remaining-pool weight bonus of libafl_reusing_poolweight (weight times
# 1 + beta * untried pool share), and on top of it the relaxed non-favored
# skip (reusing_core::skip) -- 0.95 scaled by the live share of the current
# favored winners, down to no filter at all when every one is retired, and
# back to stock once every seed's pool is spent. ed0d0eca is 710c35cf (the
# libafl_reusing_poolweight pin) plus exactly the skip commit and its log
# lines, so the arms differ only by the relaxation.
# The commit is on branch storfuzz-comparison; pinned to it so a later push
# cannot change this build.
ARG LIBAFL_REUSING_COMMIT=ed0d0eca8b118f1feb2fcf3cb840cee3af216744
RUN git clone --branch storfuzz-comparison \
        https://github.com/lysgoup/LibAFL_reusing.git /libafl-reusing && \
    cd /libafl-reusing && \
    git checkout ${LIBAFL_REUSING_COMMIT}

# No forced seed loading for the _filter arm: back to the stock
# load_initial_inputs, so only coverage-interesting seeds enter the corpus
# (the pinned source bakes the forced call in; undo just that).
RUN sed -i 's/load_initial_inputs_forced/load_initial_inputs/' \
        /libafl-reusing/fuzzers/reusing_fuzzbench_in_process/src/lib.rs

# Compile libafl.
RUN cd /libafl-reusing/fuzzers/reusing_fuzzbench_in_process && \
    unset CFLAGS CXXFLAGS && \
    export LIBAFL_EDGES_MAP_SIZE_MAX=4194304 && \
    PATH="/root/.cargo/bin/:$PATH" cargo build --profile release-fuzzbench --features no_link_main

# Auxiliary weak references.
RUN cd /libafl-reusing/fuzzers/reusing_fuzzbench_in_process && \
    clang -c stub_rt.c && \
    ar r /libafl-reusing/stub_rt.a stub_rt.o


FROM $parent_image

RUN apt-get update && \
    apt-get upgrade -yq

RUN apt-get update && \
    apt-get install -y \
    file 					\
	lsb-release \
    wget \
    software-properties-common \
    gnupg \
    libz3-dev


# Get LLVM 17
RUN wget https://apt.llvm.org/llvm.sh && \
    bash llvm.sh 17

RUN wget https://gist.githubusercontent.com/tokatoka/26f4ba95991c6e33139999976332aa8e/raw/698ac2087d58ce5c7a6ad59adce58dbfdc32bd46/createAliases.sh && \
    chmod u+x ./createAliases.sh && \
    ./createAliases.sh

COPY --from=fuzzer_builder /libafl-reusing/ /libafl-reusing/
