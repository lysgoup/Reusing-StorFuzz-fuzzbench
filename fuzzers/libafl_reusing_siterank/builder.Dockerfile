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

# libafl_reusing plus rarity-ordered, depth-first spending of each visit
# (reusing_core::rarity, stage.rs): live range sets sorted rarest site first,
# each gets RARE_DEPTH (32) pool values in a row and RARE_EXTEND (32) more
# whenever a try adds a corpus entry, inside the unchanged round-robin budget
# (3 per live set, 256..8192). The earlier pin (436edffe) only reordered the
# sets; with every set getting its 3 values per visit anyway, that changed
# nothing. A branch-opening value sits a median 84-260 entries into its bucket
# (scheduling-test), tens of visits away at 3 a visit; simulated, depth 32
# reached it in fewer visits on every benchmark checked.
# c581f84f is 6b959712 (the libafl_reusing pin) plus the rarity-ordering commit
# (436edffe) plus this one, on branch siterank-pure. The pin is f6cad871:
# c581f84f plus the restart cap libafl_reusing got (e7e10db8, the stage giving
# a testcase up after 3 restarts); pinned so a later push cannot change this
# build.
ARG LIBAFL_REUSING_COMMIT=f6cad871e6891371e62773269ca907de7f307ccf
RUN git clone --branch siterank-pure \
        https://github.com/lysgoup/LibAFL_reusing.git /libafl-reusing && \
    cd /libafl-reusing && \
    git checkout ${LIBAFL_REUSING_COMMIT}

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
