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
"""Integration code for Angora fuzzer."""

import os
import shutil
import subprocess
import threading
from pathlib import Path
from fuzzers import utils

ANGORA_BIN = '/angora/bin'
ANGORA_TOOLS = '/angora/tools'
ABILIST_PATH = '/tmp/angora_extra_abilist.txt'
EXTRA_ABILISTS_PATH = Path("/tmp")
# Libraries already covered by Angora's built-in abilists — skip them.
_ABILIST_SKIP = {
    'libgcc_s.so', 'libstdc++.so', 'libc.so',
    'libm.so', 'libpthread.so', 'libdl.so',
}

BENCHMARK_TO_ABILISTS = {
    # zlib을 외부 link하는 벤치마크 (libz_abilist.txt가 zlib 심볼 전체를 커버)
    "libpng_libpng_read_fuzzer":  [EXTRA_ABILISTS_PATH / "libz_abilist.txt"],

    # libxslt: libxml2 경유 zlib + libgcrypt(XPath crypto 확장)
    "libxslt_xpath":              [EXTRA_ABILISTS_PATH / "libgcrypt_abilist.txt"],

    # systemd: util-linux의 libmount
    "systemd_fuzz-link-parser":   [EXTRA_ABILISTS_PATH / "libmount_abilist.txt"],
}

# ---------------------------------------------------------------------------
# DFSan uninstrumented 심볼 목록
# 출처: angora_wpqkf-build_all.log 의 'undefined reference to `dfs$XXX`' 파싱
# 시스템 패키지/어셈블리로 빌드된 라이브러리는 dfs$ 래퍼 심볼이 없으므로
# uninstrumented 처리해 링킹 오류를 방지한다.
# ---------------------------------------------------------------------------

_ZLIB_SYMBOLS = [
    "adler32", "adler32_z",
    "compress", "compress2", "compressBound",
    "crc32", "crc32_z",
    "crc32_combine_gen", "crc32_combine_op",                  # ← 추가
    "deflate", "deflateEnd", "deflateGetDictionary",          # ← deflateGetDictionary 추가
    "deflateInit2_", "deflateInit_", "deflateReset",
    "gzclose", "gzdirect", "gzdopen", "gzopen64", "gzread", "gzwrite",
    "inflate",
    "inflateCodesUsed",                                       # ← 추가
    "inflateEnd", "inflateInit2_", "inflateInit_",
    "inflateReset", "inflateSetDictionary",
    "inflateValidate",                                        # ← 추가 (이번 케이스의 직접 원인)
    "uncompress", "uncompress2",
    "zlibVersion",
]

_LZMA_SYMBOLS = [
    "lzma_auto_decoder",
    "lzma_code",
    "lzma_end",
    "lzma_properties_decode",
]

# OpenSSL x86_64 어셈블리 심볼 (AES-NI / BSAES / RSA / SHA / GCM 등)
_OPENSSL_ASM_SYMBOLS = [
    # AES
    "AES_cbc_encrypt", "AES_decrypt", "AES_encrypt",
    "aesni_cbc_encrypt", "aesni_cbc_sha1_enc", "aesni_cbc_sha256_enc",
    "aesni_ccm64_decrypt_blocks", "aesni_ccm64_encrypt_blocks",
    "aesni_ctr32_encrypt_blocks", "aesni_decrypt", "aesni_ecb_encrypt",
    "aesni_encrypt", "aesni_gcm_decrypt", "aesni_gcm_encrypt",
    "aesni_multi_cbc_encrypt", "aesni_set_decrypt_key", "aesni_set_encrypt_key",
    "aesni_xts_decrypt", "aesni_xts_encrypt",
    "bsaes_cbc_encrypt", "bsaes_ctr32_encrypt_blocks",
    "bsaes_xts_decrypt", "bsaes_xts_encrypt",
    "vpaes_cbc_encrypt", "vpaes_decrypt", "vpaes_encrypt",
    "vpaes_set_decrypt_key", "vpaes_set_encrypt_key",
    "private_AES_set_decrypt_key", "private_AES_set_encrypt_key",
    # RC4 / Camellia
    "RC4", "RC4_options", "rc4_md5_enc", "private_RC4_set_key",
    "Camellia_DecryptBlock_Rounds", "Camellia_Ekeygen",
    "Camellia_EncryptBlock_Rounds", "Camellia_cbc_encrypt",
    # BN (bignum)
    "bn_GF2m_mul_2x2", "bn_from_montgomery", "bn_gather5", "bn_get_bits5",
    "bn_mul_mont", "bn_mul_mont_gather5", "bn_power5", "bn_scatter5",
    # RSAZ (AVX2)
    "rsaz_1024_gather5_avx2", "rsaz_1024_mul_avx2",
    "rsaz_1024_norm2red_avx2", "rsaz_1024_red2norm_avx2",
    "rsaz_1024_scatter5_avx2", "rsaz_1024_sqr_avx2",
    "rsaz_512_gather4", "rsaz_512_mul", "rsaz_512_mul_by_one",
    "rsaz_512_mul_gather4", "rsaz_512_mul_scatter4",
    "rsaz_512_scatter4", "rsaz_512_sqr", "rsaz_avx2_eligible",
    # ECP NIST P-256
    "ecp_nistz256_from_mont", "ecp_nistz256_mul_mont", "ecp_nistz256_neg",
    "ecp_nistz256_point_add", "ecp_nistz256_point_add_affine",
    "ecp_nistz256_point_double", "ecp_nistz256_select_w5",
    "ecp_nistz256_select_w7", "ecp_nistz256_sqr_mont",
    # GCM / GHASH
    "gcm_ghash_4bit", "gcm_ghash_avx", "gcm_ghash_clmul",
    "gcm_gmult_4bit", "gcm_gmult_avx", "gcm_gmult_clmul",
    "gcm_init_avx", "gcm_init_clmul",
    # SHA / MD5 / Whirlpool
    "sha1_block_data_order", "sha1_multi_block",
    "sha256_block_data_order", "sha256_multi_block",
    "sha512_block_data_order",
    "md5_block_asm_data_order",
    "whirlpool_block",
    # misc
    "OPENSSL_cleanse", "OPENSSL_ia32_cpuid", "OPENSSL_ia32_rdrand", "OPENSSL_cpuid_setup",
]

# libjpeg-turbo SIMD 심볼 (SSE2 / AVX2 어셈블리)
_LIBJPEG_SIMD_SYMBOLS = [
    "jpeg_simd_cpu_support",
    "jsimd_convsamp_avx2", "jsimd_convsamp_float_sse2", "jsimd_convsamp_sse2",
    "jsimd_encode_mcu_AC_first_prepare_sse2",
    "jsimd_encode_mcu_AC_refine_prepare_sse2",
    "jsimd_extbgr_gray_convert_avx2", "jsimd_extbgr_gray_convert_sse2",
    "jsimd_extbgr_ycc_convert_avx2", "jsimd_extbgr_ycc_convert_sse2",
    "jsimd_extbgrx_gray_convert_avx2", "jsimd_extbgrx_gray_convert_sse2",
    "jsimd_extbgrx_ycc_convert_avx2", "jsimd_extbgrx_ycc_convert_sse2",
    "jsimd_extrgb_gray_convert_avx2", "jsimd_extrgb_gray_convert_sse2",
    "jsimd_extrgb_ycc_convert_avx2", "jsimd_extrgb_ycc_convert_sse2",
    "jsimd_extrgbx_gray_convert_avx2", "jsimd_extrgbx_gray_convert_sse2",
    "jsimd_extrgbx_ycc_convert_avx2", "jsimd_extrgbx_ycc_convert_sse2",
    "jsimd_extxbgr_gray_convert_avx2", "jsimd_extxbgr_gray_convert_sse2",
    "jsimd_extxbgr_ycc_convert_avx2", "jsimd_extxbgr_ycc_convert_sse2",
    "jsimd_extxrgb_gray_convert_avx2", "jsimd_extxrgb_gray_convert_sse2",
    "jsimd_extxrgb_ycc_convert_avx2", "jsimd_extxrgb_ycc_convert_sse2",
    "jsimd_fdct_float_sse", "jsimd_fdct_ifast_sse2",
    "jsimd_fdct_islow_avx2", "jsimd_fdct_islow_sse2",
    "jsimd_h2v1_downsample_avx2", "jsimd_h2v1_downsample_sse2",
    "jsimd_h2v1_extbgr_merged_upsample_avx2",
    "jsimd_h2v1_extbgr_merged_upsample_sse2",
    "jsimd_h2v1_extbgrx_merged_upsample_avx2",
    "jsimd_h2v1_extbgrx_merged_upsample_sse2",
    "jsimd_h2v1_extrgb_merged_upsample_avx2",
    "jsimd_h2v1_extrgb_merged_upsample_sse2",
    "jsimd_h2v1_extrgbx_merged_upsample_avx2",
    "jsimd_h2v1_extrgbx_merged_upsample_sse2",
    "jsimd_h2v1_extxbgr_merged_upsample_avx2",
    "jsimd_h2v1_extxbgr_merged_upsample_sse2",
    "jsimd_h2v1_extxrgb_merged_upsample_avx2",
    "jsimd_h2v1_extxrgb_merged_upsample_sse2",
    "jsimd_h2v1_fancy_upsample_avx2", "jsimd_h2v1_fancy_upsample_sse2",
    "jsimd_h2v1_merged_upsample_avx2", "jsimd_h2v1_merged_upsample_sse2",
    "jsimd_h2v1_upsample_avx2", "jsimd_h2v1_upsample_sse2",
    "jsimd_h2v2_downsample_avx2", "jsimd_h2v2_downsample_sse2",
    "jsimd_h2v2_extbgr_merged_upsample_avx2",
    "jsimd_h2v2_extbgr_merged_upsample_sse2",
    "jsimd_h2v2_extbgrx_merged_upsample_avx2",
    "jsimd_h2v2_extbgrx_merged_upsample_sse2",
    "jsimd_h2v2_extrgb_merged_upsample_avx2",
    "jsimd_h2v2_extrgb_merged_upsample_sse2",
    "jsimd_h2v2_extrgbx_merged_upsample_avx2",
    "jsimd_h2v2_extrgbx_merged_upsample_sse2",
    "jsimd_h2v2_extxbgr_merged_upsample_avx2",
    "jsimd_h2v2_extxbgr_merged_upsample_sse2",
    "jsimd_h2v2_extxrgb_merged_upsample_avx2",
    "jsimd_h2v2_extxrgb_merged_upsample_sse2",
    "jsimd_h2v2_fancy_upsample_avx2", "jsimd_h2v2_fancy_upsample_sse2",
    "jsimd_h2v2_merged_upsample_avx2", "jsimd_h2v2_merged_upsample_sse2",
    "jsimd_h2v2_upsample_avx2", "jsimd_h2v2_upsample_sse2",
    "jsimd_huff_encode_one_block_sse2",
    "jsimd_idct_2x2_sse2", "jsimd_idct_4x4_sse2",
    "jsimd_idct_float_sse2", "jsimd_idct_ifast_sse2",
    "jsimd_idct_islow_avx2", "jsimd_idct_islow_sse2",
    "jsimd_quantize_avx2", "jsimd_quantize_float_sse2", "jsimd_quantize_sse2",
    "jsimd_rgb_gray_convert_avx2", "jsimd_rgb_gray_convert_sse2",
    "jsimd_rgb_ycc_convert_avx2", "jsimd_rgb_ycc_convert_sse2",
    "jsimd_ycc_extbgr_convert_avx2", "jsimd_ycc_extbgr_convert_sse2",
    "jsimd_ycc_extbgrx_convert_avx2", "jsimd_ycc_extbgrx_convert_sse2",
    "jsimd_ycc_extrgb_convert_avx2", "jsimd_ycc_extrgb_convert_sse2",
    "jsimd_ycc_extrgbx_convert_avx2", "jsimd_ycc_extrgbx_convert_sse2",
    "jsimd_ycc_extxbgr_convert_avx2", "jsimd_ycc_extxbgr_convert_sse2",
    "jsimd_ycc_extxrgb_convert_avx2", "jsimd_ycc_extxrgb_convert_sse2",
    "jsimd_ycc_rgb_convert_avx2", "jsimd_ycc_rgb_convert_sse2",
]

# openh264 SIMD 심볼 (SSE2 / SSSE3 / AVX2 / MMX 어셈블리)
_OPENH264_SIMD_SYMBOLS = [
    "DeblockChromaEq4H_ssse3", "DeblockChromaEq4V_ssse3",
    "DeblockChromaLt4H_ssse3", "DeblockChromaLt4V_ssse3",
    "DeblockLumaEq4V_ssse3", "DeblockLumaLt4V_ssse3",
    "DeblockLumaTransposeH2V_sse2", "DeblockLumaTransposeV2H_sse2",
    "ExpandPictureChromaAlign_sse2", "ExpandPictureChromaUnalign_sse2",
    "ExpandPictureLuma_sse2",
    "IdctFourResAddPred_avx2", "IdctResAddPred_avx2",
    "IdctResAddPred_mmx", "IdctResAddPred_sse2",
    "McChromaWidthEq4_mmx", "McChromaWidthEq8_sse2", "McChromaWidthEq8_ssse3",
    "McCopyWidthEq16_sse2", "McCopyWidthEq16_sse3", "McCopyWidthEq8_mmx",
    "McHorVer02Height5_sse2", "McHorVer02Height9Or17_sse2",
    "McHorVer02Width16Or17S16ToU8_avx2", "McHorVer02Width4S16ToU8_avx2",
    "McHorVer02Width4S16ToU8_ssse3", "McHorVer02Width5S16ToU8_avx2",
    "McHorVer02Width5S16ToU8_ssse3", "McHorVer02Width8S16ToU8_avx2",
    "McHorVer02Width9S16ToU8_avx2", "McHorVer02WidthEq8_sse2",
    "McHorVer02WidthGe8S16ToU8_ssse3", "McHorVer02_avx2", "McHorVer02_ssse3",
    "McHorVer20Width16U8ToS16_avx2", "McHorVer20Width17U8ToS16_avx2",
    "McHorVer20Width4U8ToS16_avx2", "McHorVer20Width4U8ToS16_ssse3",
    "McHorVer20Width5Or9Or17_avx2", "McHorVer20Width5Or9Or17_ssse3",
    "McHorVer20Width5_sse2", "McHorVer20Width8U8ToS16_avx2",
    "McHorVer20Width8U8ToS16_ssse3", "McHorVer20Width9Or17U8ToS16_ssse3",
    "McHorVer20Width9Or17_sse2", "McHorVer20WidthEq16_sse2",
    "McHorVer20WidthEq4_mmx", "McHorVer20WidthEq8_sse2",
    "McHorVer20_avx2", "McHorVer20_ssse3",
    "McHorVer22HorFirst_sse2", "McHorVer22Width4VerLastAlign_sse2",
    "McHorVer22Width4VerLastUnAlign_sse2", "McHorVer22Width5HorFirst_sse2",
    "McHorVer22Width8HorFirst_sse2", "McHorVer22Width8VerLastAlign_sse2",
    "McHorVer22Width8VerLastUnAlign_sse2",
    "PixelAvgWidthEq16_sse2", "PixelAvgWidthEq4_mmx", "PixelAvgWidthEq8_mmx",
    "WelsBlockZero16x16_sse2", "WelsBlockZero8x8_sse2",
    "WelsCPUDetectAVX512", "WelsCPUId", "WelsCPUIdVerify",
    "WelsCPUSupportAVX", "WelsCPUSupportFMA",
    "WelsCopy16x16_sse2", "WelsCopy8x8_mmx",
    "WelsDecoderI16x16LumaPredDcNA_sse2", "WelsDecoderI16x16LumaPredDcTop_sse2",
    "WelsDecoderI16x16LumaPredDc_sse2", "WelsDecoderI16x16LumaPredH_sse2",
    "WelsDecoderI16x16LumaPredPlane_sse2", "WelsDecoderI16x16LumaPredV_sse2",
    "WelsDecoderI4x4LumaPredDDL_mmx", "WelsDecoderI4x4LumaPredDDR_mmx",
    "WelsDecoderI4x4LumaPredHD_mmx", "WelsDecoderI4x4LumaPredHU_mmx",
    "WelsDecoderI4x4LumaPredH_sse2", "WelsDecoderI4x4LumaPredVL_mmx",
    "WelsDecoderI4x4LumaPredVR_mmx",
    "WelsDecoderIChromaPredDcLeft_mmx", "WelsDecoderIChromaPredDcNA_mmx",
    "WelsDecoderIChromaPredDcTop_sse2", "WelsDecoderIChromaPredDc_sse2",
    "WelsDecoderIChromaPredH_mmx", "WelsDecoderIChromaPredPlane_sse2",
    "WelsDecoderIChromaPredV_mmx",
    "WelsEmms", "WelsNonZeroCount_sse2",
]

# php — Boost.Context ASM (fiber/coroutine 전환) + php 내부 함수
_PHP_SYMBOLS = [
    "jump_fcontext",
    "make_fcontext",
    "php_addslashes",
    "php_base64_decode_ex",
    "php_base64_encode",
]

# systemd v252: glibc/libcrypt functions newer than LLVM 11's DFSan abilist.
# Without these the taint build's meson has_function link tests fail on the
# dfs$-renamed calls, report the functions missing, and systemd then defines
# its own static reallocarray/gettid/... against glibc's declarations.
_SYSTEMD_LIBC_SYMBOLS = [
    "copy_file_range",
    "crypt_gensalt_ra",
    "crypt_preferred_method",
    "crypt_ra",
    "getdents64",
    "gettid",
    "memfd_create",
    "reallocarray",
    "renameat2",
    "statx",
]

# 벤치마크 → 인라인 uninstrumented 심볼 목록
# (BENCHMARK_TO_ABILISTS의 외부 파일 방식과 병행 동작)
_BENCHMARK_INLINE_SYMBOLS = {
    "bloaty_fuzz_target":                  _ZLIB_SYMBOLS,
    "bloaty_fuzz_target_52948c":           _ZLIB_SYMBOLS,
    "libpng_libpng_read_fuzzer":           _ZLIB_SYMBOLS,   # ← 추가
    "libxml2_xml":                         _ZLIB_SYMBOLS + _LZMA_SYMBOLS,
    "libxml2_xml_e85b9b":                  _ZLIB_SYMBOLS + _LZMA_SYMBOLS,
    "libxslt_xpath":                       _ZLIB_SYMBOLS + _LZMA_SYMBOLS,
    "freetype2_ftfuzzer":                  _ZLIB_SYMBOLS + _LZMA_SYMBOLS,
    "curl_curl_fuzzer_http":               _OPENSSL_ASM_SYMBOLS,
    "libjpeg-turbo_libjpeg_turbo_fuzzer":  _LIBJPEG_SIMD_SYMBOLS,
    "openh264_decoder_fuzzer":             _OPENH264_SIMD_SYMBOLS,
    "php_php-fuzz-parser_0dbedb":          _PHP_SYMBOLS,
    "systemd_fuzz-link-parser":            _SYSTEMD_LIBC_SYMBOLS,
}

def _append_inline_abilist(abilist_file, benchmark: str) -> int:
    """벤치마크별 인라인 uninstrumented 심볼을 열려 있는 abilist 파일 객체에 기록한다.

    Parameters
    ----------
    abilist_file : writable file object
        build_angora_track() 내부의 full_abilist_file 을 그대로 넘긴다.
    benchmark : str
        os.environ["BENCHMARK"] 값.

    Returns
    -------
    int
        추가된 항목 수 (알 수 없는 벤치마크면 0).
    """
    symbols = _BENCHMARK_INLINE_SYMBOLS.get(benchmark)
    if not symbols:
        return 0

    abilist_file.write(f"# --- {benchmark} inline uninstrumented symbols ---\n")
    for sym in symbols:
        abilist_file.write(f"fun:{sym}=uninstrumented\n")
    abilist_file.write("\n")
    return len(symbols)

def get_blacklist_args(benchmark_name):
    flags = []
    for abilist_path in BENCHMARK_TO_ABILISTS.get(benchmark_name, []):
        flags.append(f"-fsanitize-blacklist={abilist_path}")
    return flags



def _get_dry_run_paths():
    """runner.py와 동일한 규칙으로 dry run 마커/sentinel 경로를 반환한다.

    형식: {EXPERIMENT_FILESTORE}/{EXPERIMENT}/dryrun/dry_run_{opt_in|done}_{TRIAL_ID}
    """
    filestore = os.environ.get('EXPERIMENT_FILESTORE', '/tmp')
    experiment = os.environ.get('EXPERIMENT', 'unknown')
    trial_id = os.environ.get('TRIAL_ID', 'unknown')
    dryrun_dir = os.path.join(filestore, experiment, 'dryrun')
    os.makedirs(dryrun_dir, exist_ok=True)
    opt_in = os.path.join(dryrun_dir, f'dry_run_opt_in_{trial_id}')
    sentinel = os.path.join(dryrun_dir, f'dry_run_done_{trial_id}')
    return opt_in, sentinel

def _watch_angora_dry_run(output_corpus, sentinel_path, stop_event):
    """Angora의 dry run 완료를 감지하는 백그라운드 스레드.

    Angora는 dry run 완료 후 output_corpus/queue/signal/dryrun_finish 를 생성한다.
    파일이 감지되면 sentinel을 생성해 runner.py에 알린다.
    """
    dryrun_finish = Path(output_corpus) / 'queue' / 'signal' / 'dryrun_finish'
    print(f'[DRY_RUN] Angora dry run watcher started. '
          f'Watching: {dryrun_finish}')
    while not stop_event.is_set():
        if dryrun_finish.exists():
            Path(sentinel_path).touch()
            print(f'[DRY_RUN] Angora dry run complete (dryrun_finish found). '
                  f'Sentinel created: {sentinel_path}')
            return
        stop_event.wait(2)
    print('[DRY_RUN] Angora dry run watcher stopped (fuzzer exited).')


def generate_abilist():
    """Generate a DFSan abilist (discard) for all system shared libraries.

    Scanning all .so files rather than using ldd on the fast binary — ldd only
    shows direct dynamic dependencies and misses libraries used by statically
    compiled components (e.g. zlib called from libarchive built from source).
    Running after the fast build also captures any libs installed during it.
    """
    gen_script = os.path.join(ANGORA_TOOLS, 'gen_library_abilist.sh')
    lib_dirs = ['/usr/lib', '/lib', '/usr/local/lib']

    libs = set()
    for lib_dir in lib_dirs:
        if not os.path.isdir(lib_dir):
            continue
        for dirpath, _, filenames in os.walk(lib_dir):
            for fname in filenames:
                if '.so' not in fname:
                    continue
                full = os.path.join(dirpath, fname)
                if not os.path.isfile(full):
                    continue
                base = fname.split('.so')[0] + '.so'
                if base not in _ABILIST_SKIP:
                    libs.add(full)

    with open(ABILIST_PATH, 'w') as out_f:
        for lib in sorted(libs):
            try:
                result = subprocess.run(
                    [gen_script, lib, 'discard'],
                    capture_output=True, text=True, timeout=30,
                )
                if result.stdout:
                    out_f.write(result.stdout)
            except Exception:  # pylint: disable=broad-except
                pass
            
    benchmark = os.environ["BENCHMARK"]
    print(f"[angora-track] BENCHMARK={benchmark!r}") 
    with open(ABILIST_PATH, 'w') as out_f:
        # 기존: 외부 abilist 파일 병합
        for abilist_path in BENCHMARK_TO_ABILISTS.get(benchmark, []):
            with open(abilist_path) as current_abilist_file:
                out_f.write(f"# {abilist_path}\n")
                out_f.write(current_abilist_file.read())
                out_f.write("\n")

        # 추가: 벤치마크별 인라인 uninstrumented 심볼
        n = _append_inline_abilist(out_f, benchmark)
        if n:
            print(f"[angora] appended {n} inline uninstrumented entries "
                  f"for {benchmark}")
    full_abilist_path = Path(ABILIST_PATH)        
    abilist_size = full_abilist_path.stat().st_size                       
    print(f"[angora-track] abilist={full_abilist_path} size={abilist_size}B")
    if abilist_size == 0:
        print(f"[angora-track] WARNING: empty abilist for {benchmark!r}; "
              f"DFSan may fail to link uninstrumented system libraries.")
            
    print(f'[build] Generated abilist for {len(libs)} libs at {ABILIST_PATH}')
    return ABILIST_PATH


def build():
    """Build benchmark twice with Angora instrumentation: fast then taint."""
    fuzz_target = utils.get_config_value('fuzz_target')
    out = os.environ['OUT']

    base_env = os.environ.copy()
    base_env['CC'] = f'{ANGORA_BIN}/angora-clang'
    base_env['CXX'] = f'{ANGORA_BIN}/angora-clang++'
    base_env['LD'] = f'{ANGORA_BIN}/angora-clang'
    # Let angora-clang manage its own flags; clear FuzzBench defaults.
    base_env['CFLAGS'] = ''
    base_env['CXXFLAGS'] = ''

    # --- fast binary ---
    fast_env = base_env.copy()
    fast_env['USE_FAST'] = '1'
    fast_env['FUZZER_LIB'] = '/libfuzzer-harness-fast.a'
    fast_env["ANGORA_PASS_LOG_DIR"] = str(Path(fast_env["OUT"]))
    print('[build] Building fast binary')
    # Snapshot $OUT before build so we can clean up between the two builds.
    out_before = set(os.listdir(out))
    with utils.restore_directory(os.environ['SRC']):
        utils.build_benchmark(fast_env)
    shutil.move(
        os.path.join(out, fuzz_target),
        os.path.join(out, fuzz_target + '.fast'),
    )

    # Remove files/dirs that the first build added to $OUT so the second
    # build.sh does not trip on already-existing paths (e.g. mkdir /out/seeds/).
    for item in os.listdir(out):
        if item == fuzz_target + '.fast':
            continue
        if item == "cmpid_fast.txt":
            continue
        if item not in out_before:
            item_path = os.path.join(out, item)
            if os.path.isdir(item_path):
                shutil.rmtree(item_path)
            else:
                os.remove(item_path)

    # --- taint binary ---
    # Generate abilist from the fast binary's shared-lib dependencies so that
    # DFSan does not rename external symbols to dfs$* (causing link errors).
    abilist = generate_abilist()

    taint_env = base_env.copy()
    taint_env['USE_TRACK'] = '1'
    taint_env['FUZZER_LIB'] = '/libfuzzer-harness-taint.a'
    taint_env['ANGORA_TAINT_RULE_LIST'] = abilist
    print('[build] Building taint binary')
    taint_env["ANGORA_PASS_LOG_DIR"] = str(Path(taint_env["OUT"]))
    # The FuzzBench builder image ships /usr/local/lib/libc++.a which conflicts
    # with Angora's DFSan-instrumented libc++abitrack.a. Temporarily hide the
    # system libc++ so the linker uses only Angora's track version.
    _CONFLICTING_LIBS = [
        '/usr/local/lib/libc++.a',
        '/usr/local/lib/libc++abi.a',
    ]
    renamed = []
    for lib in _CONFLICTING_LIBS:
        if os.path.exists(lib):
            os.rename(lib, lib + '.bak')
            renamed.append(lib)
    try:
        utils.build_benchmark(taint_env)
    finally:
        for lib in renamed:
            os.rename(lib + '.bak', lib)
    shutil.move(
        os.path.join(out, fuzz_target),
        os.path.join(out, fuzz_target + '.taint'),
    )

    # Make the Angora fuzzer binary available inside $OUT.
    shutil.copy(f'{ANGORA_BIN}/fuzzer', os.path.join(out, 'angora_fuzzer'))

    # FuzzBench's runner locates the target via get_fuzz_target_binary(), which
    # looks for the canonical name. Copy .fast as the placeholder so it's found,
    # then fuzz() derives .fast/.taint from the returned path.
    shutil.copy(
        os.path.join(out, fuzz_target + '.fast'),
        os.path.join(out, fuzz_target),
    )


def fuzz(input_corpus, output_corpus, target_binary):
    """Run Angora fuzzer on target."""
    utils.create_seed_file_for_empty_corpus(input_corpus)

    # Angora refuses to start if the output directory already exists.
    # FuzzBench pre-creates /out/corpus in the runner image (empty); remove it
    # so Angora can create its own structure (angora/queue/, etc.) there.
    if os.path.exists(output_corpus):
        shutil.rmtree(output_corpus)

    out_path = Path(os.environ["OUT"])
    fuzz_target_name = os.environ["FUZZ_TARGET"]
    fast_binary = target_binary + '.fast'
    taint_binary = target_binary + '.taint'
    angora_fuzzer = os.path.join(os.environ['OUT'], 'angora_fuzzer')
    # logs_dir = os.path.join(os.environ['EXPERIMENT_FILESTORE'], os.environ['EXPERIMENT'], 'logs')
    filestore = os.environ.get('EXPERIMENT_FILESTORE', '/tmp')
    experiment = os.environ.get('EXPERIMENT', 'unknown')
    fuzzer_name = os.environ.get('FUZZER', 'unknown')
    logs_dir = Path(filestore) / experiment / 'logs'

    os.makedirs(logs_dir, exist_ok=True)

    shutil.copy(str(out_path / "cmpid_fast.txt"), str(logs_dir / f"{fuzz_target_name}_{fuzzer_name}_cmpid_fast.txt"))
    shutil.copy(str(out_path / "cmpid_track.txt"), str(logs_dir / f"{fuzz_target_name}_{fuzzer_name}_cmpid_track.txt"))

    # config.yaml 옵션 읽기
    only_dryrun = os.environ.get('ONLY_DRYRUN', 'false').lower() == 'true'
    analysis_mode = os.environ.get('ANALYSIS_MODE', 'false').lower() == 'true'
    print(f"[DEBUG] Config: ONLY_DRYRUN={only_dryrun}, ANALYSIS_MODE={analysis_mode}")

    # Dry run opt-in: runner.py에 dry run이 있음을 알림
    dry_run_opt_in_path, dry_run_sentinel_path = _get_dry_run_paths()
    Path(dry_run_opt_in_path).touch()
    print(f'[DRY_RUN] Angora dry run opt-in marker created: {dry_run_opt_in_path}')

    # Dry run 완료 감지 watcher 시작 (dryrun_finish 파일 감시)
    watcher_stop = threading.Event()
    watcher = threading.Thread(
        target=_watch_angora_dry_run,
        args=(str(output_corpus), dry_run_sentinel_path, watcher_stop),
        daemon=True,
    )
    watcher.start()
    
    fuzzer_cmd = [
        angora_fuzzer,
        f"-i={input_corpus}",
        f"-o={output_corpus}",
        f"-t={taint_binary}",
    ]
    if only_dryrun:
        fuzzer_cmd.append("--only-dryrun")
    if analysis_mode:
        fuzzer_cmd.append("--analysis-mode")
    fuzzer_cmd += ["--", str(fast_binary), "@@"]
    # Disable CPU binding — Docker containers do not support affinity syscalls.
    env = os.environ.copy()
    env['ANGORA_DISABLE_CPU_BINDING'] = '1'

    print(f'[fuzz] Running: {" ".join(fuzzer_cmd)}')
    angora_proc = subprocess.Popen(fuzzer_cmd, env=env)
    try:
        angora_proc.wait()
    except KeyboardInterrupt:
        angora_proc.wait()
    finally:
        watcher_stop.set()
        watcher.join(timeout=5)
