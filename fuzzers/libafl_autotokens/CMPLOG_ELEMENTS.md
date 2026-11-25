# libafl_stats의 cmplog 관련 요소

`libafl_stats`(이 폴더는 그 복사본)가 빌드하는 퍼저는 LibAFL
(`aflplusplus/LibAFL`, `bb579e62` = 0.13.1)의 `fuzzers/fuzzbench`이다. 여기에
cmplog가 들어가는 곳은 세 층이다: 대상 프로그램 계측, 런타임 라이브러리, 퍼저
stage. 아래 행 번호는 패치를 적용하기 전의 원본 기준이다(로컬
`LibAFL_reusing/fuzzers/fuzzbench`가 `bb579e62` 그대로라 거기서 볼 수 있다).

## 1. 컴파일 계측 (대상 프로그램에 심는 것) — `src/bin/libafl_cc.rs`

| 행 | 코드 | 역할 |
|---|---|---|
| 20 | `-fsanitize-coverage=trace-pc-guard,trace-cmp` | `trace-pc-guard`는 edge 커버리지(필요). `trace-cmp`가 정수 비교 hook(`__sanitizer_cov_trace_cmp1/2/4/8`, `…_switch`)을 심는다. |
| 36 | `.add_pass(LLVMPasses::CmpLogRtn)` | `memcmp`·`strcmp` 같은 함수 호출과 C++ `std::string` 비교에 `__cmplog_rtn_*` hook을 심는 LLVM pass. |

## 2. 런타임 라이브러리 (hook을 받아 cmplog map에 기록) — `Cargo.toml`, `libafl_targets`

| 위치 | 내용 |
|---|---|
| `Cargo.toml:30`의 `"sancov_cmplog"` | `libafl_targets/src/sancov_cmp.c`를 `SANCOV_CMPLOG`로 넣어 `__sanitizer_cov_trace_cmp*`를 정의하고, `__sanitizer_weak_hook_memcmp/strcmp/strncmp/strcasecmp/strncasecmp`도 넣는다(`libafl_targets/build.rs:95–118`). |
| `libafl_targets` 기본 기능 `"cmplog"` (`libafl_targets/Cargo.toml:29`) | `cmplog.c`를 넣어 cmplog map(`libafl_cmplog_map`)과 `__cmplog_rtn_hook` 등을 정의한다. 기본으로 켜져 있어 `fuzzbench/Cargo.toml`에는 이름이 나오지 않는다. |
| `stub_rt.c:10–27` | `__cmplog_rtn_*`의 빈 weak 함수. 빌드 중 LibAFL 런타임 없이 링크되는 보조 프로그램(configure 테스트 등)이 `CmpLogRtn` pass 때문에 링크 오류가 나지 않게 한다. |

hook 함수는 `libafl_cmplog_enabled`가 꺼져 있으면 기록하지 않고 바로 돌아온다
(`libafl_targets/src/cmplog.h:109,134`). 이 값은 tracing stage에서만 켜진다.

## 3. 퍼저 로직 (기록된 비교값을 쓰는 곳) — `src/lib.rs`

| 행 | 코드 | 역할 |
|---|---|---|
| 28 | `token_mutations::I2SRandReplace` import | |
| 29 | `StdScheduledMutator` import | I2S stage에서만 쓴다. |
| 37 | `TracingStage` import | |
| 53 | `CmpLogObserver` import | |
| 251 | `let cmplog_observer = CmpLogObserver::new("cmplog", true);` | cmplog map을 읽는 observer. |
| 298 | `let i2s = StdMutationalStage::new(StdScheduledMutator::new(tuple_list!(I2SRandReplace::new())));` | 비교값을 입력에 대입하는 stage. |
| 327 | `let mut tracing_harness = harness;` | tracing 전용 harness 복사본. |
| 340–350 | `let tracing = TracingStage::new(InProcessExecutor::with_timeout(…, tuple_list!(cmplog_observer), …, timeout * 10)?);` | cmplog를 켜고 한 번 더 실행해 비교값을 모은다. |
| 353 | `let mut stages = tuple_list!(calibration, tracing, i2s, power);` | |

## cmplog와 헷갈리지만 아닌 것 (dictionary 기능)

- `libafl_cc.rs:25`의 `LLVMPasses::AutoTokens`: 소스의 상수 문자열을 dictionary로 뽑는 pass.
- `lib.rs`의 `Tokens`, `tokens_mutations()`, `autotokens()`, `--tokens`.
- `fuzzer.py:102–105`의 `-x` dictionary.

## arm 폴더 쪽

- `fuzzer.py`, `builder.Dockerfile`, `runner.Dockerfile`에는 cmplog 관련 설정이 없다.
- `fuzzbench_stats.patch`가 `lib.rs` 28–29행(`I2SRandReplace`, `StdScheduledMutator`
  import)을 문맥 줄로 쓴다. cmplog를 빼는 패치는 `fuzzbench_stats.patch`와
  `libafl-stats_dryrun.patch`를 적용한 다음에 와야 충돌하지 않는다.
- 이전 버전(커밋 `570d155`까지의 `libafl_stats_nocmplog`)은 3번(퍼저 stage)만 제거했다. 1·2번의
  계측과 hook은 남아 있어, cmplog는 동작하지 않지만 비교문마다 hook을 부르는
  비용은 남는다.
