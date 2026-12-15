# StorFuzz In Process Fuzzer, without AutoTokens

The `storfuzz` arm with one patch (`storfuzz_noautotokens.patch`): the
AutoTokens pass is dropped from `libafl_cc.rs`, so neither the
`libafl_token` section nor `libafl.dict` is produced. With StorFuzz having no
cmplog already, this matches `libafl_vanilla` and `libafl_reusing` (no cmplog,
no AutoTokens) and differs from them only by StorFuzz's data feedback.
