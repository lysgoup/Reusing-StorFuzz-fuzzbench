/* ---- glue (libafl_cdfuzz): afl-fuzz.c's execution and randomness, as
   calls back into LibAFL ---- */

typedef struct {
  void *ctx;
  /* LibAFL's state RNG: rand.below(limit). Stands in for afl-fuzz.c's
     UR(), random() % limit. */
  u32 (*rand_below)(void *ctx, u32 limit);
  /* Run one input with the observers, no feedback, no corpus: afl-fuzz.c's
     write_to_testcase() + run_target(). */
  s32 (*execute)(void *ctx, const u8 *buf, u32 len);
  /* fuzzer.evaluate_input(): run, feedback, maybe add to the corpus (or the
     solutions) -- afl-fuzz.c's common_fuzz_stuff() + save_if_interesting().
     < 0 on error. */
  s32 (*evaluate)(void *ctx, const u8 *buf, u32 len);
  /* Corpus entries in corpus-id order: count, and entry i's file. */
  u32 (*corpus_count)(void *ctx);
  s32 (*corpus_file)(void *ctx, u32 idx, char *path, u32 path_len, u32 *len);
} cdfuzz_cb_t;

static cdfuzz_cb_t cb;
static s32 cb_error;
static const u8 *pending_buf;
static u32 pending_len;

static inline u32 UR(u32 limit) { return cb.rand_below(cb.ctx, limit); }

static void write_to_testcase(void* mem, u32 len) {
  pending_buf = mem;
  pending_len = len;
}

static u8 run_target(char** argv, u32 timeout) {
  (void)argv; (void)timeout;
  if (cb.execute(cb.ctx, pending_buf, pending_len) < 0) cb_error = 1;
  return 0;
}
