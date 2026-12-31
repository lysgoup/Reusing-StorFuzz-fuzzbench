/* ---- glue (libafl_cdfuzz): mirror of LibAFL's corpus as afl-fuzz.c's
   queue, kept by the verbatim add_to_queue() above ---- */

static void sync_queue(void) {
  u32 n = cb.corpus_count(cb.ctx);
  while (queued_paths < n) {
    char path[PATH_MAX];
    u32 flen = 0;
    if (cb.corpus_file(cb.ctx, queued_paths, path, sizeof(path), &flen) < 0) {
      cb_error = 1;
      return;
    }
    add_to_queue((u8*)strdup(path), flen, 0);
  }
}

static struct queue_entry* queue_at(u32 idx) {
  struct queue_entry* q = queue;
  while (q && idx--) q = q->next;
  return q;
}

/* afl-fuzz.c's common_fuzz_stuff(): execute, save if interesting. The
   evaluation (and with it the seed_avg_len / virgin_bits updates that
   afl-fuzz.c makes in save_if_interesting) happens in LibAFL; see
   cdfuzz_on_evaluated(). */
EXP_ST u8 common_fuzz_stuff(char** argv, u8* out_buf, u32 len) {
  u32 before = queued_paths;
  (void)argv;
  if (cb.evaluate(cb.ctx, out_buf, len) < 0) { cb_error = 1; return 1; }
  sync_queue();
  if (cb_error) return 1;
  if (queued_paths > before) {
    struct queue_entry* q = queue_top;
    /* save_if_interesting's names, as far as LibAFL has them */
    snprintf(dict_cov_fname, sizeof(dict_cov_fname), "%s", q->fname);
    sprintf(dict_new_cov, "new!");
  }
  return 0;
}

static u32 cdfuzz_havoc_iters;   /* LibAFL power stage's iterations */

/* afl-fuzz.c's fuzz_one(), from havoc_stage on, without the havoc
   mutations themselves (those are LibAFL's StdPowerMutationalStage, which
   ran on this testcase just before). */
static u8 cdfuzz_fuzz_one_impl(const u8* buf, u32 buf_len, u32 cur_idx) {

@LOCALS@
  u8  ret_val = 1;
  char** argv = NULL;
  (void)fd; (void)orig_hit_cnt; (void)new_hit_cnt; (void)perf_score;
  (void)orig_perf; (void)prev_cksum; (void)eff_cnt; (void)ex_tmp; (void)eff_map;

  sync_queue();
  if (cb_error) return 1;
  current_entry = cur_idx;
  queue_cur = queue_at(cur_idx);
  if (!queue_cur) return 1;

  /* afl-fuzz.c mmaps queue_cur's file as orig_in; LibAFL hands us its bytes */
  orig_in = in_buf = ck_alloc_nozero(buf_len);
  memcpy(orig_in, buf, buf_len);
  len = buf_len;
  out_buf = ck_alloc_nozero(len);
  memcpy(out_buf, in_buf, len);
