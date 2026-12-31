
/* ---- glue (libafl_cdfuzz): entry points for the LibAFL side ---- */

typedef struct {
  const char *line;   /* CDFuzz dictionary line, edge numbers as %u */
  u8 *edge1, *edge2;  /* their bytes in __cdfuzz_cnts (edge2: switch case) */
} cdfuzz_rec_t;

extern cdfuzz_rec_t __start___cdfuzz_toks __attribute__((weak));
extern cdfuzz_rec_t __stop___cdfuzz_toks __attribute__((weak));
extern u8 __start___cdfuzz_cnts __attribute__((weak));
extern u8 __stop___cdfuzz_cnts __attribute__((weak));

u8 *cdfuzz_trace_bits(u32 *len) { *len = cdfuzz_map_len; return trace_bits; }

/* Writes the dictionary the pass recorded, with each edge as its byte's
   index, to <out_dir>/cdfuzz_dict, and loads it with CDFuzz's
   load_extras() (load_extras_file() alone if it holds only switch lines:
   load_extras() FATALs without any icmp/strcmp token). Returns the number
   of lines. */
u32 cdfuzz_init(const char *out_directory) {
  cdfuzz_rec_t *r, *b = &__start___cdfuzz_toks, *e = &__stop___cdfuzz_toks;
  u32 n = 0, plain = 0;
  char line[MAX_LINE + 64];
  u8 *dict;
  FILE *f;

  out_dir = (u8*)strdup(out_directory);
  /* init_dict_log() opens dict_debug.log with "w+"; the in-process fuzzer
     restarts after a crash or timeout (AFL's fork server never does), so
     the log of the earlier runs is moved aside and back, and appended to */
  {
    u8 *cur = alloc_printf("%s/dict_debug.log", out_dir);
    u8 *prev = alloc_printf("%s/dict_debug.log.prev", out_dir);
    u8 had = !rename((char*)cur, (char*)prev);
    init_dict_log((char*)out_dir);
    if (!dict_fp) PFATAL("Unable to create '%s'", cur);
    if (had) {
      fclose(dict_fp);
      if (rename((char*)prev, (char*)cur)) PFATAL("Unable to restore '%s'", cur);
      dict_fp = fopen((char*)cur, "a");
      if (!dict_fp) PFATAL("Unable to open '%s'", cur);
    }
    ck_free(cur);
    ck_free(prev);
  }
  setvbuf(dict_fp, NULL, _IOLBF, 0);
  enable_targeted_dict = 1;  /* afl-fuzz -e, as CDFuzz is run */

  if (&__start___cdfuzz_cnts && &__stop___cdfuzz_cnts) {
    trace_bits = &__start___cdfuzz_cnts;
    cdfuzz_map_len = &__stop___cdfuzz_cnts - &__start___cdfuzz_cnts;
  }
  virgin_bits = ck_alloc(cdfuzz_map_len + 1);
  memset(virgin_bits, 0xFF, cdfuzz_map_len + 1);

  if (!b || !e || b >= e || !trace_bits) return 0;

  dict = alloc_printf("%s/cdfuzz_dict", out_dir);
  f = fopen((char*)dict, "w");
  if (!f) PFATAL("Unable to create '%s'", dict);
  for (r = b; r < e; r++) {
    u32 i1 = r->edge1 - trace_bits;
    if (r->edge2) {
      snprintf(line, sizeof(line), r->line, i1, (u32)(r->edge2 - trace_bits));
    } else {
      snprintf(line, sizeof(line), r->line, i1);
      plain++;
    }
    fprintf(f, "%s\n", line);
    n++;
  }
  fclose(f);

  /* load_extras_file()/extract_*() print per switch: keep that in a file */
  {
    u8 *lp = alloc_printf("%s/cdfuzz_load.log", out_dir);
    int saved = dup(1), lf = open((char*)lp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    fflush(stdout);
    if (lf >= 0) dup2(lf, 1);
    if (plain) {
      load_extras(dict);
    } else {
      u32 min_len = MAX_DICT_FILE, max_len = 0;
      load_extras_file(dict, &min_len, &max_len, 0);
    }
    fflush(stdout);
    if (lf >= 0) { dup2(saved, 1); close(lf); }
    close(saved);
  }
  return n;
}

/* After every execution LibAFL evaluates (havoc, CDFuzz's own, ...): what
   afl-fuzz.c's save_if_interesting() does for CDFuzz before deciding. */
void cdfuzz_on_evaluated(u32 len) {
  u32 k;
  seed_avg_len = (seed_avg_len + len) >> 1;  /* afl-fuzz.c:3337 */
  /* has_new_bits(virgin_bits) on CDFuzz's bytes; CDFuzz only ever tests
     virgin_bits[e] == 0xFF (never hit). */
  for (k = 0; k < cdfuzz_map_len; k++)
    if (trace_bits[k]) virgin_bits[k] = 0;
}

void cdfuzz_reset_trace(void) {
  if (trace_bits) memset(trace_bits, 0, cdfuzz_map_len);
}

/* One fuzz_one's worth of CDFuzz for the current testcase. 0: done,
   1: abandoned (an error from LibAFL, kept for cdfuzz_take_error). */
u8 cdfuzz_fuzz_one(const cdfuzz_cb_t *cbs, const u8 *buf, u32 len, u32 cur_idx,
                   u32 havoc_iters) {
  cb = *cbs;
  cb_error = 0;
  cdfuzz_havoc_iters = havoc_iters;
  if ((!extras_cnt && !switch_extras_cnt) || !len) return 0;
  return cdfuzz_fuzz_one_impl(buf, len, cur_idx);
}

s32 cdfuzz_take_error(void) { s32 e = cb_error; cb_error = 0; return e; }

/* For the Tokens the havoc stage's dictionary mutations draw from: AFL's
   havoc uses extras[].data (not switch values). */
u32 cdfuzz_extras_count(void) { return extras_cnt; }
const u8 *cdfuzz_extra(u32 i, u32 *len) { *len = extras[i].len; return extras[i].data; }

void cdfuzz_stats(u32 *targeted, u32 *sw, u32 *n_extras, u32 *n_switch) {
  *targeted = targeted_dict_exec_cnt;
  *sw = switch_dict_exec_cnt;
  *n_extras = extras_cnt;
  *n_switch = switch_extras_cnt;
}

/* The C side's state, for the LibAFL state across in-process restarts:
   seed_avg_len, the two exec counters, virgin_bits, and the extras' and
   switches' use counts / coverage flags. */
u32 cdfuzz_state_size(void) {
  return 4 * 4 + cdfuzz_map_len + extras_cnt * 4 + switch_extras_cnt * 8;
}

void cdfuzz_state_save(u8 *p) {
  u32 k, hdr[4] = {seed_avg_len, targeted_dict_exec_cnt, switch_dict_exec_cnt,
                   cdfuzz_map_len};
  memcpy(p, hdr, sizeof(hdr)); p += sizeof(hdr);
  memcpy(p, virgin_bits, cdfuzz_map_len); p += cdfuzz_map_len;
  for (k = 0; k < extras_cnt; k++) { memcpy(p, &extras[k].use_cnt, 4); p += 4; }
  for (k = 0; k < switch_extras_cnt; k++) {
    u32 cov = switch_extras[k].is_covered;
    memcpy(p, &switch_extras[k].use_cnt, 4); p += 4;
    memcpy(p, &cov, 4); p += 4;
  }
}

/* Same binary, same dictionary, same (deterministic) load order: the saved
   layout matches, else nothing is restored. */
s32 cdfuzz_state_load(const u8 *p, u32 n) {
  u32 k, hdr[4];
  if (n != cdfuzz_state_size() || n < sizeof(hdr)) return -1;
  memcpy(hdr, p, sizeof(hdr)); p += sizeof(hdr);
  if (hdr[3] != cdfuzz_map_len) return -1;
  seed_avg_len = hdr[0];
  targeted_dict_exec_cnt = hdr[1];
  switch_dict_exec_cnt = hdr[2];
  memcpy(virgin_bits, p, cdfuzz_map_len); p += cdfuzz_map_len;
  for (k = 0; k < extras_cnt; k++) { memcpy(&extras[k].use_cnt, p, 4); p += 4; }
  for (k = 0; k < switch_extras_cnt; k++) {
    u32 cov;
    memcpy(&switch_extras[k].use_cnt, p, 4); p += 4;
    memcpy(&cov, p, 4); p += 4;
    switch_extras[k].is_covered = cov;
  }
  return 0;
}
