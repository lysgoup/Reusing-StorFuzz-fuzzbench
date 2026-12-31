
havoc_stage:

  /* ---- glue (libafl_cdfuzz): afl-fuzz.c's havoc_stage prologue. AFL:
       stage_max = HAVOC_CYCLES * perf_score / havoc_div / 100   (havoc)
       stage_max = SPLICE_HAVOC * perf_score / havoc_div / 100   (splice n)
       if (stage_max < HAVOC_MIN) stage_max = HAVOC_MIN;
     CDFuzz's stages below use that stage_max. LibAFL's havoc runs
     cdfuzz_havoc_iters (its power schedule's score) mutations, so here the
     havoc round is cdfuzz_havoc_iters and a splice round is
     cdfuzz_havoc_iters * SPLICE_HAVOC / HAVOC_CYCLES: CDFuzz gets the same
     number of executions per havoc execution as in AFL. Then, as at the end
     of AFL's havoc loop: temp_len = len, out_buf == in_buf. ---- */

  if (!splice_cycle) {
    stage_max = cdfuzz_havoc_iters;
  } else {
    stage_max = (u64)cdfuzz_havoc_iters * SPLICE_HAVOC / HAVOC_CYCLES;
  }
  if (stage_max < HAVOC_MIN) stage_max = HAVOC_MIN;

  temp_len = len;
  havoc_queued = queued_paths;
  memcpy(out_buf, in_buf, len);

