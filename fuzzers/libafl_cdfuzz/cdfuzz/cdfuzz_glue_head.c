/* ---- glue (libafl_cdfuzz): what afl-fuzz.c's own head provides ---- */
#define _GNU_SOURCE
#include "config.h"
#include "types.h"
#include "debug.h"
#include "alloc-inl.h"
#include "dict_enhance.h"

#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <dirent.h>
#include <ctype.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/time.h>
#include <sys/stat.h>
#include <sys/types.h>

#define EXP_ST static /* afl-fuzz.c, !AFL_LIB */

/* afl-fuzz.c declares these as `u8 *trace_bits` (the SHM map) and
   `u8 virgin_bits[MAP_SIZE]`. Here both are CDFuzz's own edge bytes: the
   __cdfuzz_cnts section (zeroed before each execution, written by the
   stores cdfuzz-pass.cc puts on CDFuzz's edges) and its never-hit map
   (0xFF until an evaluated execution takes the edge). Their length is the
   number of CDFuzz edges, not MAP_SIZE. */
static u8 *trace_bits, *virgin_bits;
static u32 cdfuzz_map_len;
static u8 *out_dir;                     /* afl-fuzz.c: -o directory        */
static u8 use_splicing = 1;             /* afl-fuzz.c sets it for -d        */
static u32 exec_tmout;                  /* afl-fuzz.c -t (LibAFL times out) */

static u64 get_cur_time(void) {         /* afl-fuzz.c:get_cur_time         */
  struct timeval tv;
  struct timezone tz;
  gettimeofday(&tv, &tz);
  return (tv.tv_sec * 1000ULL) + (tv.tv_usec / 1000);
}
