#include <string.h>
#include <stdint.h>
#include <stddef.h>
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {
  if (n < 8) return 0;
  uint32_t x; memcpy(&x, d, 4);
  if (x == 0xdeadbeef) {
    if (strncmp((const char*)d + 4, "MAGI", 4) == 0) __builtin_trap();
  }
  switch (d[0]) {
    case 0x41: return 1;
    case 0x7a: return 2;
    case 0x99: return 3;
  }
  return 0;
}
