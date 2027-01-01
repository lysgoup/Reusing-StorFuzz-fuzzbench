// libafl_cdfuzz: CDFuzz's compile-time token extraction, in a LibAFL build.
//
// The extraction itself is CDFuzz's afl-llvm-dict-analysis.cpp, compiled
// unmodified (it is linked into this plugin next to this file; see
// libafl_cc's build.rs). Its generateDictionary(M) walks the module exactly as
// in CDFuzz and writes, through the two streams it is given,
//   rfo_dict : the dictionary lines afl-fuzz reads with -x, e.g.
//              icmp_siblingEdge_<edge>_val="\x50\x4B"
//              strcmp_siblingEdge_<edge>_val="\x47\x49\x46\x00"
//              switch_defaultEdge_<edge>_caseEdge_<edge>_val="\x0A"
//   rfo_debug: one line per dictionary line, with the basic-block ids the
//              edge was computed from.
// In CDFuzz, <edge> is AFL's edge id `cur >> 1 ^ succ` over random 16-bit
// block ids (basicBlockMap, filled by AFL's own instrumentation loop), and
// afl-fuzz checks trace_bits[<edge>] at run time.
//
// This file is the glue. The only things it decides are how an edge is
// identified at run time and how the lines reach the fuzzer:
//  1. basicBlockMap gets a distinct id per block (1, 2, ...), so the CFG edge
//     (from, to) behind every <edge> is recovered exactly from the debug
//     line's block ids (to = edge ^ (from >> 1)), with no hash collisions.
//  2. Each distinct edge (from, to) gets one byte in this module's counter
//     array (section __cdfuzz_cnts). If `to` is a successor of `from`, a store
//     of 1 into that byte is placed on the edge (a block split in between);
//     the byte is then non-zero after an execution iff the edge was taken,
//     which is what CDFuzz's trace_bits[<edge>] > 0 tests. If (from, to) is
//     not a CFG edge -- CDFuzz pairs a comparison's block with the branch's
//     successor even when the branch is in another block -- the byte is
//     never written, just as AFL's map entry for a non-existent edge is never
//     hit (bar collisions).
//  3. The lines go into the binary (section __cdfuzz_toks) with <edge>
//     replaced by a placeholder and a pointer to the counter byte; the
//     runtime (cdfuzz_afl.c) rewrites each into a line naming the byte's
//     global index and hands the file to CDFuzz's own load_extras().
// CDFUZZ_PASS_LOG=<file> appends one line per dictionary line: the line as
// CDFuzz wrote it, the recovered edge, and the source location of the edge's
// source block terminator -- for comparing against original CDFuzz builds.

#include "afl-llvm-dict-analysis.h"

#include <map>
#include <string>

#include "llvm/IR/Constants.h"
#include "llvm/IR/DebugInfoMetadata.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/PassManager.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Passes/PassPlugin.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/Path.h"
#include "llvm/Transforms/Utils/BasicBlockUtils.h"
#include "llvm/Transforms/Utils/ModuleUtils.h"

using namespace llvm;

// The analysis' globals (declared extern in its header; it defines
// rfo_dict/rfo_debug itself).
std::unordered_map<BasicBlock *, unsigned int> basicBlockMap;

namespace {

struct Edge {
  BasicBlock *from = nullptr, *to = nullptr;
  bool live = false;  // (from, to) is a CFG edge and gets a store
};

struct Entry {
  std::string line;  // dictionary line, <edge> numbers replaced by %u
  int slot1 = -1, slot2 = -1;
  std::string log;
};

std::vector<std::string> splitLines(StringRef s) {
  std::vector<std::string> out;
  SmallVector<StringRef, 0> parts;
  s.split(parts, '\n', -1, false);
  for (auto p : parts) out.push_back(p.str());
  return out;
}

// Runs generateDictionary(M) with the two streams on temporary files, as
// CDFuzz runs it with them on <binary>_dict / <binary>.debug.
bool runAnalysis(Module &M, std::string &dict, std::string &dbg) {
  SmallString<128> pd, pg;
  int fd, fg;
  if (sys::fs::createTemporaryFile("cdfuzz", "dict", fd, pd) ||
      sys::fs::createTemporaryFile("cdfuzz", "debug", fg, pg))
    return false;
  {
    raw_fd_ostream od(fd, true), og(fg, true);
    rfo_dict = &od;
    rfo_debug = &og;
    generateDictionary(M);
    rfo_dict = rfo_debug = nullptr;
  }
  auto bd = MemoryBuffer::getFile(pd), bg = MemoryBuffer::getFile(pg);
  sys::fs::remove(pd);
  sys::fs::remove(pg);
  if (!bd || !bg) return false;
  dict = (*bd)->getBuffer().str();
  dbg = (*bg)->getBuffer().str();
  return true;
}

// Numbers after `key` up to the next '_'/'"'/',' in `s`, replaced by %u.
unsigned long takeNumber(std::string &s, const std::string &key) {
  size_t p = s.find(key);
  if (p == std::string::npos) report_fatal_error(Twine("cdfuzz: no ") + key + " in " + s);
  p += key.size();
  size_t q = p;
  while (q < s.size() && isdigit((unsigned char)s[q])) q++;
  unsigned long v = std::stoul(s.substr(p, q - p));
  s.replace(p, q - p, "%u");
  return v;
}

std::vector<unsigned long> csvNumbers(const std::string &dbgLine, size_t n) {
  // the last n comma-separated fields of a debug line are integers
  std::vector<unsigned long> out;
  size_t end = dbgLine.size();
  for (size_t k = 0; k < n; k++) {
    size_t c = dbgLine.rfind(',', end - 1);
    if (c == std::string::npos) report_fatal_error(Twine("cdfuzz: bad debug line ") + dbgLine);
    out.insert(out.begin(), std::stoul(dbgLine.substr(c + 1, end - c - 1)));
    end = c;
  }
  return out;
}

std::string locOf(BasicBlock *bb) {
  if (!bb) return "?";
  if (Instruction *t = bb->getTerminator())
    if (const DebugLoc &dl = t->getDebugLoc())
      return (dl->getFilename() + ":" + Twine(dl.getLine())).str();
  return "?";
}

class CDFuzzPass : public PassInfoMixin<CDFuzzPass> {
 public:
  PreservedAnalyses run(Module &M, ModuleAnalysisManager &) {
    // 1. distinct block ids
    basicBlockMap.clear();
    std::vector<BasicBlock *> byId(1, nullptr);
    for (auto &F : M)
      for (auto &BB : F) {
        basicBlockMap[&BB] = byId.size();
        byId.push_back(&BB);
      }
    auto block = [&](unsigned long id) -> BasicBlock * {
      return id < byId.size() ? byId[id] : nullptr;
    };

    std::string dictS, dbgS;
    if (!runAnalysis(M, dictS, dbgS)) report_fatal_error("cdfuzz: temp files");
    auto dict = splitLines(dictS), dbg = splitLines(dbgS);
    if (dict.size() != dbg.size())
      report_fatal_error("cdfuzz: dictionary and debug lines differ in number");

    std::vector<Edge> edges;
    std::map<std::pair<BasicBlock *, BasicBlock *>, int> slotOf;
    auto slot = [&](BasicBlock *from, BasicBlock *to) {
      auto key = std::make_pair(from, to);
      auto it = slotOf.find(key);
      if (it != slotOf.end()) return it->second;
      Edge e;
      e.from = from;
      e.to = to;
      if (from && to)
        for (BasicBlock *s : successors(from))
          if (s == to) e.live = true;
      edges.push_back(e);
      return slotOf[key] = (int)edges.size() - 1;
    };

    // 2. the edge behind every line
    std::vector<Entry> entries;
    for (size_t i = 0; i < dict.size(); i++) {
      Entry en;
      en.line = dict[i];
      const std::string &g = dbg[i];
      std::string edgeDesc;
      if (StringRef(en.line).startswith("switch_")) {
        if (!StringRef(g).startswith("switch:")) report_fatal_error("cdfuzz: line order");
        // switch:<val>,<defaultEdge>,<caseEdge>,<currBBID>,<caseBBID>
        auto n = csvNumbers(g, 4);
        unsigned long defEdge = takeNumber(en.line, "defaultEdge_");
        unsigned long caseEdge = takeNumber(en.line, "caseEdge_");
        BasicBlock *from = block(n[2]);
        BasicBlock *def = block(defEdge ^ (n[2] >> 1));
        BasicBlock *cas = block(n[3]);
        if (defEdge != n[0] || caseEdge != n[1] || caseEdge != ((n[2] >> 1) ^ n[3]))
          report_fatal_error("cdfuzz: switch edges");
        en.slot1 = slot(from, def);
        en.slot2 = slot(from, cas);
        en.log = locOf(from);
      } else {
        bool isStr = StringRef(en.line).startswith("strcmp_");
        if (!StringRef(g).startswith(isStr ? "strcmp:" : "icmp:"))
          report_fatal_error("cdfuzz: line order");
        // icmp:<hex>,<edge>,<currBBID>,<succBBID>; strcmp:"<hex>",<edge>,<curr>,<succ>
        auto n = csvNumbers(g, 3);
        unsigned long e = takeNumber(en.line, "siblingEdge_");
        if (e != n[0] || e != ((n[1] >> 1) ^ n[2])) report_fatal_error("cdfuzz: sibling edge");
        en.slot1 = slot(block(n[1]), block(n[2]));
        en.log = locOf(block(n[1]));
      }
      entries.push_back(en);
    }

    if (entries.empty()) return PreservedAnalyses::all();

    LLVMContext &C = M.getContext();
    Type *I8 = Type::getInt8Ty(C);
    PointerType *Ptr = PointerType::getUnqual(C);
    ArrayType *cntTy = ArrayType::get(I8, edges.size());
    auto *cnts = new GlobalVariable(M, cntTy, false, GlobalValue::PrivateLinkage,
                                    ConstantAggregateZero::get(cntTy), "__cdfuzz_cnts_m");
    cnts->setSection("__cdfuzz_cnts");
    cnts->setAlignment(Align(1));

    // 3. stores on the live edges
    unsigned live = 0, dead = 0;
    for (size_t s = 0; s < edges.size(); s++) {
      Edge &e = edges[s];
      if (!e.live) { dead++; continue; }
      Instruction *term = e.from->getTerminator();
      if (e.to->isEHPad() || isa<IndirectBrInst>(term) || isa<CallBrInst>(term)) {
        dead++;  // cannot be split; the byte stays 0
        continue;
      }
      BasicBlock *mid = SplitBlockPredecessors(e.to, {e.from}, ".cdfuzz");
      if (!mid) { dead++; continue; }
      IRBuilder<> IRB(mid->getTerminator());
      Value *p = IRB.CreateConstInBoundsGEP2_32(cntTy, cnts, 0, s);
      StoreInst *st = IRB.CreateStore(ConstantInt::get(I8, 1), p);
      st->setMetadata(M.getMDKindID("nosanitize"), MDNode::get(C, std::nullopt));
      live++;
    }

    // 4. the lines, each with its counter byte(s)
    StructType *recTy = StructType::get(Ptr, Ptr, Ptr);
    std::vector<Constant *> recs;
    auto byteAt = [&](int s) -> Constant * {
      if (s < 0) return ConstantPointerNull::get(Ptr);
      Constant *idx[] = {ConstantInt::get(Type::getInt32Ty(C), 0),
                         ConstantInt::get(Type::getInt32Ty(C), s)};
      return ConstantExpr::getInBoundsGetElementPtr(cntTy, cnts, idx);
    };
    for (auto &en : entries) {
      Constant *str = ConstantDataArray::getString(C, en.line, true);
      auto *gs = new GlobalVariable(M, str->getType(), true, GlobalValue::PrivateLinkage,
                                    str, "__cdfuzz_line");
      recs.push_back(ConstantStruct::get(recTy, {gs, byteAt(en.slot1), byteAt(en.slot2)}));
    }
    ArrayType *recArr = ArrayType::get(recTy, recs.size());
    auto *tok = new GlobalVariable(M, recArr, true, GlobalValue::PrivateLinkage,
                                   ConstantArray::get(recArr, recs), "__cdfuzz_toks_m");
    tok->setSection("__cdfuzz_toks");
    tok->setAlignment(Align(8));
    appendToCompilerUsed(M, {cnts, tok});

    if (const char *logPath = getenv("CDFUZZ_PASS_LOG")) {
      std::error_code ec;
      raw_fd_ostream lo(logPath, ec, sys::fs::OF_Append);
      if (!ec) {
        for (size_t i = 0; i < entries.size(); i++) {
          const Entry &en = entries[i];
          lo << M.getSourceFileName() << "\t" << dict[i] << "\t" << en.log << "\t"
             << (edges[en.slot1].live ? "live" : "dead") << "\n";
        }
        lo << M.getSourceFileName() << "\t#summary lines=" << entries.size()
           << " edges=" << edges.size() << " live=" << live << " dead=" << dead << "\n";
      }
    }
    return PreservedAnalyses::none();
  }
};

}  // namespace

extern "C" ::llvm::PassPluginLibraryInfo LLVM_ATTRIBUTE_WEAK llvmGetPassPluginInfo() {
  // At the start of the optimization pipeline: CDFuzz's afl-clang-fast
  // replaces -O1/-O2/-O3 with -O0, so its analysis (at FullLTOEarly) sees
  // unoptimized IR. Here the IR is the same front-end output, before any
  // optimization; the stores put on the edges survive the -O3 pipeline.
  return {LLVM_PLUGIN_API_VERSION, "CDFuzzPass", "v0.2", [](PassBuilder &PB) {
            PB.registerPipelineStartEPCallback(
                [](ModulePassManager &MPM, OptimizationLevel) { MPM.addPass(CDFuzzPass()); });
          }};
}
