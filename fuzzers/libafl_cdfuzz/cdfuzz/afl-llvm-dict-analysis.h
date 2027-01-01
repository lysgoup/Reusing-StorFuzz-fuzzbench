// Stand-in for CDFuzz's llvm_mode/afl-llvm-dict-analysis.h, so that
// CDFuzz's afl-llvm-dict-analysis.cpp (SophrosyneX/Fuzzing-empirical-study
// @0e76a18, CDFuzz/llvm_mode/) compiles UNMODIFIED against LLVM 17 inside
// libafl_cdfuzz's pass (cdfuzz-pass.cc).
//
// Declarations are those of the original header. Differences: the legacy
// PassManagerBuilder include, which LLVM 17 no longer ships, is dropped (the
// analysis does not use it), and <stack>, which the original got
// transitively from that include chain, is included explicitly.
#ifndef CDFUZZ_AFL_LLVM_DICT_ANALYSIS_H
#define CDFUZZ_AFL_LLVM_DICT_ANALYSIS_H

#include <set>
#include <queue>
#include <stack>
#include <vector>
#include <stdio.h>
#include <fstream>
#include <stdlib.h>
#include <unistd.h>
#include <unordered_map>

// LLVM 17 here is a release build (assertions off), but its headers' inline
// assertions are compiled into the plugin unless NDEBUG is set. On IR before
// optimization, upstream's getSExtValue() meets >64-bit constants (bignum
// code in mbedtls, openthread) and the assertion would abort clang; with it
// off, the low 64 bits are read, as in a release build of LLVM.
#ifndef NDEBUG
#define NDEBUG
#endif

#include "llvm/ADT/Statistic.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/LegacyPassManager.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Operator.h"
#include "llvm/Support/Debug.h"

#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/CFG.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/Support/FileSystem.h"

using namespace llvm;

static std::set<Value *> GVSet;

extern raw_fd_ostream *rfo_dict;
extern raw_fd_ostream *rfo_debug;
extern std::unordered_map<BasicBlock *, unsigned int> basicBlockMap;

void generateDictionary(Module &M);

void magicNumHandler(Instruction &I);

int64_t magicNumDefUseChain(Instruction &I);

void switchHandler(Instruction &I);

bool isMagicStringCmpFunc(llvm::StringRef functName);

void updateStringUsers(std::set<User *> *userSet, std::stack<User *> *userStack, User *currU);

#endif
