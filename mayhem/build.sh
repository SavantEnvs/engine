#!/usr/bin/env bash
#
# mayhem/build.sh — build this repo's fuzz harness(es). EDIT per repo.
#
# Runs inside the commit image (mayhem/Dockerfile) as `mayhem` in /mayhem. The base image
# (ghcr.io/savantenvs/base) already exports the build contract — use these, don't redefine:
#   CC, CXX             stock clang / clang++
#   LIB_FUZZING_ENGINE  -fsanitize=fuzzer   (link into each harness that has a LLVMFuzzer entry)
#   SANITIZER_FLAGS     -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
#                       (ASan + UBSan, both set to HALT — so Mayhem catches memory AND UB defects)
#   DEBUG_FLAGS         -g -gdwarf-3   (DWARF debug info — always on for fuzz/standalone builds,
#                       independent of the sanitizer off-switch; DWARF version must be < 4)
#   RUST_DEBUG_FLAGS    -C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3
#                       (thread through RUSTFLAGS on every cargo-fuzz build)
#   GO_DEBUG_FLAGS      -gcflags=all=-N -l
#                       (thread through go build / go-fuzz-build so the linked ELF keeps symbols)
#   SRC                 /mayhem (the repo source)
#
# Contract: build EVERYTHING here — one runnable binary per fuzz harness, AND the project's test
# suite (so mayhem/test.sh only has to RUN it, never compile). Keep it ADDITIVE (build upstream as
# upstream documents; don't edit upstream files). IMPORTANT: build the PROJECT ITSELF with
# $SANITIZER_FLAGS and $DEBUG_FLAGS (not just the harness) so the fuzzed code is instrumented
# AND carries DWARF < 4 symbols — otherwise ASan/UBSan only see the harness, not the library
# you're trying to find bugs in, and backtraces won't resolve project source lines. Build the TEST
# suite with the project's NORMAL flags (a clean, independent build) so test.sh stays an honest
# functional oracle and won't false-fail on benign UB. Leave the test binary/runner where test.sh
# expects it.
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' (empty) — it must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# Build knobs come from the ENVIRONMENT (overridable), with sane defaults — no if-statements,
# just parameter-expansion fallbacks. Default sanitizers are the base's ASan+UBSan (halting); override
# per build via the Dockerfile's `--build-arg SANITIZER_FLAGS="..."`.
# NB: SANITIZER_FLAGS uses `=` (no colon) on purpose — `=` only fills when the var is UNSET, so an
# explicit EMPTY value (`--build-arg SANITIZER_FLAGS=`) is honored and builds with NO sanitizers
# (useful when you want the program's natural crash / full backtrace, not an ASan report). The other
# knobs use `:=` (default on empty too). MAYHEM_JOBS sets build parallelism (falls back to nproc).
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
# DEBUG_FLAGS carries DWARF debug info INDEPENDENTLY of the sanitizer off-switch (so an empty
# SANITIZER_FLAGS still yields DWARF symbols). DWARF MUST be < 4 (Mayhem triage can't read >=4); clang-19's
# plain `-g` emits DWARF-5, so `-gdwarf-3` is explicit. Apply $DEBUG_FLAGS to the fuzz/harness/standalone
# builds (NOT the test/oracle build). Rust/Go carry the same intent via their language flags below.
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${RUST_DEBUG_FLAGS:=-C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3}"
: "${GO_DEBUG_FLAGS:=-gcflags=all=-N -l}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
# COVERAGE_FLAGS: empty by default → no effect on the normal oracle build. Set it via the Dockerfile's
# `--build-arg COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping"` to instrument the TEST
# build for source-coverage measurement (how much of the project the test suite actually exercises —
# a quality signal for the oracle; complements the anti-reward-hack sabotage check). APPEND it to the
# test build's compile+link flags in step 3 (NOT the fuzz build); after `test.sh` runs, merge with
# `llvm-profdata` and report with `llvm-cov`. Empty value is honored (`=`, not `:=`).
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS RUST_DEBUG_FLAGS GO_DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

OSSL=/opt/toolchains/deps/openssl-3.5.0
LIBPROV=/opt/toolchains/deps/libprov/src
# Upstream's build is CMake + the `libprov` git submodule. CI checks the submodule out; a checkout
# without it gets the same pinned commit from the in-image copy (no network).
[ -f libprov/CMakeLists.txt ] || cp -a "$LIBPROV/." libprov/

# Both build trees live under build/, which upstream's .gitignore already ignores (SPEC §6.2 item 16).
cmake_cfg() { # <builddir> <c flags>
  cmake -S . -B "$1" -G Ninja -DCMAKE_BUILD_TYPE=Release \
    -DOPENSSL_ROOT_DIR="$OSSL" -DOPENSSL_USE_STATIC_LIBS=ON \
    -DOPENSSL_ENGINES_DIR="$SRC/$1/engines" -DSKIP_PERL_TESTS=ON \
    -DCMAKE_C_FLAGS="$2"
}

# 1) The project with the fuzz flags: the core libraries plus the engine and provider objects
#    (their "as library" variants, which export ENGINE_load_gost / GOST_provider_init).
# -fsanitize=fuzzer-no-link: SanitizerCoverage on the project code, so libFuzzer/Mayhem see its edges.
cmake_cfg build/fuzz "$SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS"
cmake --build build/fuzz -j"$MAYHEM_JOBS" --target lib_gost_engine lib_gost_prov gost_core gost_err \
  gosttls12additional gost89 gosthash gosthash2012 gost_cpucap libprov

B="$SRC/build/fuzz"
ENGINE_OBJS=$(find "$B/CMakeFiles/lib_gost_engine.dir" -name '*.o' | sort)
PROV_OBJS=$(find "$B/CMakeFiles/lib_gost_prov.dir" -name '*.o' | sort)
CORE_LIBS="$B/libgost_core.a $B/libgost_err.a $B/libgosttls12additional.a $B/libgost89.a \
  $B/libgosthash.a $B/libgosthash2012.a $B/libgost_cpucap.a"
LIBPROV_A=$(find "$B/libprov" -name 'libprov.a' | head -1)
OSSL_LIBS="$OSSL/lib/libssl.a $OSSL/lib/libcrypto.a -ldl -lpthread -lm"

$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.c -o "$B/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/standalone_main.o"

# 2) Each harness twice: libFuzzer binary and run-once standalone reproducer.
build_harness() { # <name> engine|provider
  local name=$1 objs defs
  if [ "$2" = engine ]; then objs=$ENGINE_OBJS; else objs="$PROV_OBJS $LIBPROV_A"; fi
  local common=(-I"$SRC" -I"$OSSL/include" "$SRC/mayhem/harnesses/$name.c")
  local link=($objs $CORE_LIBS $OSSL_LIBS "$B/lsan_off.o")
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "${common[@]}" "${link[@]}" -o "/mayhem/$name"
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS "${common[@]}" "$B/standalone_main.o" "${link[@]}" \
    -o "/mayhem/$name-standalone"
}
for h in fuzz_keytrans_decrypt fuzz_keytrans_encrypt fuzz_cipher fuzz_cipher_params; do build_harness $h engine; done
for h in fuzz_pubkey fuzz_privkey fuzz_verify fuzz_digest_mac fuzz_pkcs12 fuzz_keytrans_decrypt_prov; do build_harness $h provider; done

# 3) Upstream's self-contained unit tests and the gostsum/gost12sum tools with the normal flags
#    (mayhem/test.sh runs them).
cmake_cfg build/tests "$COVERAGE_FLAGS"
cmake --build build/tests -j"$MAYHEM_JOBS" --target test_curves test_gost89 test_keywrap \
  test_gosthash test_gosthash2012 gostsum gost12sum
