#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

BIN="$SRC/build/tests/bin"
for t in test_curves test_gost89 test_keywrap test_gosthash test_gosthash2012 gostsum gost12sum; do
  [ -x "$BIN/$t" ] || { echo "missing $BIN/$t — mayhem/build.sh did not build it" >&2; exit 1; }
done
passed=0 failed=0
check() { # <name> <command...>: pass iff the command exits 0
  local name=$1; shift
  if "$@"; then passed=$((passed + 1)); echo "PASS $name"; else failed=$((failed + 1)); echo "FAIL $name"; fi
}
# Upstream's self-contained unit tests (known-answer vectors for curves, GOST 28147-89, key wrap,
# GOST R 34.11-94 and 34.11-2012). They report by exit status only; the CLI known-answer tests below
# are what a do-nothing program cannot pass.
for t in test_curves test_gost89 test_keywrap test_gosthash test_gosthash2012; do
  check "$t" "$BIN/$t"
done
# Known-answer tests of the shipped CLIs on the GOST R 34.11-2012 M1 message (standard vectors).
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
printf '012345678901234567890123456789012345678901234567890123456789012' > "$work/m1"
printf 'abc' > "$work/abc"
kat() { # <name> <expected digest> <command...>
  local name=$1 want=$2; shift 2
  check "$name" bash -c '[ "$("$@" | cut -d" " -f1)" = "$0" ]' "$want" "$@"
}
kat gost12sum-256-M1 9d151eefd8590b89daa6ba6cb74af9275dd051026bb149a452fd84e5e57b5500 "$BIN/gost12sum" "$work/m1"
kat gost12sum-512-M1 1b54d01a4af5b9d5cc3d86d68d285462b19abc2475222f35c085122be4ba1ffa00ad30f8767b3a82384c6574f024c311e2a481332b08ef7f41797891c1646f48 "$BIN/gost12sum" -l "$work/m1"
kat gostsum-M1 5ba2957dfcda26a37f9c72430a974f0299f21da20eecf596333d995c789346ed "$BIN/gostsum" "$work/m1"
kat gostsum-abc 2cd42ff986293b167e994381ed59747414dd24953677762d39d718bf6d0585b2 "$BIN/gostsum" "$work/abc"
# gost12sum -c must accept its own digest list and reject a wrong one.
"$BIN/gost12sum" "$work/m1" > "$work/ok.sum"
sed 's/^9/0/' "$work/ok.sum" > "$work/bad.sum"
check gost12sum-check-ok "$BIN/gost12sum" -c "$work/ok.sum"
check gost12sum-check-bad bash -c '! "$0" -c "$1" && [ -s "$2" ]' "$BIN/gost12sum" "$work/bad.sum" "$work/ok.sum"

emit_ctrf "gost-engine-unit+kat" "$passed" "$failed" 0
