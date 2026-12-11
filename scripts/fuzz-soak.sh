#!/usr/bin/env bash
# Hermetic multi-module Go fuzzing and configurable soak-time harness for kmshpke.
# Compatible with POSIX / Bash 3.2+ (macOS and Linux).

set -u

usage() {
  cat <<'EOF'
Usage: ./scripts/fuzz-soak.sh [options]

Runs Go native fuzz targets across root (kmshpke), awskms, and gcpkms with
configurable soak-time profiles and pre-fuzz -race seed verification.

Soak Profiles (--profile / FUZZ_PROFILE):
  smoke     5s per target   (~30s total across all 6 targets; default)
  short     15s per target  (~90s total; PR check)
  medium    1m per target   (~6m total; scheduled CI soak)
  deep      5m per target   (~30m total; pre-release soak)
  marathon  15m per target  (~90m total; extended stress soak)

Options:
  --profile <name>      Named soak profile: smoke, short, medium, deep, marathon
  --fuzztime <spec>     Explicit Go -fuzztime override (e.g. 10s, 2m, 1h, 25000x)
  --module <name>       Module scope: all (default), root, awskms, gcpkms
  --target <FuzzName>   Run only the exact named Fuzz* function
  --parallel <N>        Cap -parallel worker count (1..999)
  --skip-race           Skip the pre-soak -race seed-corpus check
  --list                List discovered Fuzz* targets and exit
  -h, --help            Show this help text
EOF
}

PROFILE="${FUZZ_PROFILE:-smoke}"
CUSTOM_FUZZTIME="${FUZZTIME:-}"
MODULE_SCOPE="all"
TARGET_FILTER=""
PARALLEL_WORKERS=""
RUN_RACE_PREFLIGHT=1
LIST_ONLY=0

while [ $# -gt 0 ]; do
  case "$1" in
    --profile)
      if [ $# -lt 2 ]; then
        echo "error: --profile requires a value" >&2
        exit 2
      fi
      PROFILE="$2"
      shift 2
      ;;
    --fuzztime)
      if [ $# -lt 2 ]; then
        echo "error: --fuzztime requires a value" >&2
        exit 2
      fi
      CUSTOM_FUZZTIME="$2"
      shift 2
      ;;
    --module)
      if [ $# -lt 2 ]; then
        echo "error: --module requires a value" >&2
        exit 2
      fi
      MODULE_SCOPE="$2"
      shift 2
      ;;
    --target)
      if [ $# -lt 2 ]; then
        echo "error: --target requires a value" >&2
        exit 2
      fi
      TARGET_FILTER="$2"
      shift 2
      ;;
    --parallel)
      if [ $# -lt 2 ]; then
        echo "error: --parallel requires a value" >&2
        exit 2
      fi
      PARALLEL_WORKERS="$2"
      shift 2
      ;;
    --skip-race)
      RUN_RACE_PREFLIGHT=0
      shift
      ;;
    --list)
      LIST_ONLY=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

case "${PROFILE}" in
  smoke)    EFFECTIVE_FUZZTIME="5s" ;;
  short)    EFFECTIVE_FUZZTIME="15s" ;;
  medium)   EFFECTIVE_FUZZTIME="1m" ;;
  deep)     EFFECTIVE_FUZZTIME="5m" ;;
  marathon) EFFECTIVE_FUZZTIME="15m" ;;
  *)
    echo "error: unsupported --profile '${PROFILE}' (expected smoke, short, medium, deep, or marathon)" >&2
    exit 2
    ;;
esac

if [ -n "${CUSTOM_FUZZTIME}" ]; then
  if [[ ! "${CUSTOM_FUZZTIME}" =~ ^[1-9][0-9]*(ms|s|m|h|x)$ ]]; then
    echo "error: invalid --fuzztime '${CUSTOM_FUZZTIME}' (expected positive duration or count such as 5s, 2m, 1h, or 10000x)" >&2
    exit 2
  fi
  EFFECTIVE_FUZZTIME="${CUSTOM_FUZZTIME}"
fi

case "${MODULE_SCOPE}" in
  all)    MODULES=". awskms gcpkms" ;;
  root)   MODULES="." ;;
  awskms) MODULES="awskms" ;;
  gcpkms) MODULES="gcpkms" ;;
  *)
    echo "error: unsupported --module '${MODULE_SCOPE}' (expected all, root, awskms, or gcpkms)" >&2
    exit 2
    ;;
esac

if [ -n "${TARGET_FILTER}" ]; then
  if [[ ! "${TARGET_FILTER}" =~ ^Fuzz[A-Za-z0-9_]+$ ]]; then
    echo "error: invalid --target '${TARGET_FILTER}' (must match ^Fuzz[A-Za-z0-9_]+$)" >&2
    exit 2
  fi
fi

PARALLEL_ARGS=()
if [ -n "${PARALLEL_WORKERS}" ]; then
  if [[ ! "${PARALLEL_WORKERS}" =~ ^[1-9][0-9]{0,2}$ ]]; then
    echo "error: invalid --parallel '${PARALLEL_WORKERS}' (expected integer 1..999)" >&2
    exit 2
  fi
  PARALLEL_ARGS=("-parallel=${PARALLEL_WORKERS}")
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

LOG_DIR="$(mktemp -d "${TMPDIR:-/tmp}/kmshpke-fuzz.XXXXXX")"
chmod 700 "${LOG_DIR}"
cleanup() {
  rm -rf "${LOG_DIR}"
}
trap cleanup EXIT INT TERM

discover_targets() {
  local mod_dir="$1"
  local list_log="${LOG_DIR}/list.log"
  local rc=0

  if [ "${mod_dir}" = "." ]; then
    (cd "${REPO_ROOT}" && GOWORK=off go test -mod=readonly -list '^Fuzz' .) >"${list_log}" 2>&1
    rc=$?
  else
    (cd "${REPO_ROOT}/${mod_dir}" && go test -mod=readonly -list '^Fuzz' .) >"${list_log}" 2>&1
    rc=$?
  fi

  if [ ${rc} -ne 0 ]; then
    echo "error: failed to list fuzz targets in '${mod_dir}':" >&2
    cat "${list_log}" >&2
    return ${rc}
  fi

  awk '/^Fuzz[A-Za-z0-9_]+$/ { print $1 }' "${list_log}"
  return 0
}

MATCHED_COUNT=0
TARGET_PAIRS=()

for mod in ${MODULES}; do
  targets="$(discover_targets "${mod}")"
  rc=$?
  if [ ${rc} -ne 0 ]; then
    exit ${rc}
  fi

  for fn in ${targets}; do
    if [ -n "${TARGET_FILTER}" ] && [ "${fn}" != "${TARGET_FILTER}" ]; then
      continue
    fi
    TARGET_PAIRS+=("${mod}:${fn}")
    MATCHED_COUNT=$((MATCHED_COUNT + 1))
  done
done

if [ ${MATCHED_COUNT} -eq 0 ]; then
  echo "error: zero Fuzz* targets matched (module=${MODULE_SCOPE}, target=${TARGET_FILTER:-*})" >&2
  exit 1
fi

if [ ${LIST_ONLY} -eq 1 ]; then
  for pair in "${TARGET_PAIRS[@]}"; do
    echo "${pair}"
  done
  exit 0
fi

echo "=== kmshpke Fuzz Soak Runner ==="
echo "Profile   : ${PROFILE}"
echo "FuzzTime  : ${EFFECTIVE_FUZZTIME} per target (${MATCHED_COUNT} target(s))"
echo "Modules   : ${MODULE_SCOPE}"

if [ ${RUN_RACE_PREFLIGHT} -eq 1 ]; then
  echo ""
  echo "--- Step 1: Seed-Corpus Race Detector Preflight ---"
  for mod in ${MODULES}; do
    mod_label="${mod}"
    [ "${mod}" = "." ] && mod_label="root (kmshpke)"
    race_log="${LOG_DIR}/race_${mod//\//_}.log"

    if [ "${mod}" = "." ]; then
      (cd "${REPO_ROOT}" && GOWORK=off go test -mod=readonly -race -count=1 -run '^Fuzz' .) >"${race_log}" 2>&1
      rc=$?
    else
      (cd "${REPO_ROOT}/${mod}" && go test -mod=readonly -race -count=1 -run '^Fuzz' .) >"${race_log}" 2>&1
      rc=$?
    fi

    if [ ${rc} -ne 0 ]; then
      echo "[FAIL] Seed-corpus -race check failed in ${mod_label} (exit=${rc}):" >&2
      cat "${race_log}" >&2
      exit ${rc}
    fi
    echo "[PASS] ${mod_label} seed-corpus -race check"
  done
fi

echo ""
echo "--- Step 2: Mutation Fuzz Soak (${EFFECTIVE_FUZZTIME}/target) ---"
FAILURES=0

for pair in "${TARGET_PAIRS[@]}"; do
  mod="${pair%%:*}"
  fn="${pair#*:}"
  mod_label="${mod}"
  [ "${mod}" = "." ] && mod_label="root"
  run_log="${LOG_DIR}/fuzz_${mod_label}_${fn}.log"

  printf "[RUN ] %-8s :: %-42s (fuzztime=%s)\n" "${mod_label}" "${fn}" "${EFFECTIVE_FUZZTIME}"

  if [ "${mod}" = "." ]; then
    if [ ${#PARALLEL_ARGS[@]} -gt 0 ]; then
      (cd "${REPO_ROOT}" && GOWORK=off go test -mod=readonly -run='^$' -fuzz="^${fn}\$" -fuzztime="${EFFECTIVE_FUZZTIME}" "${PARALLEL_ARGS[@]}" .) >"${run_log}" 2>&1
      rc=$?
    else
      (cd "${REPO_ROOT}" && GOWORK=off go test -mod=readonly -run='^$' -fuzz="^${fn}\$" -fuzztime="${EFFECTIVE_FUZZTIME}" .) >"${run_log}" 2>&1
      rc=$?
    fi
  else
    if [ ${#PARALLEL_ARGS[@]} -gt 0 ]; then
      (cd "${REPO_ROOT}/${mod}" && go test -mod=readonly -run='^$' -fuzz="^${fn}\$" -fuzztime="${EFFECTIVE_FUZZTIME}" "${PARALLEL_ARGS[@]}" .) >"${run_log}" 2>&1
      rc=$?
    else
      (cd "${REPO_ROOT}/${mod}" && go test -mod=readonly -run='^$' -fuzz="^${fn}\$" -fuzztime="${EFFECTIVE_FUZZTIME}" .) >"${run_log}" 2>&1
      rc=$?
    fi
  fi

  if [ ${rc} -ne 0 ]; then
    FAILURES=$((FAILURES + 1))
    echo "[FAIL] ${mod_label} :: ${fn} (exit=${rc})" >&2
    cat "${run_log}" >&2
    crash_dir="${REPO_ROOT}/${mod}/testdata/fuzz/${fn}"
    [ "${mod}" = "." ] && crash_dir="${REPO_ROOT}/testdata/fuzz/${fn}"
    if [ -d "${crash_dir}" ]; then
      echo "Crash reproducer corpus saved under: ${crash_dir}" >&2
    fi
  else
    stats_line="$(awk '/^fuzz: elapsed:/ { last = $0; if ($0 !~ /\(0\/sec\)/) active = $0 } END { print (active != "" ? active : last) }' "${run_log}")"
    printf "[PASS] %-8s :: %-42s %s\n" "${mod_label}" "${fn}" "${stats_line}"
  fi
done

echo ""
if [ ${FAILURES} -ne 0 ]; then
  echo "=== FUZZ SOAK FAILED (${FAILURES}/${MATCHED_COUNT} target(s) failed) ===" >&2
  exit 1
fi

echo "=== FUZZ SOAK PASSED (${MATCHED_COUNT}/${MATCHED_COUNT} target(s) clean) ==="
exit 0
