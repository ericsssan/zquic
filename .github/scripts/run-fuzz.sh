#!/usr/bin/env bash
set -euo pipefail

mode=${1:-}
case "$mode" in
  bounded)
    attempts=2
    deadline="${FUZZ_SECONDS:?FUZZ_SECONDS is required}"
    signal=INT
    timeout_options=(--kill-after=2)
    ;;
  scheduled)
    attempts=2
    deadline=600
    signal=TERM
    timeout_options=()
    ;;
  *)
    echo 'Usage: run-fuzz.sh bounded|scheduled' >&2
    exit 2
    ;;
esac

export LC_ALL=C
umask 077
ulimit -c 0
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
log="$scratch/fuzz.log"
timer_log="$scratch/timeout.log"
started=$SECONDS
export ZIG_LOCAL_CACHE_DIR="$scratch/zig-cache"

diagnostic() {
  local message="Fuzz attempt $attempt/$attempts failed (stage=$1, status=$status, class=$2)."
  echo "::error::$message"
  if [[ -n ${RUNNER_TEMP:-} ]]; then
    printf '%s\n' "$message" > "$RUNNER_TEMP/fuzz-failure.txt"
  fi
}

log_class() {
  # The Zig runner can abort after starting its web interface.
  # Require its exact panic and let the caller corroborate the exit status.
  awk '
    /input saved to/ { finding = 1 }
    /web interface listening/ { ready = 1 }
    /^(thread [0-9]+ )?panic: start index 1 is larger than end index 0$/ {
      index_panic++
      next
    }
    /^(error: )?maker command terminated with signal ABRT$/ {
      maker_abort++
      next
    }
    /^Cannot print stack trace/ { no_stack++ }
    /panic:|error:|terminated with signal|[Ss]egmentation fault|[Aa]borted|[Ff]ailed to open coverage file|libfuzzer\.log.*FileNotFound|FAIL|crash occurred in/ {
      other_failure = 1
    }
    END {
      if (finding) print "finding"
      else if (other_failure) print "unknown"
      else if (index_panic == 1 && maker_abort == 1) print "maker-abort"
      else if (ready && index_panic == 1 && !maker_abort && no_stack == 1) print "index-abort"
      else if (index_panic || maker_abort) print "unknown"
      else print "no-failure-marker"
    }
  ' "$log"
}

fuzz_executed() {
  local coverage runs pcs
  # Zig 0.17.1's coverage header stores completed runs, unique runs, and
  # instrumented PC count as three native usize values (64-bit here).
  for coverage in "$ZIG_LOCAL_CACHE_DIR"/v/*; do
    [[ -f $coverage && ${coverage##*/} =~ ^[[:xdigit:]]{16}$ ]] || continue
    runs=$(od -An -N8 -tu8 -- "$coverage" 2>/dev/null) || continue
    pcs=$(od -An -j16 -N8 -tu8 -- "$coverage" 2>/dev/null) || continue
    if [[ $runs =~ ^[[:space:]]*[1-9][0-9]*[[:space:]]*$ &&
          $pcs =~ ^[[:space:]]*[1-9][0-9]*[[:space:]]*$ ]]; then
      return 0
    fi
  done
  return 1
}

for ((attempt = 1; attempt <= attempts; attempt++)); do
  status=1
  if ! rm -rf -- "$ZIG_LOCAL_CACHE_DIR"/{f,v} 2>/dev/null; then
    diagnostic cache-reset unknown
    exit 1
  fi

  attempt_deadline=$deadline
  if [[ $mode == scheduled ]]; then
    attempt_deadline=$((deadline - (SECONDS - started)))
    if (( attempt_deadline <= 0 )); then
      diagnostic build-runner budget-exhausted
      exit 1
    fi
  fi
  : > "$log"
  status=0
  # Keep the timer's own diagnostics separate from anything the child writes.
  timeout --verbose --signal="$signal" "${timeout_options[@]}" "$attempt_deadline" \
    bash -c 'exec "$@" >"$0" 2>&1' "$log" zig build fuzz -Doptimize=ReleaseSafe --fuzz \
    2>"$timer_log" || status=$?

  classification=$(log_class)
  executed=false
  if fuzz_executed; then
    executed=true
    echo "Zig recorded completed fuzz iterations with nonzero coverage PCs on attempt $attempt/$attempts."
  fi
  stage=fuzz
  if [[ $classification == finding || -s $ZIG_LOCAL_CACHE_DIR/f/crash ]]; then
    classification=finding
  elif [[ ! -s $timer_log ]] &&
       { [[ $classification == maker-abort && $status == 1 ]] ||
         [[ $classification == index-abort && $status == 134 ]]; }; then
    stage=build-runner
    if (( attempt < attempts )); then
      echo "::warning::Fuzz attempt $attempt/$attempts failed (stage=$stage, status=$status, class=$classification). Retrying."
      continue
    fi
  elif [[ $classification == no-failure-marker && $executed == true ]] &&
       { [[ $status == 124 ]] ||
         { [[ $mode == bounded && $status == 137 ]] &&
           grep -q '^timeout: sending signal KILL to command ' "$timer_log"; }; } &&
       grep -q "^timeout: sending signal $signal to command " "$timer_log"; then
    echo "Fuzzing reached its ${deadline}s deadline without a recorded finding."
    exit 0
  elif [[ $classification == no-failure-marker && $executed == true &&
          $status == 0 && ! -s $timer_log ]]; then
    echo "Fuzzing exited successfully without a recorded finding."
    exit 0
  elif [[ $classification == no-failure-marker && $executed == false ]]; then
    stage=startup
    classification=no-instrumented-fuzz-iterations
  else
    classification=unknown
  fi

  diagnostic "$stage" "$classification"
  if [[ $classification == finding ]]; then
    # Report only names declared by the fuzz suite and seen on a failure line.
    while IFS= read -r name; do
      if grep -E 'input saved to|FAIL|crash occurred in' "$log" | grep -F -- "$name" >/dev/null; then
        printf 'Fuzz test: %s\n' "$name"
        if [[ -n ${RUNNER_TEMP:-} ]]; then
          printf 'Fuzz test: %s\n' "$name" >> "$RUNNER_TEMP/fuzz-failure.txt"
        fi
      fi
    done < <(sed -n 's/^test "\(fuzz: [^"]*\)" {.*/\1/p' src/quic/fuzz.zig)
  fi
  if [[ $status == 0 ]]; then
    exit 1
  fi
  exit "$status"
done
