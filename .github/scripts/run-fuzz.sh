#!/usr/bin/env bash
set -euo pipefail

mode=${1:-}
case "$mode" in
  bounded)
    build_step="test"
    attempts=2
    deadline="${FUZZ_SECONDS:?FUZZ_SECONDS is required}"
    signal=INT
    timeout_options=(--kill-after=2)
    ;;
  scheduled)
    build_step=fuzz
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
log="$scratch/fuzz.log"
timer_log="$scratch/timeout.log"
started=$SECONDS

clear_crashes() {
  rm -rf -- .zig-cache/f/crash 2>/dev/null || return 1
  if [[ -d .zig-cache ]]; then
    find .zig-cache -type d -name crashes -prune -exec rm -rf -- {} + 2>/dev/null
  fi
}

cleanup() {
  local result=$?
  if ! clear_crashes; then
    echo "::error::Fuzz cleanup failed (stage=cache-cleanup, status=$result, class=unknown)."
    if (( result == 0 )); then
      result=1
    fi
  fi
  rm -rf -- "$scratch"
  exit "$result"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

diagnostic() {
  local message="Fuzz attempt $attempt/$attempts failed (stage=$1, status=$status, class=$2)."
  echo "::error::$message"
  if [[ -n ${RUNNER_TEMP:-} ]]; then
    printf '%s\n' "$message" > "$RUNNER_TEMP/fuzz-failure.txt"
  fi
}

log_class() {
  # The scheduled Zig runner can abort directly after reporting readiness.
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
      else if (ready) print "ready"
      else print "no-readiness-marker"
    }
  ' "$log"
}

for ((attempt = 1; attempt <= attempts; attempt++)); do
  status=1
  if { [[ $mode == bounded ]] && ! rm -rf -- .zig-cache/f 2>/dev/null; } ||
     ! clear_crashes; then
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
    bash -c 'exec "$@" >"$0" 2>&1' "$log" zig build "$build_step" --fuzz \
    2>"$timer_log" || status=$?

  classification=$(log_class)
  crash_file=
  if [[ -d .zig-cache ]]; then
    if ! crash_file=$(find .zig-cache -type f -path '*/crashes/*' -size +0c \
      -exec printf yes \; -quit 2>/dev/null); then
      diagnostic finding-check unknown
      exit 1
    fi
  fi
  stage=fuzz
  if [[ $classification == finding || -s .zig-cache/f/crash || $crash_file == yes ]]; then
    classification=finding
  elif [[ ! -s $timer_log ]] &&
       { [[ $classification == maker-abort && $status == 1 ]] ||
         [[ $mode == scheduled && $classification == index-abort && $status == 134 ]]; }; then
    stage=build-runner
    if (( attempt < attempts )); then
      echo "::warning::Fuzz attempt $attempt/$attempts failed (stage=$stage, status=$status, class=$classification). Retrying."
      continue
    fi
  elif [[ $classification == ready ]] &&
       { [[ $status == 124 ]] ||
         { [[ $mode == bounded && $status == 137 ]] &&
           grep -q '^timeout: sending signal KILL to command ' "$timer_log"; }; } &&
       grep -q "^timeout: sending signal $signal to command " "$timer_log"; then
    echo "Fuzzing reached its ${deadline}s deadline without a recorded finding."
    exit 0
  elif [[ $classification == ready && $status == 0 && ! -s $timer_log ]]; then
    echo "Fuzzing exited successfully without a recorded finding."
    exit 0
  elif [[ $classification == no-readiness-marker ]]; then
    stage=startup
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
