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
    attempts=1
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

log_class() {
  # Issue #93 contains a run with both the exact panic and maker's ABRT
  # report. A panic or an abort by itself does not identify the runner.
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
    /panic:|error:|terminated with signal|[Ss]egmentation fault|[Aa]borted|[Ff]ailed to open coverage file|libfuzzer\.log.*FileNotFound/ {
      other_failure = 1
    }
    END {
      if (finding) print "finding"
      else if (other_failure) print "unknown"
      else if (index_panic == 1 && maker_abort == 1) print "maker-abort"
      else if (index_panic || maker_abort) print "unknown"
      else if (ready) print "ready"
      else print "no-readiness-marker"
    }
  ' "$log"
}

for ((attempt = 1; attempt <= attempts; attempt++)); do
  if [[ $mode == bounded ]]; then
    # Keep the existing per-attempt cache reset.
    if ! rm -rf .zig-cache/f 2>/dev/null; then
      echo "::error::Fuzz attempt $attempt/$attempts failed (stage=cache-reset, status=1, class=unknown)."
      exit 1
    fi
  fi

  : > "$log"
  status=0
  # Keep the timer's own diagnostics separate from anything the child writes.
  timeout --verbose --signal="$signal" "${timeout_options[@]}" "$deadline" \
    bash -c 'exec "$@" >"$0" 2>&1' "$log" zig build "$build_step" --fuzz \
    2>"$timer_log" || status=$?

  classification=$(log_class)
  crash_file=
  if [[ -d .zig-cache ]]; then
    if ! crash_file=$(find .zig-cache -type f -path '*/crashes/*' -size +0c \
      -exec printf yes \; -quit 2>/dev/null); then
      echo "::error::Fuzz attempt $attempt/$attempts failed (stage=finding-check, status=$status, class=unknown)."
      exit 1
    fi
  fi
  stage=fuzz
  if [[ $classification == finding || -s .zig-cache/f/crash || $crash_file == yes ]]; then
    classification=finding
  elif [[ $classification == maker-abort && $status == 1 && ! -s $timer_log ]]; then
    stage=build-runner
    if (( attempt < attempts )); then
      echo "::warning::Fuzz attempt $attempt/$attempts failed (stage=$stage, status=$status, class=$classification). Retrying."
      continue
    fi
  elif [[ $classification == ready && $status == 124 ]] &&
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

  echo "::error::Fuzz attempt $attempt/$attempts failed (stage=$stage, status=$status, class=$classification)."
  if [[ $status == 0 ]]; then
    exit 1
  fi
  exit "$status"
done
