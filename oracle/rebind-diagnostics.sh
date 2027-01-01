# shellcheck shell=bash
# Sourced by run.sh only after a rebindport case fails.
write_rebind_diagnostics() {
  local d=$1 impl=$2 reason=$3 server_ready=$4 client_start=$5 client_end=$6 rc=$7 started=$8
  local observed=$((SECONDS - started))
  printf 'case=rebindport client=%s result=%s collected_utc=%s\n' \
    "$impl" "$reason" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf '+0s server_start\n'
  if [ -n "$server_ready" ]; then
    printf '+%ss server_ready proxy_start\n' "$server_ready"
  fi
  if [ -n "$client_start" ]; then
    printf '+%ss proxy_ready client_start\n+%ss client_exit status=%s\n' "$client_start" "$client_end" "$rc"
  fi

  if [ -n "$server_ready" ]; then
    rebind_log_events "$d/proxy.log" proxy "$observed"
  fi
  if [ -n "$client_start" ]; then
    rebind_log_events "$d/cli.log" client "$observed"
    if [ -f "$d/out/big.bin" ]; then
      wc -c <"$d/out/big.bin" | awk -v t="$observed" '
        NF == 1 && $1 ~ /^[0-9]+$/ { printf "+%ss client_output_bytes=%s\n", t, $1 }
      '
    else
      printf '+%ss client_output_missing\n' "$observed"
    fi
  fi
  rebind_log_events "$d/zsrv.log" server "$observed"
  rebind_send_state "$d/zsrv.log"
  rebind_traffic "$d/capture.txt"

  # These are runner-wide snapshots. UDP values are cumulative namespace
  # counters and cannot attribute drops to this case.
  if [ -r /proc/loadavg ]; then
    LC_ALL=C awk '
      NR == 1 && $1 ~ /^[0-9]+\.[0-9]+$/ && $2 ~ /^[0-9]+\.[0-9]+$/ &&
        $3 ~ /^[0-9]+\.[0-9]+$/ && $4 ~ /^[0-9]+\/[0-9]+$/ {
        printf "runner_load 1m=%s 5m=%s 15m=%s runnable/total=%s\n", $1, $2, $3, $4
      }
    ' /proc/loadavg
  fi
  rebind_udp before "$d/udp-before"
  rebind_udp after /proc/net/snmp
}

# UDP counters of a copy of /proc/net/snmp.
rebind_udp() {
  [ -r "$2" ] || return 0
  LC_ALL=C awk -v when="$1" '
    $1 == "Udp:" && !header {
      for (i = 2; i <= NF; i++) column[$i] = i
      header = 1
      next
    }
    $1 == "Udp:" {
      count = split("InDatagrams OutDatagrams InErrors RcvbufErrors SndbufErrors", names, " ")
      for (i = 1; i <= count; i++) {
        field = column[names[i]]
        if (field > 1 && field <= NF && $field ~ /^[0-9]+$/)
          printf "runner_udp_%s %s=%s\n", when, names[i], $field
      }
      exit
    }
  ' "$2"
}

# Datagrams and bytes that reached the proxy, per direction.
rebind_traffic() {
  [ -f "$1" ] || return 0
  LC_ALL=C awk '
    $2 == "DGRAM" && ($1 == "c2s" || $1 == "s2c") { n[$1]++; bytes[$1] += $3 }
    END { for (d in n) printf "proxy_%s datagrams=%d bytes=%d\n", d, n[d], bytes[d] }
  ' "$1"
}

# The last send states the server printed (TRANSFER_DEBUG), numbers only.
rebind_send_state() {
  [ -f "$1" ] || return 0
  tail -c 16384 "$1" | LC_ALL=C grep -E '^\[XFER\]( [a-z_]+=-?[0-9]+)+$' | tail -n 4
}

# Inspect at most 16 KiB per log and emit at most eight observation records.
# Match known messages by role and emit fixed labels only. The timestamp is
# when the harness observed the log after failure, not when the event occurred.
rebind_log_events() {
  local log=$1 role=$2 observed=$3
  [ -f "$log" ] || return 0
  tail -c 16384 "$log" | LC_ALL=C awk -v role="$role" -v t="$observed" '
    {
      event = ""
      if (role == "server") {
        if (/^zquic interop server: testcase=transfer port=/) event = "listening"
        else if ($0 == "[CM] nat_rebind: client rebound to a new source port") event = "rebind_detected"
        else if ($0 == "[IDLE] connection timed out") event = "idle_timeout"
        else if (/^(recv|receive) error: /) event = "receive_error"
      } else if (role == "proxy") {
        if (/^proxy: rebound server-facing socket /) event = "rebound"
        else if (/^proxy: rebind dial failed: /) event = "rebind_error"
      } else if (role == "client") {
        if (/^quicgo: dial /) event = "dial_error"
        else if (/^quicgo: open stream: /) event = "stream_open_error"
        else if (/^quicgo: write request: /) event = "request_write_error"
        else if (/^quicgo: read \/big\.bin: /) event = "response_read_error"
        else if (/^quicgo: write /) event = "output_write_error"
      }
      if (event != "") events[count++ % 8] = event
    }
    END {
      for (i = count > 8 ? count - 8 : 0; i < count; i++)
        printf "+%ss %s_observed=%s\n", t, role, events[i % 8]
    }
  '
}
