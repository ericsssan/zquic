#!/bin/sh

# Setup network routing via the base image's setup script.
# Ignore errors (compliance check runs without a real network).
/setup.sh 2>/dev/null || true

if [ "$ROLE" = "server" ]; then
  exec /server
else
  # The quic-interop-runner gives clients no CA for the servers' certificates,
  # so server verification has to be switched off explicitly here.
  INSECURE_SKIP_VERIFY=1 exec /client "$@"
fi
