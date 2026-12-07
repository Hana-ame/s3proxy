#!/bin/sh
# Strict mechanical gate/feature boundary check for s3proxy.
set -eu
if grep -rn 's\.noAuth\|noAuth[[:space:]]*bool\|func verifyHeaderSig\|func verifyQuerySig\|func evalPostConditions\|hmac\.Equal' internal/api/*.go 2>/dev/null; then
  echo "✗ Gate boundary violation found in internal/api/" >&2
  exit 1
fi
echo "✓ s3proxy strict gate/feature boundary check passed (0 violations in internal/api/)."
