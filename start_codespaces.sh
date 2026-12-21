#!/usr/bin/env bash
set -euo pipefail

if [[ -z "${DRIFT_ACCESS_CODE:-}" ]]; then
  read -r -s -p "Choose a passcode (16+ characters): " DRIFT_ACCESS_CODE
  printf '\n'
  export DRIFT_ACCESS_CODE
fi
if (( ${#DRIFT_ACCESS_CODE} < 16 )); then
  echo "Use at least 16 characters for the passcode."
  exit 1
fi
if [[ -z "${CODESPACE_NAME:-}" ]]; then
  echo "This launcher must be run inside GitHub Codespaces."
  exit 1
fi

forward_domain="${GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN:-app.github.dev}"
export DRIFT_PUBLIC_MODE=1
export DRIFT_BIND_HOST=0.0.0.0
export DRIFT_NO_LAN_BIND=1
export DRIFT_APP_PORT=8765
export DRIFT_CONTENT_PORT=8766
export DRIFT_PUBLIC_APP_ORIGIN="https://${CODESPACE_NAME}-8765.${forward_domain}"
export DRIFT_PUBLIC_CONTENT_ORIGIN="https://${CODESPACE_NAME}-8766.${forward_domain}"

echo "Starting Drift Proxy. In the Ports tab, set ports 8765 and 8766 to Public."
echo "Main site: ${DRIFT_PUBLIC_APP_ORIGIN}"
exec python3 -u server.py