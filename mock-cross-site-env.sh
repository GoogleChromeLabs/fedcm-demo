#!/bin/bash

#  Copyright 2025 Google LLC
#
#    Licensed under the Apache License, Version 2.0 (the "License");
#    you may not use this file except in compliance with the License.
#    You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
#    Unless required by applicable law or agreed to in writing, software
#    distributed under the License is distributed on an "AS IS" BASIS,
#    WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#    See the License for the specific language governing permissions and
#    limitations under the License.
#
#  NOTE: This is not an officially supported Google product

set -euo pipefail

LOG_FILE="caddy.log"
CADDY_BIN="./node_modules/.bin/caddy"
WAIT_ON_BIN="./node_modules/.bin/wait-on"

if [[ ! -x "${CADDY_BIN}" ]]; then
  echo "Error: Caddy binary not found at ${CADDY_BIN}. Run 'npm ci' (or 'node ./node_modules/@radically-straightforward/caddy/scripts.mjs postinstall') first." >&2
  exit 1
fi

if [[ ! -x "${WAIT_ON_BIN}" ]]; then
  echo "Error: wait-on binary not found at ${WAIT_ON_BIN}. Run 'npm ci' first." >&2
  exit 1
fi

PORTS="$(
  node --env-file-if-exists=.env -e '
    const port = (v, fallback) => (/^\d+$/.test(String(v || "").trim()) ? String(v).trim() : String(fallback));
    console.log(port(process.env.RP_PORT, 8080), port(process.env.IDP1_PORT, 8081), port(process.env.IDP2_PORT, 8082));
  '
)"
read -r RP_PORT IDP1_PORT IDP2_PORT <<< "${PORTS}"
export RP_PORT IDP1_PORT IDP2_PORT

"${WAIT_ON_BIN}" \
  "tcp:127.0.0.1:${RP_PORT}" \
  "tcp:127.0.0.1:${IDP1_PORT}" \
  "tcp:127.0.0.1:${IDP2_PORT}"

echo "Attempting to stop any running Caddy instances..."
"${CADDY_BIN}" stop > /dev/null 2>&1 || true

printf 'Starting Caddy local cross-site environment proxy. Logs will appear in \e]8;;file://%s/%s\a%s\e]8;;\a\n' "$PWD" "${LOG_FILE}" "${LOG_FILE}"

exec "${CADDY_BIN}" run --config Caddyfile > "${LOG_FILE}" 2>&1
