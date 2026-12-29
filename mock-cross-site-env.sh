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

echo "Attempting to stop any running Caddy instances..."
npx caddy stop > /dev/null 2>&1 || true

printf 'Starting Caddy local cross-site environment proxy. Logs will appear in \e]8;;file://%s/%s\a%s\e]8;;\a\n' "$PWD" "${LOG_FILE}" "${LOG_FILE}"

exec npx caddy run --config Caddyfile > "${LOG_FILE}" 2>&1

