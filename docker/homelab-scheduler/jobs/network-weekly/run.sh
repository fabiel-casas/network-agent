#!/bin/sh
set -eu

exec python3 /app/jobs/network-weekly/weekly_network_report.py --mode all "$@"
