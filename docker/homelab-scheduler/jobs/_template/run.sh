#!/bin/sh
# Starter template for adding a new recurring task to homelab-scheduler.
# 1. Copy this folder to jobs/<your-task-name>/
# 2. Add your command below and chmod +x run.sh
# 3. Add a cron line in config/crontab and restart homelab-scheduler
set -eu

echo "[$(date -Iseconds)] Running example task..."
