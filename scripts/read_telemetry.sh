#!/bin/bash
if [ -f telemetry_data.json ]; then
  python3 -c 'import json; data = json.load(open("telemetry_data.json")); print("continuum_readiness_score:", data["latest"], "slope:", data["slope"])'
else
  echo "telemetry_data.json not found"
  exit 1
fi