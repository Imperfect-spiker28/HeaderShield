#!/usr/bin/env bash
set -euo pipefail
echo 'Running HeaderShield checks'
pytest -q
