#!/usr/bin/env bash
echo '### HeaderShield Verification' >> "$GITHUB_STEP_SUMMARY"
pytest -q >> "$GITHUB_STEP_SUMMARY"
