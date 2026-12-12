#!/usr/bin/env bash
# Runs `scoras-pqc scan` for the GitHub Action (action.yml).
#
# The exit code is recorded as a step output instead of being returned, so the
# SARIF upload and the job summary still run; the last step of the action turns
# it into the job result.
#
# Environment (set by action.yml): SCORAS_PQC_PATH, SCORAS_PQC_OUT,
# SCORAS_PQC_FORMAT, SCORAS_PQC_FAIL_ON, SCORAS_PQC_BASELINE, SCORAS_PQC_ARGS,
# SCORAS_PQC_JOB_SUMMARY, GITHUB_OUTPUT, GITHUB_STEP_SUMMARY.
set -uo pipefail

out="${SCORAS_PQC_OUT:-scoras-pqc-report}"
args=(scan --root "${SCORAS_PQC_PATH:-.}" --out "$out" --format "${SCORAS_PQC_FORMAT:-md,json,sarif}")
if [ -n "${SCORAS_PQC_FAIL_ON:-}" ]; then
  args+=(--fail-on "$SCORAS_PQC_FAIL_ON")
fi
if [ -n "${SCORAS_PQC_BASELINE:-}" ]; then
  args+=(--baseline "$SCORAS_PQC_BASELINE")
fi
if [ -n "${SCORAS_PQC_ARGS:-}" ]; then
  # Split on whitespace only; no shell expansion of the input.
  read -r -a extra <<<"$SCORAS_PQC_ARGS"
  # The ${a[@]+...} form keeps bash 3.2 (macOS) quiet about an empty array.
  args+=(${extra[@]+"${extra[@]}"})
fi

scoras-pqc "${args[@]}"
code=$?

{
  echo "exit-code=$code"
  echo "report-dir=$out"
  # Exit codes 2 and 3 mean no complete run: a SARIF left in the directory by an
  # earlier run must not be uploaded as this run's result.
  if [ "$code" -le 1 ] && [ -f "$out/findings.sarif" ]; then
    echo "sarif-file=$out/findings.sarif"
  fi
} >>"$GITHUB_OUTPUT"

if [ "${SCORAS_PQC_JOB_SUMMARY:-true}" = true ] && [ -f "$out/report.md" ] && [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  # The job summary holds at most 1 MiB per step.
  head -c 1000000 "$out/report.md" >>"$GITHUB_STEP_SUMMARY"
fi

exit 0
