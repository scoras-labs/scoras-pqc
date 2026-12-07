#!/bin/sh
# Credentials come from the environment or an instance role, never from this file.
export AWS_ACCESS_KEY_ID="${AWS_ACCESS_KEY_ID:?set by the CI secret store}"
BUILD_TAG=XAKIAIOSFODNN7ABCDEFG
SHORT_ID=AKIA1234
