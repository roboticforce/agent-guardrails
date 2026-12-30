#!/bin/bash
# agent-guardrails legacy guard (fixture). Never executed by the test suite.
# It is recognized by the agent-guardrails marker and BLOCKED_PATTERNS structure.
BLOCKED_PATTERNS=("terraform destroy")
exit 0
