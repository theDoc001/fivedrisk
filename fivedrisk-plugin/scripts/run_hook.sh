#!/bin/sh
# fivedrisk hook launcher. Called by hooks/hooks.json as: sh "<plugin root>/scripts/run_hook.sh" pre|post
# Fail closed: a missing setting, a missing interpreter or any interpreter failure exits 2,
# which the host treats as a refusal. The shell options that abort on an error or on an
# unset variable are left off on purpose: an unset setting must reach the explicit check
# below, not end the shell with an unknown status.
if [ -z "${FIVEDRISK_PYTHON:-}" ] || [ -z "${CLAUDE_PLUGIN_ROOT:-}" ] || [ -z "${FIVEDRISK_AUDIT_PATH:-}" ]; then
  echo "fivedrisk: required hook environment is unset; blocking" >&2
  exit 2
fi
"$FIVEDRISK_PYTHON" -I "$CLAUDE_PLUGIN_ROOT/scripts/run_hook.py" "$1" || exit 2
