#!/bin/sh
# hook.sh <the kid's folder> <his key file>: stock bouncer for a kid's call,
# with the parent's folder as HOME, so config, policy and log are the
# parent's. Claude treats only exit 2 as a refusal, so a crash, kill or hang
# of any of it must become 2: 0 stays 0, everything else is 2.
main() {
  exec 3<&0
  (
    [ -f "$2" ] && key=$(/bin/cat "$2" 2>/dev/null) && [ -n "$key" ] ||
      exit 3                          # no key, and never a Keychain
    HOME=$1 ANTHROPIC_API_KEY=$key exec /opt/homebrew/bin/python3 -I -B \
      "${1%/*}/code/bin/bouncer" classify --hook
  ) <&3 3<&- &
  p=$!
  (sleep 41 & s=$!; trap 'kill $s; exit' TERM; wait $s; kill -9 "$p"
  ) <&- >/dev/null 2>&1 3<&- &
  w=$!
  wait "$p"; code=$?
  kill "$w" 2>/dev/null
  case $code in 0|2) exit $code ;; esac
  echo "The safety check is not working (it ended with $code), so this is" \
    "refused. Tell the person you work for." >&2
  exit 2
}
main "$@"; exit 2
