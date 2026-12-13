#!/bin/bash
# Capture-OpenSidecar-Identity.command
#
# Double-click in Finder to run the one-step Mac identity capture in Terminal.
# It calls capture-mac-identity.sh next to this file and keeps the window open
# so you can read the result.
#
# If macOS refuses to run it, either:
#   * right-click the file, choose Open With > Terminal, or
#   * run: chmod +x "Capture-OpenSidecar-Identity.command" && ./Capture-OpenSidecar-Identity.command

cd "$(dirname "$0")" || exit 1

if [ ! -f ./capture-mac-identity.sh ]; then
    echo 'capture-mac-identity.sh is missing next to this file. Extract the whole repository first.'
    printf 'Press Return to close this window. '
    read -r _
    exit 1
fi

if [ ! -x ./capture-mac-identity.sh ]; then
    chmod +x ./capture-mac-identity.sh 2>/dev/null || true
fi

if [ -x ./capture-mac-identity.sh ]; then
    ./capture-mac-identity.sh "$@"
else
    /bin/bash ./capture-mac-identity.sh "$@"
fi
status=$?

echo
if [ "$status" -eq 0 ]; then
    echo 'Capture finished. Follow the next steps printed above.'
else
    echo "The capture stopped (exit $status). Read the message above before closing."
fi
printf 'Press Return to close this window. '
read -r _

exit "$status"
