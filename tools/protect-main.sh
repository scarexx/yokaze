#!/bin/sh
# Local pre-push hook. Inspect the destination, including deletes and refspecs.
while read -r local_ref local_sha remote_ref remote_sha; do
    if [ "$remote_ref" = "refs/heads/main" ]; then
        echo "yokaze: direct updates to main are blocked here. Push a review branch instead." >&2
        exit 1
    fi
done
exit 0
