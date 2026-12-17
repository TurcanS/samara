#!/usr/bin/env bash
# PreTransaction sees the currently installed package, even when the same
# transaction updates the snapshots. This is advisory only.
while IFS=/ read -r usr lib modules release image; do
    [[ $usr/$lib/$modules == usr/lib/modules && $image == vmlinuz && -n $release ]] || continue
    if [[ ! -d /usr/src/airdrop-@family@-@version@/linux-${release%%[-+]*} ]]; then
        echo "WARNING: airdrop-@family@-dkms has no packaged snapshot for $release. Expect stock Wi-Fi unless matching sources are available. Check dkms status before reboot." >&2
    fi
done
exit 0
