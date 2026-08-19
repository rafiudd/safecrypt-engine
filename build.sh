#!/bin/bash
#
# Builds the SafeCrypt engine and stages what it needs beside it.
#
# The staging is not optional on macOS: aws-lc-rs's FIPS build produces a
# *dynamic* libcrypto and links it as @rpath/..., but emits no LC_RPATH of its
# own, so a freshly built binary exits with "Library not loaded" and no other
# explanation. .cargo/config.toml adds @loader_path to the rpath; this script
# puts the dylib there. Windows has the same arrangement with a redistributed
# aws-lc DLL.
#
set -euo pipefail
cd "$(dirname "$0")"

PROFILE=${PROFILE:-release}
case "$(uname -s)" in
    Darwin) FEATURES=nfs-mount ;;      # mounts through the system NFS client
    *)      FEATURES=dokan-mount ;;    # Windows, through Dokan
esac

echo "==> Building SafeCrypt (${PROFILE}, ${FEATURES})"
cargo build --"${PROFILE}" --features "${FEATURES}" --bin SafeCrypt

OUT="target/${PROFILE}"
if [ "$(uname -s)" = "Darwin" ]; then
    DYLIB=$(find "target/${PROFILE}/build" -name 'libaws_lc_fips*crypto.dylib' 2>/dev/null | head -1)
    if [ -n "${DYLIB}" ]; then
        cp "${DYLIB}" "${OUT}/"
        echo "==> Staged $(basename "${DYLIB}")"
    else
        echo "==> WARNING: no aws-lc FIPS dylib found; the binary will not start."
    fi
fi

echo "==> Built ${OUT}/SafeCrypt"
"${OUT}/SafeCrypt" doctor >/dev/null 2>&1 && echo "==> Smoke test passed (doctor ran)" \
    || echo "==> NOTE: doctor did not run cleanly; try ${OUT}/SafeCrypt doctor"
