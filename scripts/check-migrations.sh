#!/usr/bin/env bash
# v0.2.0. Appending a registration and its implementation leaves the
# released portion unchanged. Refresh the boundary and hashes at release.
set -euo pipefail

sha256sum --check <<'SUMS'
cd4057a2493848ee544a4c63a5ffaa5cac651a5cdd612cb56863cccffd3157eb  crates/miggidns-cp/src/db/migration/m20261120_234825_baseline.sql
844deadbe0f1180a8078f65cdcd2c8aa5ebef4d4e9a4a5e75e9c4bca98af2e1f  crates/miggidns-e2e/schema/baseline.sql
SUMS

# Include the name mapping, registration order and migration bodies.
released() {
    awk '
        /^const RENAMED:/, /Box::new\(M20261213ZoneMultiProvider\)/ { print }
        /^const BASELINE_TABLES:/ { bodies = 1 }
        bodies { print }
        /^impl MigrationTrait for M20261213ZoneMultiProvider / { last = 1 }
        last && /^}$/ { exit }
    '
}

expected=6111ab2aec684e0f4d1709c29a82cbf67d3b39395c448e61bd0171a05fa4b11d
actual=$(released < crates/miggidns-cp/src/db/migration.rs | sha256sum)
if [[ ${actual%% *} != "$expected" ]]; then
    echo "Released migrations differ from v0.2.0. Append new migrations after M20261213ZoneMultiProvider." >&2
    exit 1
fi
