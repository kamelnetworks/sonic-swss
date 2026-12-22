#!/usr/bin/env bash
# Run in a SONiC builder with SWSS unit-test dependencies installed.
# Pass the buildimage-pinned sonic-sairedis checkout with its SAI submodule initialized.
set -euo pipefail

sairedis=$(realpath "${1:?Pass the path to the pinned sonic-sairedis checkout}")
test_dir=$(dirname "$(realpath "$0")")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"

cat > database_config.json <<'JSON'
{
    "INSTANCES": {
        "redis": {"hostname": "127.0.0.1", "port": 6379, "unix_socket_path": "/dev/null/redis.sock"}
    },
    "DATABASES": {
        "COUNTERS_DB": {"id": 2, "separator": ":", "instance": "redis"}
    },
    "VERSION": "1.0"
}
JSON

cd "$sairedis"
"${CXX:-g++}" -std=c++17 -O0 -pthread \
    -I. -Imeta -Ilib -Isyncd -Iunittest/syncd -ISAI/inc -ISAI/experimental -I/usr/include/sai \
    "$test_dir/buffer_pool_occupancy_ut.cpp" syncd/FlexCounter.cpp syncd/VidManager.cpp \
    meta/DummySaiInterface.cpp meta/SaiInterface.cpp unittest/syncd/MockableSaiInterface.cpp \
    -lsairedis -lsaimeta -lsaimetadata -lswsscommon -lhiredis -lgtest -o "$work/buffer_pool_occupancy_ut"
cd "$work"
./buffer_pool_occupancy_ut
