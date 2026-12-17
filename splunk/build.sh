#!/bin/sh
# Builds dist/TA-whatoblock-<version>.tar.gz with the Splunk SDK for Python in bin/lib.
set -eu
cd "$(dirname "$0")"

version=$(sed -n 's/^version = //p' TA-whatoblock/default/app.conf | head -n 1)
rm -rf build
mkdir -p build dist
cp -R TA-whatoblock build/
cp ../LICENSE ../NOTICE build/TA-whatoblock/

# The SDK needs Python 3.13, the version Splunk runs the command with, whatever Python runs pip.
"${PYTHON:-python3}" -m pip install --quiet --no-compile --no-deps \
    --only-binary=:all: --python-version 3.13 \
    --target build/TA-whatoblock/bin/lib -r requirements-lib.txt

find build -name __pycache__ -type d -prune -exec rm -rf {} +
COPYFILE_DISABLE=1 tar -C build -czf "dist/TA-whatoblock-$version.tar.gz" TA-whatoblock
echo "dist/TA-whatoblock-$version.tar.gz"
