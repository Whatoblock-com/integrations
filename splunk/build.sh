#!/bin/sh
# Builds dist/TA-whatoblock-<version>.tar.gz with the Splunk SDK for Python in bin/lib.
set -eu
cd "$(dirname "$0")"

version=$(sed -n 's/^version = //p' TA-whatoblock/default/app.conf | head -n 1)
rm -rf build
mkdir -p build dist
cp -R TA-whatoblock build/
cp ../LICENSE ../NOTICE build/TA-whatoblock/

# The SDK needs Python 3.13, the version Splunk runs the commands with, whatever Python runs pip.
"${PYTHON:-python3}" -m pip install --quiet --no-compile --no-deps \
    --only-binary=:all: --python-version 3.13 \
    --target build/TA-whatoblock/bin/lib -r requirements-lib.txt

# Only the SDK modules the commands use, listed in splunklib-keep.txt. The wheel metadata keeps its
# header without the optional extras (splunklib reads its own version from it). The SDK licence
# text stays in the dist-info folder.
lib=build/TA-whatoblock/bin/lib
for entry in "$lib"/splunklib/*; do
    grep -qxF "$(basename "$entry")" splunklib-keep.txt || rm -rf "$entry"
done
for info in "$lib"/splunk_sdk-*.dist-info; do
    sed -n '/^$/q;p' "$info/METADATA" |
        grep -v -E '^(Provides-Extra|Requires-Dist|Description-Content-Type):' > "$info/METADATA.header"
    mv "$info/METADATA.header" "$info/METADATA"
    rm -f "$info/RECORD" "$info/INSTALLER" "$info/REQUESTED"
done

# Splunkbase accepts no compiled Python, no hidden files and no local folder.
find build -name __pycache__ -type d -prune -exec rm -rf {} +
find build \( -name '*.pyc' -o -name '*.pyo' -o -name '.*' \) -exec rm -rf {} +
rm -rf build/TA-whatoblock/local build/TA-whatoblock/var build/TA-whatoblock/metadata/local.meta
find build -type d -exec chmod 755 {} +
find build -type f -exec chmod 644 {} +
COPYFILE_DISABLE=1 tar -C build --format ustar --owner 0 --group 0 \
    -czf "dist/TA-whatoblock-$version.tar.gz" TA-whatoblock
echo "dist/TA-whatoblock-$version.tar.gz"
