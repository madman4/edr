#!/bin/sh
# Versioned source and artifacts; release check prevents stale names/constants.
set -eu
cd "$(dirname "$0")"

cp ../rules/services.yaml ./services.yaml
release_info=$(python3 ../tools/release_collectors.py check --build-info)
tag=${release_info%% *}
source=${release_info#* }
outdir="../releases/${tag}"
mkdir -p "$outdir"
LDFLAGS="-s -w"

if [ "$(go env GOOS)" = darwin ]; then
    arch=$(go env GOARCH)
    echo "darwin $arch ($tag) ..."
    CGO_ENABLED=1 go build -ldflags="-linkmode=external" -o "${outdir}/collect-darwin-${arch}_${tag}" "$source"
fi

echo "linux amd64 ($tag) ..."
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="$LDFLAGS" -o "${outdir}/collect-linux-amd64_${tag}" "$source"
echo "linux arm64 ($tag) ..."
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="$LDFLAGS" -o "${outdir}/collect-linux-arm64_${tag}" "$source"
echo "windows amd64 ($tag) ..."
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="$LDFLAGS" -o "${outdir}/collect-windows-amd64_${tag}.exe" "$source"
echo "windows 386 ($tag) ..."
CGO_ENABLED=0 GOOS=windows GOARCH=386 go build -ldflags="$LDFLAGS" -o "${outdir}/collect-windows-386_${tag}.exe" "$source"

if [ "${BUILD_WINDOWS2003_LEGACY:-0}" = "1" ]; then
    ./build_windows2003_legacy.sh
fi

python3 ../tools/release_collectors.py seal >/dev/null
echo "Built $tag -> $outdir"
ls -lh "${outdir}/collect-linux-amd64_${tag}" "${outdir}/collect-linux-arm64_${tag}" "${outdir}/collect-windows-amd64_${tag}.exe" "${outdir}/collect-windows-386_${tag}.exe"
