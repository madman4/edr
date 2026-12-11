#!/bin/sh
# Build Windows Server 2003 artifacts with the last supported Go toolchain.
set -eu
cd "$(dirname "$0")"

release_info=$(python3 ../tools/release_collectors.py check --build-info)
tag=${release_info%% *}
source=${release_info#* }
outdir="../releases/${tag}"
mkdir -p "$outdir"
workdir=.legacy-windows2003-build
legacy_source="$workdir/collect_windows2003.go"
trap 'rm -rf "$workdir"' EXIT HUP INT TERM
mkdir -p "$workdir"

python3 ../tools/generate_windows2003_legacy.py --source "$source" --rules ../rules/services.yaml --output "$legacy_source"

for arch in 386 amd64; do
    echo "windows server 2003 $arch ($tag) ..."
    docker run --rm --platform linux/amd64 -v "$(pwd):/work" -w /work golang:1.10.8 \
        /bin/sh -c "GO111MODULE=off CGO_ENABLED=0 GOOS=windows GOARCH=$arch go build -ldflags='-s -w' -o collect-windows2003-$arch'_'$tag.exe $legacy_source"
    mv "collect-windows2003-${arch}_${tag}.exe" "${outdir}/"
done

ls -lh "${outdir}/collect-windows2003-386_${tag}.exe" "${outdir}/collect-windows2003-amd64_${tag}.exe"
