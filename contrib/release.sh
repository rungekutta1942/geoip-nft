#!/bin/sh
# Builds the files of a release in dist/. Needs Go and debhelper.
#
# usage: contrib/release.sh <version>, for example 0.1.0 or 0.1.0-rc1
set -eu
cd "$(dirname "$0")/.."
version=$1

if ! grep -qF "version = \"$version\";" nix/package.nix; then
	echo "nix/package.nix has another version than $version" >&2
	exit 1
fi

# In a Debian version, "~" sorts before the release that it leads up to.
debversion=$(echo "$version" | sed 's/-/~/')
cat > debian/changelog <<EOF
geoip-nft ($debversion) unstable; urgency=medium

  * See https://github.com/rungekutta1942/geoip-nft/releases

 -- rungekutta1942 <79603449+rungekutta1942@users.noreply.github.com>  $(LC_ALL=C TZ=UTC date -R)
EOF

mkdir dist
for arch in amd64 arm64; do
	name=geoip-nft-linux-$arch
	CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath \
		-ldflags "-s -X main.version=$version" -o "dist/$name/geoip-nft" .
	cp -r README.md LICENSE example.toml contrib/systemd "dist/$name/"
	go run . defines -config example.toml > "dist/$name/geoip-nft-defines.nft"
	tar -C dist -czf "dist/$name.tar.gz" --owner=0 --group=0 "$name"

	dpkg-architecture -a "$arch" -c debian/rules clean binary
	# GitHub does not keep a "~" in the name of a file.
	if [ "$debversion" != "$version" ]; then
		mv "dist/geoip-nft_${debversion}_$arch.deb" "dist/geoip-nft_${version}_$arch.deb"
	fi
done
cd dist
sha256sum ./*.tar.gz ./*.deb | sed 's,\./,,' > SHA256SUMS
