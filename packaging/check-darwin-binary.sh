#!/bin/sh
set -eu
binary=$1
arch=$2
case "$arch" in
  amd64) macho=x86_64 ;;
  *) macho=$arch ;;
esac
go version -m "$binary" | grep -F 'CGO_ENABLED=1'
test "$(lipo -archs "$binary")" = "$macho"
if [ "$arch" = arm64 ]; then
  codesign --verify --verbose "$binary"
fi
