#!/usr/bin/env sh
# Writes hubble.pb.go from hubble.proto. It needs protoc, and protoc-gen-go from google.golang.org/protobuf.
set -eu
cd "$(dirname "$0")"
${PROTOC:-protoc} --go_out=. --go_opt=paths=source_relative hubble.proto
