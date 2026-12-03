# SPIFFE Workload API protobuf source

`workloadapi.proto` is the upstream SPIFFE Workload API service definition, retrieved from:

- https://github.com/spiffe/spiffe/blob/main/standards/workloadapi.proto
- Raw source: https://raw.githubusercontent.com/spiffe/spiffe/main/standards/workloadapi.proto

Retrieved on 2026-12-01. SHA-256:

`b08b79de4cfd560e88f903f548260d6f0c88dfb639b68ae674f3a9c2452951e3`

The upstream repository's Apache License 2.0 is reproduced in this directory as `LICENSE`. ADAE-generated Python and gRPC bindings are derived from this standard service definition; ADAE does not define a proprietary Workload API protocol.

Regenerate in the development environment with:

```bash
python -m grpc_tools.protoc \
  -I proto/spiffe \
  --python_out=src/ada_ledger/_spiffe_proto \
  --grpc_python_out=src/ada_ledger/_spiffe_proto \
  proto/spiffe/workloadapi.proto
```

The generated gRPC module uses package-relative imports. The generated files retain a `# ruff: noqa` header because they are compiler output.
