# Vendored: agentgateway ExtMcp protocol

- `ext_mcp.proto`: copied unmodified from https://github.com/agentgateway/agentgateway, tag `v1.8.1` (commit `b22a72a024a29699b559ea8df2deb32c7bcb4ccf`), path `crates/protos/proto/ext_mcp.proto`.
- SHA-256: `4ba750cca44e9ba68de2ad04e6d507b67f44b1728f09840b78d9e32f3f563584`. A test checks it.
- Licence: Apache-2.0, copy in `LICENSE`. Upstream ships no NOTICE file.
- `ext_mcp_pb2.py` and `ext_mcp_pb2_grpc.py` are generated, not hand-written. Regenerate from the repository root with `grpcio-tools==1.86.1`:

```bash
python -m grpc_tools.protoc -I. --python_out=. --grpc_python_out=. fivedrisk/_vendor/agentgateway/ext_mcp.proto
```

A test regenerates them and compares the result with the committed files.
