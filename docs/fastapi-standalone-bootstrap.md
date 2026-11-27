# FastAPI standalone bootstrap

`REGISTRY_FASTAPI_STANDALONE=enabled` enables the fixed-project viewer and
optional review endpoints in the FastAPI bootstrap. Configure `REGISTRY_DATABASE_URL`,
`REGISTRY_TENANT_ID`, `REGISTRY_PROJECT_ID`, `REGISTRY_GUI_USER`,
`REGISTRY_GUI_PASSWORD_FILE`, and exact `REGISTRY_GUI_PUBLIC_HOST` on the server.
Set `REGISTRY_GUI_HTTPS_ENFORCED=enabled` only when HTTPS is actually enforced
end-to-end or at a trusted private edge. The Dockerfile starts Uvicorn with TLS
certificate and key mounted at `/run/secrets/registry_gui_tls_cert` and
`/run/secrets/registry_gui_tls_key`; these files are never baked into the image.
Operator review additionally requires a separate `REGISTRY_GUI_OPERATOR_USER` and
`REGISTRY_GUI_OPERATOR_PASSWORD_FILE`. Channel display names are an optional
server-owned JSON map in `REGISTRY_GUI_CHANNEL_NAMES`. Scope cannot be selected
by browser input. Anonymous viewer mode is not available in this bootstrap.

Build locally with `docker build -f deploy/Dockerfile.fastapi -t registry-fastapi .`.
Do not replace the existing API yet: production Compose integration, TLS
termination, identity mappings, migration and route parity must be verified in
the target environment first. The image is not a deployment by itself.
