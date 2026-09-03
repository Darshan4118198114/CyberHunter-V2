# API Documentation

The canonical OpenAPI schema is generated from the FastAPI application.

Generate the artifact:

```bash
python -m cyberhunter.openapi_export docs/openapi.json
```

Docker alternative:

```bash
docker compose exec api cyberhunter-export-openapi /tmp/openapi.json
docker compose cp api:/tmp/openapi.json docs/openapi.json
```

The generated artifact is written to `docs/openapi.json`.

Runtime documentation:

- Swagger UI: `http://localhost:8000/docs`
- ReDoc: `http://localhost:8000/redoc`
- Raw OpenAPI: `http://localhost:8000/openapi.json`
