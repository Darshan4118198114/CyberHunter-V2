from fastapi.testclient import TestClient


def test_every_endpoint_has_openapi_documentation(client: TestClient) -> None:
    schema = client.get("/openapi.json").json()
    for path_item in schema["paths"].values():
        for operation in path_item.values():
            assert operation["summary"]
            assert operation.get("description")
