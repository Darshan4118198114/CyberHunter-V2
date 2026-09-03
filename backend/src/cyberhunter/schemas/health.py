from pydantic import BaseModel


class HealthResponse(BaseModel):
    status: str
    service: str
    checks: dict[str, str] = {}
