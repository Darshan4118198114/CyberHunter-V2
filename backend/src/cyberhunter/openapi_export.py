import json
import sys
from pathlib import Path

from cyberhunter.main import app


def export_openapi(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(app.openapi(), indent=2, sort_keys=True), encoding="utf-8")


def main() -> None:
    output = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("docs/openapi.json")
    export_openapi(output)


if __name__ == "__main__":
    main()
