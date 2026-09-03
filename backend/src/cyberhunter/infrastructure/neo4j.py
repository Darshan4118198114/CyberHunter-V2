from collections.abc import Generator

from neo4j import Driver, GraphDatabase

from cyberhunter.core.config import get_settings


def get_neo4j_driver() -> Generator[Driver | None, None, None]:
    settings = get_settings()
    if settings.embedded_mode:
        yield None
        return
    driver = GraphDatabase.driver(
        settings.neo4j_uri,
        auth=(settings.neo4j_user, settings.neo4j_password),
    )
    try:
        yield driver
    finally:
        driver.close()
