from collections.abc import Generator

from elasticsearch import Elasticsearch

from cyberhunter.core.config import get_settings


def get_elasticsearch_client() -> Generator[Elasticsearch, None, None]:
    settings = get_settings()
    client = Elasticsearch(settings.elasticsearch_url)
    try:
        yield client
    finally:
        client.close()
