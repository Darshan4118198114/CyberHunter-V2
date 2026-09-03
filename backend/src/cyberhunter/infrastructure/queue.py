import json

from redis import Redis


class QueueBroker:
    def __init__(self, redis_client: Redis):
        self.redis = redis_client

    def enqueue_ingestion(self, ingestion_id: str) -> None:
        payload = {"type": "ingestion.process", "ingestion_id": ingestion_id}
        self.redis.lpush("cyberhunter:jobs", json.dumps(payload))

    def enqueue_search_index(self, case_id: str) -> None:
        payload = {"type": "search.index_case", "case_id": case_id}
        self.redis.lpush("cyberhunter:jobs", json.dumps(payload))
