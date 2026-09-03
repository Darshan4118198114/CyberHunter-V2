import json
import logging
import time
from uuid import UUID

from redis import Redis
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import TimeoutError as RedisTimeoutError

from cyberhunter.core.config import get_settings
from cyberhunter.core.logging import configure_logging
from cyberhunter.infrastructure.database import SessionLocal
from cyberhunter.infrastructure.elasticsearch import get_elasticsearch_client
from cyberhunter.services.ingestion_service import process_ingestion_task
from cyberhunter.services.search_service import SearchService


def main() -> None:
    settings = get_settings()
    configure_logging(settings.log_level)
    logger = logging.getLogger("cyberhunter.worker")
    redis_client = Redis.from_url(str(settings.redis_url), decode_responses=True, socket_timeout=10)
    logger.info("worker_started")
    while True:
        try:
            job = redis_client.brpop("cyberhunter:jobs", timeout=5)
        except (RedisTimeoutError, TimeoutError):
            continue
        except RedisConnectionError:
            logger.warning("redis_connection_lost_retrying")
            time.sleep(2)
            continue
        except Exception:
            logger.exception("worker_redis_poll_error")
            time.sleep(1)
            continue

        if not job:
            continue
        _, payload_text = job
        try:
            payload = json.loads(payload_text)
            _process_job(payload)
            logger.info("job_completed", extra={"job_type": payload.get("type")})
        except Exception:
            logger.exception("job_failed", extra={"payload": payload_text})
            time.sleep(1)



def _process_job(payload: dict) -> None:
    if payload.get("type") == "ingestion.process":
        process_ingestion_task(UUID(payload["ingestion_id"]))
        return
    if payload.get("type") != "search.index_case":
        return
    with SessionLocal() as db:
        client_generator = get_elasticsearch_client()
        client = next(client_generator)
        try:
            SearchService(db, client).index_case(UUID(payload["case_id"]))
        finally:
            client_generator.close()


if __name__ == "__main__":
    main()
