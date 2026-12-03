"""Dedicated RQ worker entry point for Render and local Redis testing."""
import os
from redis import Redis
from rq import Queue, Worker


def main():
    redis_url = os.environ.get("REDIS_URL", "").strip()
    database_url = os.environ.get("DATABASE_URL", "").strip()
    if not redis_url or not database_url:
        raise SystemExit("Worker requires both REDIS_URL and DATABASE_URL (shared PostgreSQL).")
    redis = Redis.from_url(redis_url, socket_connect_timeout=5)
    redis.ping()
    queue = Queue("reconlens-scans", connection=redis)
    print("ReconLens worker listening on reconlens-scans", flush=True)
    Worker([queue], connection=redis).work(with_scheduler=True)


if __name__ == "__main__":
    main()
