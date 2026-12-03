"""Phase 3 Redis/RQ integration. Only explicitly enabled production installs enqueue jobs."""
from __future__ import annotations

from flask import current_app


def queue_client():
    from redis import Redis
    from rq import Queue
    url = current_app.config.get("REDIS_URL")
    if not url:
        raise RuntimeError("REDIS_URL is required for background scans")
    return Queue("reconlens-scans", connection=Redis.from_url(url),
                 default_timeout=current_app.config.get("SCAN_JOB_TIMEOUT", 180))


def enqueue_scan(scan_type: str, target: str, mode: str,
                 authorization: str | None, owner_id: int):
    from rq import Retry
    queue = queue_client()
    # Never include raw target (including private email addresses) in job description.
    return queue.enqueue(
        "jobs.run_scan_job", scan_type, target, mode, authorization, owner_id,
        description=f"ReconLens {scan_type} {mode} scan",
        meta={"owner_id": owner_id, "scan_type": scan_type, "mode": mode},
        job_timeout=current_app.config.get("SCAN_JOB_TIMEOUT", 180),
        result_ttl=current_app.config.get("SCAN_JOB_TTL", 3600),
        failure_ttl=current_app.config.get("SCAN_JOB_TTL", 3600),
        retry=Retry(max=2, interval=[30, 120]),
    )


def run_scan_job(scan_type: str, target: str, mode: str,
                 authorization: str | None, owner_id: int):
    """Execute a previously validated request and persist its findings once."""
    from rq import get_current_job
    from app import create_app
    from database.db import get_db, get_scan, save_scan
    from services.scan_service import run_scan

    job = get_current_job()
    if job is None:
        raise RuntimeError("run_scan_job must run within RQ")
    app = create_app()
    with app.app_context():
        # Retries must never save the same scan twice.
        existing = get_db().execute(
            "SELECT id FROM scans WHERE job_id = ?", (job.id,)
        ).fetchone()
        if existing:
            return {"scan_id": existing["id"]}
        config = {k: app.config.get(k) for k in
                  ("USER_AGENT", "HTTP_TIMEOUT", "CRTSH_TIMEOUT", "DNS_TIMEOUT",
                   "VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY", "ABUSE_CH_AUTH_KEY")}
        result = run_scan(scan_type, target, mode, config, authorization)
        scan_id = save_scan(result, owner_id=owner_id, job_id=job.id)
        db = get_db()
        from datetime import datetime, timezone
        db.execute(
            "INSERT INTO audit_events(actor_id,action,resource,created_at,remote_ip) "
            "VALUES(?,?,?,?,?)",
            (owner_id, "scan_created", f"scan:{scan_id}",
             datetime.now(timezone.utc).isoformat(), None),
        )
        db.commit()
        app.logger.info("Background scan completed: job=%s id=%s", job.id, scan_id)
        return {"scan_id": scan_id}
