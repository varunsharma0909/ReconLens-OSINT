"""Authenticated per-user RQ job polling. No raw inputs or tracebacks are exposed."""
from flask import Blueprint, current_app, jsonify

from security import current_user
from .common import ApiError

bp = Blueprint("job_api", __name__, url_prefix="/api")


@bp.get("/jobs/<job_id>")
def job_status(job_id: str):
    if not current_app.config.get("ASYNC_SCANS_ENABLED"):
        raise ApiError(404, "not_found", "Job not found.")
    if len(job_id) > 72 or not job_id:
        raise ApiError(404, "not_found", "Job not found.")
    from rq.job import Job
    from rq.exceptions import NoSuchJobError
    from redis import Redis
    try:
        job = Job.fetch(job_id, connection=Redis.from_url(current_app.config["REDIS_URL"]))
    except NoSuchJobError:
        raise ApiError(404, "not_found", "Job not found or expired.")
    except Exception:
        current_app.logger.exception("Unable to query scan job")
        raise ApiError(503, "queue_unavailable", "Job status service is unavailable.")
    user = current_user()
    if not user or job.meta.get("owner_id") != user["id"]:
        raise ApiError(404, "not_found", "Job not found.")
    state = job.get_status(refresh=True)
    status = getattr(state, "value", str(state))
    response = {"ok": True, "job": {"id": job.id, "status": status}}
    if status == "finished":
        result = job.return_value(refresh=True)
        if isinstance(result, dict) and isinstance(result.get("scan_id"), int):
            from database.db import get_scan
            from security import require_scan_access
            scan = get_scan(result["scan_id"])
            if scan is not None:
                require_scan_access(scan)
                response["job"]["scan_id"] = scan["id"]
                response["job"]["result_url"] = f"/api/scans/{scan['id']}"
    elif status in ("failed", "stopped", "canceled"):
        response["job"]["message"] = "The scan could not be completed. Please retry later."
    return jsonify(response)
