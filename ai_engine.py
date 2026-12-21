
import uuid
import time
import threading

jobs = {}
jobs_lock = threading.Lock()


def create_job(user_id, image_file, video_file, quality="HD"):
    if not image_file or not video_file:
        raise ValueError("Reference image and video are required")

    if quality not in ["HD", "Ultra-realistic HD"]:
        raise ValueError("Unsupported quality")

    job_id = str(uuid.uuid4())

    job = {
        "job_id": job_id,
        "user_id": user_id,
        "image_file": image_file,
        "video_file": video_file,
        "quality": quality,
        "status": "queued",
        "created_at": time.time(),
        "result": None,
        "error": None
    }

    with jobs_lock:
        jobs[job_id] = job

    return job_id


def get_job(job_id, user_id):
    with jobs_lock:
        job = jobs.get(job_id)

        if not job or job["user_id"] != user_id:
            return None

        return dict(job)


def update_job(job_id, status, result=None, error=None):
    with jobs_lock:
        if job_id not in jobs:
            return False

        jobs[job_id]["status"] = status
        jobs[job_id]["result"] = result
        jobs[job_id]["error"] = error

        return True
