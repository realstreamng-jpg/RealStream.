
import os
import uuid
from datetime import datetime, timezone
from dataclasses import dataclass, asdict
from typing import Optional


SUPPORTED_QUALITIES = ["HD", "Ultra-realistic HD", "4K"]

SUPPORTED_MODES = ["live", "video"]

SUPPORTED_FORMATS = [
    "image/jpeg",
    "image/png",
    "image/webp"
]


@dataclass
class TransformationJob:
    job_id: str
    user_id: int
    mode: str
    quality: str
    reference_image: str
    status: str
    created_at: str


def validate_transformation(
    mode,
    quality,
    reference_image,
    consent
):
    if mode not in SUPPORTED_MODES:
        raise ValueError("Invalid transformation mode")

    if quality not in SUPPORTED_QUALITIES:
        raise ValueError("Unsupported quality setting")

    if not reference_image:
        raise ValueError("Reference image is required")

    if consent is not True:
        raise ValueError("User consent is required")

    return True


def create_transformation_job(
    user_id,
    mode,
    quality,
    reference_image,
    consent
):
    validate_transformation(
        mode,
        quality,
        reference_image,
        consent
    )

    job = TransformationJob(
        job_id=str(uuid.uuid4()),
        user_id=user_id,
        mode=mode,
        quality=quality,
        reference_image=reference_image,
        status="queued",
        created_at=datetime.now(
            timezone.utc
        ).isoformat()
    )

    return asdict(job)


def get_transformation_status(job):
    return {
        "job_id": job["job_id"],
        "status": job["status"],
        "quality": job["quality"],
        "mode": job["mode"]
    }


def provider_is_configured():
    return bool(
        os.getenv("AI_PROVIDER_API_KEY")
        and os.getenv("AI_PROVIDER_URL")
    )


def get_engine_status():
    return {
        "engine": "RealStream AI",
        "quality": "Ultra-realistic HD",
        "supported_modes": SUPPORTED_MODES,
        "provider_configured": provider_is_configured(),
        "status": (
            "ready_for_provider_connection"
            if provider_is_configured()
            else "awaiting_provider_connection"
        )
    }


if __name__ == "__main__":
    print(get_engine_status())
