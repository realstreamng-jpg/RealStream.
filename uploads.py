
import os
import uuid
from pathlib import Path
from werkzeug.utils import secure_filename

UPLOAD_ROOT = Path(
    os.getenv("UPLOAD_FOLDER", "uploads")
).resolve()

ALLOWED_EXTENSIONS = {
    "image": {".jpg", ".jpeg", ".png", ".webp"},
    "video": {".mp4", ".mov", ".webm"}
}

MAX_BYTES = {
    "image": 10 * 1024 * 1024,
    "video": 100 * 1024 * 1024
}


def save_upload(upload, kind, user_id):
    if kind not in ALLOWED_EXTENSIONS:
        raise ValueError("Invalid upload type")

    if not upload or not upload.filename:
        raise ValueError("No file selected")

    filename = secure_filename(upload.filename)
    extension = Path(filename).suffix.lower()

    if extension not in ALLOWED_EXTENSIONS[kind]:
        raise ValueError("File type not allowed")

    data = upload.stream.read(MAX_BYTES[kind] + 1)

    if not data:
        raise ValueError("The uploaded file is empty")

    if len(data) > MAX_BYTES[kind]:
        raise ValueError("File is too large")

    user_folder = (UPLOAD_ROOT / str(int(user_id))).resolve()

    if UPLOAD_ROOT not in user_folder.parents:
        raise ValueError("Invalid storage location")

    user_folder.mkdir(parents=True, exist_ok=True)

    new_name = uuid.uuid4().hex + extension
    file_path = user_folder / new_name

    with file_path.open("xb") as file:
        file.write(data)

    return str(file_path.relative_to(UPLOAD_ROOT))
