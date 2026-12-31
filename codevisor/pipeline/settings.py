"""Settings shared by the Flask server and independent RQ workers."""

import os

UPLOAD_FOLDER = "uploads/user_upload"
REDIS_URL = os.getenv("REDIS_URL", "redis://localhost")


def storage_limit(name, default):
    value = int(os.getenv(name, str(default)))
    if value <= 0:
        raise ValueError(f"{name} must be a positive number of bytes")
    return value


STORAGE_OWNER_LIMIT_BYTES = storage_limit("STORAGE_OWNER_LIMIT_BYTES", 1024**3)
STORAGE_TOTAL_LIMIT_BYTES = storage_limit("STORAGE_TOTAL_LIMIT_BYTES", 8 * 1024**3)

# One owner for every browser. A session gets this ID only while CODEVISOR_SHARED_OWNER is 1.
SHARED_OWNER = "shared"

CLASS_颜色 = "#CE93D8"
FUNCTION_颜色 = "#9FA8DA"
FILE_颜色 = "#FFCC80"
