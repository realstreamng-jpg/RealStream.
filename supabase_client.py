
import os
from functools import lru_cache
from supabase import create_client


@lru_cache(maxsize=1)
def get_supabase():
    url = os.getenv("SUPABASE_URL")
    key = os.getenv("SUPABASE_PUBLISHABLE_KEY")

    if not url or not key:
        raise RuntimeError(
            "Supabase environment variables are missing."
        )

    return create_client(url, key)


def test_connection():
    client = get_supabase()
    return client.table("packages").select("id").limit(1).execute()
