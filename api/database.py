import sqlite3, threading, os, tempfile
from pathlib import Path
from datetime import datetime, timedelta


def _resolve_db_path() -> Path:
    """
    Pilih lokasi DB yang writable.
    - Vercel serverless: /tmp satu-satunya folder writable
    - Local Windows/Linux: pakai folder project
    """
    # Deteksi Vercel / serverless environment
    is_vercel = bool(os.getenv("VERCEL") or os.getenv("VERCEL_ENV") or os.getenv("AWS_LAMBDA_FUNCTION_NAME"))

    if is_vercel:
        p = Path("/tmp/pegasus.db")
        p.parent.mkdir(parents=True, exist_ok=True)
        return p

    # Lokal: coba DB_PATH env
    env_path = os.getenv("DB_PATH")
    if env_path:
        p = Path(env_path)
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            test = p.parent / ".write_test"
            test.write_text("ok")
            test.unlink()
            return p
        except Exception:
            pass

    # Lokal fallback: folder project
    try:
        project_root = Path(__file__).resolve().parent.parent
        candidate = project_root / "pegasus.db"
        project_root.mkdir(parents=True, exist_ok=True)
        test = project_root / ".write_test"
        test.write_text("ok")
        test.unlink()
        return candidate
    except Exception:
        pass

    # Last resort: system temp
    return Path(tempfile.gettempdir()) / "pegasus.db"


DB_PATH = _resolve_db_path()
