"""Daily, verified SQLite snapshots for the MAX drilling bot."""

import fcntl
import logging
import os
import sqlite3
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

DATA_DIR = Path(os.environ.get("DATA_DIR", "/app/data"))
DB_FILE = DATA_DIR / "orders_history.sqlite3"
BACKUP_DIR = DATA_DIR / "daily_backups"
BACKUP_HOUR = 3  # Moscow time
RETENTION_DAYS = 14
MOSCOW_TZ = ZoneInfo("Europe/Moscow")

_worker_lock_file = None
_start_lock = threading.Lock()


def _check_database(connection):
    integrity = connection.execute("PRAGMA integrity_check").fetchone()[0]
    if integrity != "ok":
        raise RuntimeError(f"SQLite integrity_check вернул: {integrity}")

    tables = {
        row[0]
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()
    }
    required = {"customer_requests", "order_history"}
    missing = required - tables
    if missing:
        raise RuntimeError(
            "В резервной копии отсутствуют таблицы: " + ", ".join(sorted(missing))
        )

    requests_count = connection.execute(
        "SELECT COUNT(*) FROM customer_requests"
    ).fetchone()[0]
    history_count = connection.execute(
        "SELECT COUNT(*) FROM order_history"
    ).fetchone()[0]
    return requests_count, history_count


def create_daily_backup(now=None):
    """Create one consistent, standalone and verified snapshot for the date."""
    if now is None:
        now = datetime.now(MOSCOW_TZ)
    date_tag = now.strftime("%Y%m%d")

    if not DB_FILE.is_file():
        raise FileNotFoundError(f"Основная база не найдена: {DB_FILE}")

    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    final_path = BACKUP_DIR / f"orders_history_daily_{date_tag}.sqlite3"
    temp_path = BACKUP_DIR / f".{final_path.name}.tmp"

    if final_path.exists():
        check_conn = sqlite3.connect(
            f"file:{final_path}?mode=ro", uri=True, timeout=30
        )
        try:
            counts = _check_database(check_conn)
        finally:
            check_conn.close()
        logging.info(
            "Ежедневная копия SQLite за %s уже существует и проверена "
            "(заявок %s, история %s)",
            date_tag, counts[0], counts[1]
        )
        return final_path

    temp_path.unlink(missing_ok=True)
    source = None
    destination = None
    try:
        source_uri = f"file:{DB_FILE}?mode=ro"
        source = sqlite3.connect(source_uri, uri=True, timeout=30)
        destination = sqlite3.connect(str(temp_path), timeout=30)

        # SQLite Online Backup API takes a consistent snapshot while writes continue.
        source.backup(destination, pages=256, sleep=0.1)

        # Convert the snapshot to DELETE journaling so one .sqlite3 file is portable.
        journal_mode = destination.execute(
            "PRAGMA journal_mode=DELETE"
        ).fetchone()[0]
        if str(journal_mode).lower() != "delete":
            raise RuntimeError(
                "Не удалось перевести резервную копию в DELETE journal mode: "
                f"{journal_mode}"
            )

        destination.commit()
        requests_count, history_count = _check_database(destination)
        destination.close()
        destination = None
        source.close()
        source = None

        # Flush the completed file before the atomic rename.
        with temp_path.open("rb") as backup_file:
            os.fsync(backup_file.fileno())
        os.chmod(temp_path, 0o600)
        os.replace(temp_path, final_path)

        # Keep only our own last 14 daily snapshots. Manual backups are untouched.
        backups = sorted(
            BACKUP_DIR.glob("orders_history_daily_????????.sqlite3"),
            key=lambda path: path.name,
            reverse=True
        )
        for old_path in backups[RETENTION_DAYS:]:
            old_path.unlink()

        logging.info(
            "Ежедневная резервная копия SQLite создана и проверена: %s; "
            "заявок %s; история %s; размер %s байт; journal_mode=DELETE",
            final_path, requests_count, history_count, final_path.stat().st_size
        )
        return final_path

    except Exception:
        logging.exception("Не удалось создать ежедневную резервную копию SQLite")
        raise
    finally:
        if destination is not None:
            destination.close()
        if source is not None:
            source.close()
        temp_path.unlink(missing_ok=True)


def _seconds_until_next_backup(now):
    next_run = now.replace(hour=BACKUP_HOUR, minute=0, second=0, microsecond=0)
    if next_run <= now:
        next_run += timedelta(days=1)
    return max(1, (next_run - now).total_seconds())


def _backup_worker_loop():
    logging.info(
        "Запущен ежедневный работник резервного копирования SQLite: "
        "03:00 по Москве, хранение %s ежедневных копий",
        RETENTION_DAYS
    )
    while True:
        try:
            now = datetime.now(MOSCOW_TZ)
            create_daily_backup(now)
            now = datetime.now(MOSCOW_TZ)
            time.sleep(_seconds_until_next_backup(now))
        except Exception:
            logging.exception(
                "Ошибка ежедневного резервного копирования; повтор через 5 минут"
            )
            time.sleep(300)


def start_backup_worker():
    """Start at most one backup thread across Gunicorn workers."""
    global _worker_lock_file

    if _worker_lock_file is not None:
        return

    with _start_lock:
        if _worker_lock_file is not None:
            return

        DATA_DIR.mkdir(parents=True, exist_ok=True)
        lock_path = DATA_DIR / "sqlite_backup_worker.lock"
        lock_file = open(lock_path, "a", encoding="ascii")
        try:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            lock_file.close()
            logging.info(
                "Работник резервного копирования уже запущен в другом процессе"
            )
            return

        _worker_lock_file = lock_file
        thread = threading.Thread(
            target=_backup_worker_loop,
            name="sqlite-daily-backup",
            daemon=True
        )
        thread.start()
        logging.info("Поток ежедневного резервного копирования SQLite запущен")
