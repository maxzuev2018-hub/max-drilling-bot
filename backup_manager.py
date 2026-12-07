"""Daily verified SQLite snapshots and encrypted MAX delivery."""

import fcntl
import logging
import os
import sqlite3
import tempfile
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import urlparse
from zoneinfo import ZoneInfo

import requests

DATA_DIR = Path(os.environ.get("DATA_DIR", "/app/data"))
DB_FILE = DATA_DIR / "orders_history.sqlite3"
BACKUP_DIR = DATA_DIR / "daily_backups"
BACKUP_HOUR = 3  # Moscow time
RETENTION_DAYS = 14
DELIVERY_INTERVAL_SECONDS = 300
BACKUP_PASSWORD_ENV = "BACKUP_ZIP_PASSWORD"
BACKUP_PASSWORD_MIN_LENGTH = 16
MOSCOW_TZ = ZoneInfo("Europe/Moscow")

# MAX API calls use the bot's existing session with its configured CA bundle.
# The signed file-upload URL uses a separate requests session and system CAs.
_api_session = None
_api_url = None
_api_headers = None
_admin_user_id = None
_upload_session = requests.Session()
_upload_session.verify = True  # Use system CAs for the signed fu.oneme.ru upload URL.

_worker_lock_file = None
_start_lock = threading.Lock()
_delivery_lock = threading.Lock()


def configure_backup_delivery(api_session, api_url, headers, admin_user_id):
    """Inject the existing MAX API session after the main app has initialized."""
    global _api_session, _api_url, _api_headers, _admin_user_id
    _api_session = api_session
    _api_url = str(api_url).rstrip("/")
    _api_headers = dict(headers or {})
    _admin_user_id = str(admin_user_id).strip() if admin_user_id else None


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


def _sent_marker_path(backup_path):
    return backup_path.with_name(backup_path.name + ".sent")


def cleanup_old_backups():
    """Keep the newest 14 delivered snapshots; never remove a pending snapshot."""
    if not BACKUP_DIR.is_dir():
        return

    delivered = sorted(
        (
            path for path in BACKUP_DIR.glob("orders_history_daily_????????.sqlite3")
            if _sent_marker_path(path).is_file()
        ),
        key=lambda path: path.name,
        reverse=True,
    )

    for old_path in delivered[RETENTION_DAYS:]:
        marker = _sent_marker_path(old_path)
        try:
            old_path.unlink(missing_ok=True)
            marker.unlink(missing_ok=True)
            logging.info("Удалена старая доставленная резервная копия: %s", old_path.name)
        except OSError:
            logging.exception(
                "Не удалось удалить старую доставленную резервную копию: %s",
                old_path.name,
            )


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

        cleanup_old_backups()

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


def _get_backup_password():
    password = os.environ.get(BACKUP_PASSWORD_ENV, "")
    if len(password) < BACKUP_PASSWORD_MIN_LENGTH:
        return None
    return password


def _create_and_verify_encrypted_archive(backup_path, archive_path, password):
    """Create a single-file AES-256 ZIP and verify it by reading with pyzipper."""
    try:
        import pyzipper
    except ImportError as exc:
        raise RuntimeError(
            "Не установлена зависимость pyzipper; отправка резервной копии заблокирована"
        ) from exc

    password_bytes = password.encode("utf-8")
    with pyzipper.AESZipFile(
        archive_path,
        "w",
        compression=pyzipper.ZIP_DEFLATED,
    ) as archive:
        archive.setpassword(password_bytes)
        archive.setencryption(pyzipper.WZ_AES, nbits=256)
        archive.write(backup_path, arcname=backup_path.name)

    os.chmod(archive_path, 0o600)

    with pyzipper.AESZipFile(archive_path, "r") as archive:
        archive.setpassword(password_bytes)
        names = archive.namelist()
        if names != [backup_path.name]:
            raise RuntimeError("В зашифрованном архиве неожиданный состав файлов")
        bad_file = archive.testzip()
        if bad_file is not None:
            raise RuntimeError(
                f"Проверка зашифрованного архива не пройдена: {bad_file}"
            )


def _get_max_upload_url():
    if _api_session is None or not _api_url or not _api_headers:
        raise RuntimeError("Не настроено подключение к API MAX для резервных копий")

    response = _api_session.post(
        f"{_api_url}/uploads",
        headers=_api_headers,
        params={"type": "file"},
        timeout=30,
    )
    response.raise_for_status()
    try:
        result = response.json()
    except ValueError as exc:
        raise RuntimeError("MAX вернул некорректный JSON при получении URL загрузки") from exc

    upload_url = result.get("url") if isinstance(result, dict) else None
    parsed_url = urlparse(upload_url or "")
    # The current MAX file-upload flow returns a signed HTTPS URL on fu.oneme.ru.
    # Reject unexpected hosts rather than sending the encrypted archive elsewhere.
    if parsed_url.scheme != "https" or parsed_url.hostname != "fu.oneme.ru":
        raise RuntimeError("MAX вернул неожиданный адрес хранилища для загрузки файла")
    return upload_url


def _upload_encrypted_archive(archive_path, upload_filename):
    upload_url = _get_max_upload_url()
    with archive_path.open("rb") as archive_file:
        response = _upload_session.post(
            upload_url,
            files={
                "data": (
                    upload_filename,
                    archive_file,
                    "application/zip",
                )
            },
            timeout=(20, 180),
        )
    response.raise_for_status()
    try:
        result = response.json()
    except ValueError as exc:
        raise RuntimeError("Хранилище MAX вернуло некорректный JSON после загрузки") from exc

    token = result.get("token") if isinstance(result, dict) else None
    if not isinstance(token, str) or not token.strip():
        raise RuntimeError("В ответе хранилища MAX отсутствует токен файла")
    return token.strip()


def _send_file_message(token, backup_path):
    if not _admin_user_id:
        raise RuntimeError("Не задан ADMIN_USER_ID; отправка резервной копии заблокирована")
    if _api_session is None or not _api_url or not _api_headers:
        raise RuntimeError("Не настроено подключение к API MAX для резервных копий")

    date_text = backup_path.stem.rsplit("_", 1)[-1]
    message_body = {
        "text": (
            f"Ежедневная резервная копия базы бота за {date_text}.\n"
            "Архив защищён AES-256. Для восстановления потребуется пароль архива."
        ),
        "attachments": [
            {"type": "file", "payload": {"token": token}}
        ],
    }

    # MAX may need time to process an uploaded attachment. Retry only the
    # explicit attachment.not.ready response; other errors are returned at once.
    time.sleep(3)  # Give MAX time to process the uploaded file before first send.
    retry_delays = (5, 10, 20, 30)
    for attempt in range(len(retry_delays) + 1):
        if attempt:
            time.sleep(retry_delays[attempt - 1])

        response = _api_session.post(
            f"{_api_url}/messages",
            headers=_api_headers,
            params={"user_id": _admin_user_id},
            json=message_body,
            timeout=30,
        )

        if response.status_code == 200:
            return response

        error_code = None
        try:
            error_data = response.json()
            if isinstance(error_data, dict):
                error_code = error_data.get("code")
        except ValueError:
            pass

        if error_code != "attachment.not.ready":
            response.raise_for_status()
            raise RuntimeError(
                f"MAX не подтвердил отправку файла (HTTP {response.status_code})"
            )

        if attempt == len(retry_delays):
            raise RuntimeError(
                "MAX не успел обработать вложение после повторных попыток"
            )

        logging.warning(
            "MAX ещё обрабатывает резервный архив; повтор отправки %s из %s",
            attempt + 1, len(retry_delays)
        )

    raise RuntimeError("Не удалось отправить резервную копию в MAX")


def _write_sent_marker(backup_path):
    marker_path = _sent_marker_path(backup_path)
    temp_marker = marker_path.with_name(marker_path.name + ".tmp")
    marker_data = (
        f"delivered_at={datetime.now(MOSCOW_TZ).isoformat()}\n"
    )
    try:
        with temp_marker.open("w", encoding="utf-8") as marker_file:
            marker_file.write(marker_data)
            marker_file.flush()
            os.fsync(marker_file.fileno())
        os.chmod(temp_marker, 0o600)
        os.replace(temp_marker, marker_path)
    finally:
        temp_marker.unlink(missing_ok=True)


def _deliver_one_backup(backup_path, password):
    marker_path = _sent_marker_path(backup_path)
    if marker_path.exists():
        return False

    archive_fd, archive_name = tempfile.mkstemp(
        prefix=".max-backup-",
        suffix=".zip",
        dir=BACKUP_DIR,
    )
    os.close(archive_fd)
    archive_path = Path(archive_name)

    try:
        _create_and_verify_encrypted_archive(
            backup_path, archive_path, password
        )
        upload_filename = f"{backup_path.stem}.zip"
        token = _upload_encrypted_archive(archive_path, upload_filename)
        _send_file_message(token, backup_path)
        _write_sent_marker(backup_path)
        logging.info(
            "Зашифрованная резервная копия за %s успешно отправлена администратору MAX",
            backup_path.stem.rsplit("_", 1)[-1],
        )
        return True
    finally:
        # The ZIP can be rebuilt from the retained SQLite snapshot on the next
        # five-minute retry. Never remove the source snapshot before .sent exists.
        archive_path.unlink(missing_ok=True)


def deliver_pending_backups():
    """Send pending snapshots oldest first; leave every failed item for retry."""
    with _delivery_lock:
        if not BACKUP_DIR.is_dir():
            return

        password = _get_backup_password()
        if password is None:
            logging.error(
                "%s не задан или короче %s символов; отправка резервных копий в MAX "
                "заблокирована. Открытая база в сеть не отправляется.",
                BACKUP_PASSWORD_ENV,
                BACKUP_PASSWORD_MIN_LENGTH,
            )
            return

        if not _admin_user_id:
            logging.error(
                "Не задан ADMIN_USER_ID; отправка резервных копий в MAX заблокирована"
            )
            return

        pending = sorted(
            (
                path for path in BACKUP_DIR.glob("orders_history_daily_????????.sqlite3")
                if not _sent_marker_path(path).is_file()
            ),
            key=lambda path: path.name,
        )

        for backup_path in pending:
            try:
                _deliver_one_backup(backup_path, password)
            except Exception:
                logging.exception(
                    "Не удалось доставить резервную копию %s; повтор через %s секунд",
                    backup_path.name,
                    DELIVERY_INTERVAL_SECONDS,
                )
                # Preserve queue order and avoid hammering MAX after a failure.
                break

        cleanup_old_backups()


def _backup_worker_loop():
    logging.info(
        "Запущен ежедневный работник резервного копирования SQLite: "
        "03:00 по Москве, хранение %s последних доставленных копий",
        RETENTION_DAYS
    )

    # Preserve the existing startup safety net: create today's snapshot on
    # startup when missing, then continue at 03:00 Moscow time. On failure,
    # retry after five minutes instead of waiting until the following day.
    while True:
        try:
            create_daily_backup(datetime.now(MOSCOW_TZ))
            now = datetime.now(MOSCOW_TZ)
            time.sleep(_seconds_until_next_backup(now))
        except Exception:
            logging.exception(
                "Ошибка резервного копирования SQLite; повтор через 5 минут"
            )
            time.sleep(300)


def _delivery_worker_loop():
    logging.info(
        "Запущен работник доставки резервных копий MAX; проверка каждые %s секунд",
        DELIVERY_INTERVAL_SECONDS,
    )
    while True:
        try:
            deliver_pending_backups()
        except Exception:
            logging.exception("Ошибка цикла доставки резервных копий в MAX")
        time.sleep(DELIVERY_INTERVAL_SECONDS)


def start_backup_worker():
    """Start daily snapshot and five-minute delivery workers in one process."""
    global _worker_lock_file

    if _worker_lock_file is not None:
        return

    with _start_lock:
        if _worker_lock_file is not None:
            return

        DATA_DIR.mkdir(parents=True, exist_ok=True)
        BACKUP_DIR.mkdir(parents=True, exist_ok=True)
        lock_path = DATA_DIR / "sqlite_backup_worker.lock"
        lock_file = open(lock_path, "a", encoding="ascii")
        try:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            lock_file.close()
            logging.info(
                "Работники резервного копирования уже запущены в другом процессе"
            )
            return

        _worker_lock_file = lock_file

        backup_thread = threading.Thread(
            target=_backup_worker_loop,
            name="sqlite-daily-backup",
            daemon=True,
        )
        delivery_thread = threading.Thread(
            target=_delivery_worker_loop,
            name="max-backup-delivery",
            daemon=True,
        )
        backup_thread.start()
        delivery_thread.start()
        logging.info(
            "Потоки ежедневной копии SQLite и доставки резервных копий MAX запущены"
        )
