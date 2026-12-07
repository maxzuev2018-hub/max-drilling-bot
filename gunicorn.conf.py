def post_worker_init(worker):
    """Start daily SQLite snapshots and the encrypted MAX delivery queue."""
    from backup_manager import configure_backup_delivery, start_backup_worker
    from main import API_URL, ADMIN_USER_ID, HEADERS, session

    configure_backup_delivery(
        api_session=session,
        api_url=API_URL,
        headers=HEADERS,
        admin_user_id=ADMIN_USER_ID,
    )
    start_backup_worker()
