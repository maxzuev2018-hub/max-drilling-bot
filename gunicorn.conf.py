def post_worker_init(worker):
    """Start the single SQLite backup scheduler after the WSGI worker is ready."""
    from backup_manager import start_backup_worker

    start_backup_worker()
