import os

from celery import Celery

REDIS_URL = os.environ.get("REDIS_URL", "redis://localhost:6379/0")

app = Celery(
    "ucam-worker",
    broker=REDIS_URL,
    backend=REDIS_URL,
    include=["app.tasks"],  # register tasks even when started via -A app.celery_app
)
app.conf.update(
    task_acks_late=True,               # re-deliver a /24 task if the worker dies mid-scan
    worker_prefetch_multiplier=1,      # never hold more than one /24 in flight
    # SOFT limit first: the task gets a catchable exception ~10 min before
    # the hard kill, so it can save telemetry, keep discovered hosts and let
    # the /24 chain continue. The hard kill alone used to strand the task in
    # 'running' with the job frozen.
    task_soft_time_limit=int(4 * 3600 * 0.75),
    task_time_limit=4 * 3600,
    # A /24 scan with -sV runs far past Redis' 1-hour default visibility
    # timeout; the broker then re-queues the still-running task and every
    # restart resurrects the same zombie, jamming the single worker slot.
    # Keep invisibility longer than task_time_limit so that never happens.
    broker_transport_options={"visibility_timeout": 5 * 3600},
    result_expires=3600,
    broker_connection_retry_on_startup=True,
)
