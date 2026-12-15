"""Celery app. Redis is the transport; MariaDB stays authoritative for run status."""
from __future__ import annotations

import os

from celery import Celery

redis_url = os.environ.get("VAPT_REDIS_URL", "redis://localhost:6379/0")

celery_app = Celery("vapt_orchestrator", broker=redis_url, backend=redis_url)
celery_app.conf.update(
    task_acks_late=True,                 # redeliver if a worker dies mid-task
    worker_prefetch_multiplier=1,
    task_track_started=True,
    task_default_queue="runs",
    # A whole engagement runs inside ONE `runs.start` task via _drive_graph and can take
    # tens of minutes. With acks_late, Redis redelivers any task still unacked after its
    # visibility_timeout — and the DEFAULT is 3600s (1h), so a long run would be redelivered
    # to a second worker mid-flight (duplicate execution, lost in-flight super-step state).
    # Raise it well past the longest possible run so only a genuine worker death redelivers.
    # No task_time_limit is set on purpose: a hard limit would KILL legitimate long runs.
    broker_transport_options={
        "visibility_timeout": int(os.environ.get("VAPT_BROKER_VISIBILITY_TIMEOUT", "43200")),
    },
    # Transactional-outbox relay: drain undelivered intents into the queue regularly.
    # Run `celery -A vapt_orch.celery_app.celery_app beat` alongside the worker.
    beat_schedule={
        "drain-outbox": {
            "task": "outbox.drain",
            "schedule": float(os.environ.get("VAPT_OUTBOX_DRAIN_SECONDS", "5")),
        },
        # Fire due recurring schedules (BAR-29). Minute cadence is enough for interval
        # scheduling; the task itself decides what is due.
        "tick-schedules": {
            "task": "schedules.tick",
            "schedule": float(os.environ.get("VAPT_SCHEDULE_TICK_SECONDS", "60")),
        },
        # Sweep runs stuck in "running" with no recent events. Catches mid-operation
        # stalls; worker-restart orphans are handled immediately by the worker_ready
        # signal in watchdog.py.
        "recover-stale-runs": {
            "task": "runs.recover_stale",
            "schedule": float(os.environ.get("VAPT_STALE_RUN_SWEEP_SECONDS", "120")),
        },
    },
)

# Ensure task modules are imported for registration.
from . import tasks  # noqa: E402,F401
