"""
SENTINEL AI
AI Engine Performance Monitor

Purpose:
    Track execution time and memory usage of AI engine operations.
    Maintain privacy-safe performance records.
"""

import time
import logging
import tracemalloc
from functools import wraps
from datetime import datetime, timezone
from threading import Lock


logger = logging.getLogger(__name__)

_PERFORMANCE_HISTORY = []
_HISTORY_LOCK = Lock()
MAX_HISTORY = 1000


def start_monitoring():
    """Start memory monitoring if it is not already active."""
    if not tracemalloc.is_tracing():
        tracemalloc.start()


def stop_monitoring():
    """Stop memory monitoring safely."""
    if tracemalloc.is_tracing():
        tracemalloc.stop()


def get_memory_usage():
    """Return current and peak memory usage in MB."""
    if not tracemalloc.is_tracing():
        return {
            "current_memory_mb": 0.0,
            "peak_memory_mb": 0.0
        }

    current, peak = tracemalloc.get_traced_memory()

    return {
        "current_memory_mb": round(current / (1024 * 1024), 4),
        "peak_memory_mb": round(peak / (1024 * 1024), 4)
    }


def record_performance(
    operation,
    execution_time,
    status="success",
    memory_usage=None
):
    """Save a privacy-safe performance record."""

    if not isinstance(operation, str) or not operation.strip():
        raise ValueError("Operation name must be a non-empty string.")

    if isinstance(execution_time, bool) or not isinstance(
        execution_time, (int, float)
    ):
        raise ValueError("Execution time must be numeric.")

    if execution_time < 0:
        raise ValueError("Execution time cannot be negative.")

    if status not in ("success", "failed"):
        raise ValueError("Status must be success or failed.")

    record = {
        "operation": operation.strip(),
        "execution_time_seconds": round(float(execution_time), 6),
        "status": status,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "memory": memory_usage or {}
    }

    with _HISTORY_LOCK:
        _PERFORMANCE_HISTORY.append(record)

        if len(_PERFORMANCE_HISTORY) > MAX_HISTORY:
            del _PERFORMANCE_HISTORY[:-MAX_HISTORY]

    return record.copy()


def monitor_performance(operation):
    """Decorator to measure function execution time and memory."""

    if not isinstance(operation, str) or not operation.strip():
        raise ValueError("Operation name is required.")

    def decorator(function):

        @wraps(function)
        def wrapper(*args, **kwargs):

            start_monitoring()

            start_time = time.perf_counter()
            status = "success"

            try:
                return function(*args, **kwargs)

            except Exception:
                status = "failed"
                raise

            finally:
                execution_time = time.perf_counter() - start_time
                memory = get_memory_usage()

                record_performance(
                    operation=operation,
                    execution_time=execution_time,
                    status=status,
                    memory_usage=memory
                )

        return wrapper

    return decorator


def get_performance_history():
    """Return a safe copy of performance history."""

    with _HISTORY_LOCK:
        return [record.copy() for record in _PERFORMANCE_HISTORY]


def get_performance_summary():
    """Generate overall performance statistics."""

    history = get_performance_history()

    if not history:
        return {
            "total_operations": 0,
            "successful_operations": 0,
            "failed_operations": 0,
            "average_execution_time": 0.0,
            "maximum_execution_time": 0.0
        }

    times = [
        item["execution_time_seconds"]
        for item in history
    ]

    return {
        "total_operations": len(history),
        "successful_operations": sum(
            item["status"] == "success" for item in history
        ),
        "failed_operations": sum(
            item["status"] == "failed" for item in history
        ),
        "average_execution_time": round(sum(times) / len(times), 6),
        "maximum_execution_time": round(max(times), 6)
    }


def clear_performance_history():
    """Clear stored performance records."""

    with _HISTORY_LOCK:
        _PERFORMANCE_HISTORY.clear()

    return True