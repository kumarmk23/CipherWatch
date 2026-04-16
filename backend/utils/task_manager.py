import threading
import logging

logger = logging.getLogger(__name__)

class TaskManager:
    def __init__(self):
        self._active_tasks = set()
        self._cancelled_tasks = set()
        self._lock = threading.Lock()

    def start_task(self, task_id):
        with self._lock:
            self._active_tasks.add(task_id)
            self._cancelled_tasks.discard(task_id) # Ensure it's not cancelled from a previous run
            logger.info(f"Task {task_id} started.")

    def cancel_task(self, task_id):
        with self._lock:
            if task_id in self._active_tasks:
                self._cancelled_tasks.add(task_id)
                logger.info(f"Task {task_id} signaled for cancellation.")
                return True
            return False

    def is_cancelled(self, task_id):
        with self._lock:
            return task_id in self._cancelled_tasks

    def finish_task(self, task_id):
        with self._lock:
            self._active_tasks.discard(task_id)
            self._cancelled_tasks.discard(task_id)
            logger.info(f"Task {task_id} finished.")

# Global singleton instance
task_manager = TaskManager()
