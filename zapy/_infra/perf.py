"""Bounded async task queue (mirrors ``src/infra/perf/BoundedTaskQueue.ts``)."""

from __future__ import annotations

import asyncio
from collections import deque
from collections.abc import Awaitable, Callable


class BoundedTaskQueueFullError(Exception):
    """Raised when enqueuing beyond the queue capacity."""

    code = "BOUNDED_TASK_QUEUE_FULL"

    def __init__(self, message: str = "queue is full") -> None:
        super().__init__(message)


class BoundedTaskQueue:
    """Bounded async task queue (max waiting + max running)."""

    def __init__(self, max_queue_size: int = 256, max_concurrency: int = 1) -> None:
        if max_queue_size <= 0:
            raise ValueError("maxQueueSize must be > 0")
        if max_concurrency <= 0:
            raise ValueError("maxConcurrency must be > 0")
        self._max_queue_size = max_queue_size
        self._max_concurrency = max_concurrency
        self._queue: deque[
        tuple[Callable[[], Awaitable[object]], asyncio.Future[object]]
    ] = (
            deque()
        )
        self._running = 0

    def pending(self) -> int:
        """Queued (not yet running) task count."""
        return len(self._queue)

    def in_flight(self) -> int:
        """Currently running task count."""
        return self._running

    def enqueue(self, task: Callable[[], Awaitable[object]]) -> asyncio.Future[object]:
        """Schedule ``task``; raises ``BoundedTaskQueueFullError`` when full."""
        if self.pending() >= self._max_queue_size:
            future: asyncio.Future[object] = asyncio.get_running_loop().create_future()
            future.set_exception(BoundedTaskQueueFullError())
            return future
        loop = asyncio.get_running_loop()
        future = loop.create_future()
        self._queue.append((task, future))
        self._drain()
        return future

    def _drain(self) -> None:
        while self._running < self._max_concurrency and self._queue:
            task, future = self._queue.popleft()
            if future.done():
                continue
            self._running += 1
            asyncio.ensure_future(self._run(task, future))

    async def _run(
        self, task: Callable[[], Awaitable[object]], future: asyncio.Future[object]
    ) -> None:
        try:
            result = await task()
        except Exception as error:
            if not future.done():
                future.set_exception(error)
        else:
            if not future.done():
                future.set_result(result)
        finally:
            self._running -= 1
            self._drain()
