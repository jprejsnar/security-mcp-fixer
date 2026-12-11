"""Run independent I/O together and return results in request order.

A single item stays on the caller thread. The pool exists only for the
call and is shut down before return. Workers that finish within the join
limit are not left behind. A worker still running after that limit is
logged and does not keep the caller waiting.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from contextvars import copy_context
from itertools import islice
from time import perf_counter

from gitlab_security_mcp.util import (
    _resource_counters,
    _resource_interval,
    exception_record,
    log_concurrency,
    log_unexpected,
)

_FANOUT_SIBLING_FAILURE = (
    "fan-out worker failed after another worker had already failed"
)
_FANOUT_WORKER_STILL_RUNNING = "fan-out worker was still running after the join limit"
_FANOUT_WORKER_JOIN_SECONDS = 30

MAX_WORKERS = 8


def map_ordered[Item, Result](
    function: Callable[[Item], Result],
    items: Iterable[Item],
    *,
    on_result: Callable[[int, Result], None] | None = None,
) -> list[Result]:
    """Apply function to each item and keep the input order.

    The caller owns shutdown of any client the function uses. An exception
    from function propagates after work that has not started is cancelled.
    Work that has started gets the join limit to finish. A worker still
    running after that is logged and is not waited on. A second worker that
    also fails is logged with its type, message, cause, and stack.
    on_result runs on the caller thread as each result arrives, before more
    work is submitted. Its index identifies the original input position.
    """
    remaining = iter(items)
    sequence = list(islice(remaining, MAX_WORKERS))
    if len(sequence) <= 1:
        single_results = []
        for index, item in enumerate(sequence):
            result = function(item)
            if on_result is not None:
                on_result(index, result)
            single_results.append(result)
        return single_results
    workers = min(MAX_WORKERS, len(sequence))
    before = _resource_counters()
    started = perf_counter()
    failure = None
    submitted = len(sequence)
    pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="security-io")
    pending: dict[Future[Result], int] = {}
    results: dict[int, Result] = {}
    try:
        for index, item in enumerate(sequence):
            pending[pool.submit(copy_context().run, function, item)] = index
        while pending:
            completed, _ = wait(pending, return_when=FIRST_COMPLETED)
            for future in completed:
                index = pending.pop(future)
                results[index] = future.result()
                if on_result is not None:
                    on_result(index, results[index])
            for item in islice(remaining, len(completed)):
                pending[pool.submit(copy_context().run, function, item)] = submitted
                submitted += 1
        return [results[index] for index in range(submitted)]
    except BaseException as exc:
        failure = exc
        raise
    finally:
        not_done: set[Future[Result]] = set()
        try:
            running = [future for future in pending if not future.cancel()]
            done, not_done = (
                wait(running, timeout=_FANOUT_WORKER_JOIN_SECONDS)
                if running
                else (set(), set())
            )
            for future in done:
                try:
                    error = future.exception()
                except BaseException as exc:
                    error = exc
                if error is not None and error is not failure:
                    log_unexpected(error, _FANOUT_SIBLING_FAILURE)
            if not_done:
                log_unexpected(
                    TimeoutError(_FANOUT_WORKER_STILL_RUNNING),
                    _FANOUT_SIBLING_FAILURE,
                )
            elapsed = perf_counter() - started
            log_concurrency(
                "fanout",
                "security-io",
                workers=workers,
                items=submitted,
                duration_ms=round(elapsed * 1000, 3),
                **exception_record(failure),
                **_resource_interval(before, _resource_counters(), elapsed),
            )
        finally:
            pool.shutdown(wait=len(not_done) == 0, cancel_futures=True)
