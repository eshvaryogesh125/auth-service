import asyncio
from collections.abc import Callable
from typing import Any
from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session


def register_on_commit_hooks(sync_session: Session):
  @event.listens_for(sync_session, "after_commit")
  def _run_after_commit(session: Session):
    callbacks = session.info.pop("on_commit", [])
    for fn, args, kwargs in callbacks:
      result = fn(*args, **kwargs)
      # Schedule async coroutines on the active event loop
      if asyncio.iscoroutine(result):
        asyncio.create_task(result)

  @event.listens_for(sync_session, "after_rollback")
  def _clear_on_rollback(session: Session):
    session.info.pop("on_commit", None)


def on_commit(
    db: AsyncSession, func: Callable[..., Any], *args: Any, **kwargs: Any
):
  """Schedule a sync or async function to run only after the session commits."""
  db.sync_session.info.setdefault("on_commit", []).append((func, args, kwargs))
