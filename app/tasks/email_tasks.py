import asyncio

from app.core.celery_app import celery_app
from app.core.logging import logger
from app.core.exceptions import EmailTransientError
from app.services.email_services import get_email_service

email_service = get_email_service()

@celery_app.task(name="app.tasks.send_password_reset_email")
def send_password_reset_email(to: str, subject: str, body: str) -> None:
    try:
        asyncio.run(email_service.send(to=to, subject=subject, body=body))
    except Exception:
        logger.exception("password_reset_email_task_failed", extra={"to": to, "subject": subject})

@celery_app.task(
    name="app.tasks.send_email_task",
    bind=True,
    autoretry_for=(EmailTransientError,),
    retry_backoff=True,
    max_retries=3,
)
def send_email_task(self, to: str, subject: str, body: str, purpose: str | None=None):
  try:
    asyncio.run(email_service.send(to=to, subject=subject, body=body))
  except EmailTransientError:
    raise  # Let Celery catch this and retry
  except Exception:
    logger.exception(
        f"send_email_task_failed: {purpose}", extra={"to": to, "subject": subject}
    )
