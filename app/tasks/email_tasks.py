import asyncio

from app.core.celery_app import celery_app
from app.core.logging import logger
from app.core.exceptions import EmailTransientError
from app.services.email_services import get_email_service

email_service = get_email_service()

@celery_app.task(
    name="app.tasks.send_password_reset_email",
    autoretry_for=(EmailTransientError,),
    retry_backoff=True,
    max_retries=3,
)
def send_password_reset_email(to: str, subject: str, body: str) -> None:
    asyncio.run(email_service.send(to=to, subject=subject, body=body))
    logger.info("password_reset_email_sent")

@celery_app.task(
    name="app.tasks.send_email_task",
    bind=True,
    autoretry_for=(EmailTransientError,),
    retry_backoff=True,
    max_retries=3,
)
def send_email_task(self, to: str, subject: str, body: str, purpose: str | None=None):
    asyncio.run(email_service.send(to=to, subject=subject, body=body))
    logger.info("email_task_sent", extra={"purpose": purpose})
