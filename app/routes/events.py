from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import Event
from app.schemas import EventBatch
from app.security import require_ingest_key

router = APIRouter(prefix="/api/v1", tags=["ingest"])


@router.post(
    "/events", status_code=status.HTTP_201_CREATED, dependencies=[Depends(require_ingest_key)]
)
def ingest(batch: EventBatch, db: Session = Depends(get_db)) -> dict[str, int]:
    db.add_all(Event(**e.model_dump()) for e in batch.events)
    db.commit()
    return {"accepted": len(batch.events)}
