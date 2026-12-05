"""Interactive security training endpoints."""

from typing import Optional

from fastapi import APIRouter, HTTPException, Query

from app.schemas.intel_training import (
    TrainingScenariosResponse,
    TrainingSubmitRequest,
    TrainingSubmitResponse,
)
from app.services.training_service import (
    InvalidOptionError,
    ScenarioNotFoundError,
    evaluate_training_submission,
    list_training_scenarios,
)

router = APIRouter(prefix="/api/training", tags=["training"])


@router.get("/scenarios", response_model=TrainingScenariosResponse)
async def get_training_scenarios(
    category: Optional[str] = Query(default=None),
    language: str = Query(default="en"),
) -> TrainingScenariosResponse:
    """Return interactive security training scenarios across 7 scam categories."""
    return list_training_scenarios(category=category, language=language)


@router.post("/submit", response_model=TrainingSubmitResponse)
async def submit_training_answer(
    payload: TrainingSubmitRequest,
) -> TrainingSubmitResponse:
    """Evaluate a submitted training scenario choice and return feedback."""
    try:
        return evaluate_training_submission(
            payload.scenario_id,
            payload.selected_option_id,
            language=payload.language,
        )
    except ScenarioNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except InvalidOptionError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
