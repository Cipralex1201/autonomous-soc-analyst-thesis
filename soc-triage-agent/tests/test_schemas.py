from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from src.schemas import (
    ContainmentDecision,
    ElasticsearchSearchArgs,
    RelatedAlertsArgs,
    TimeWindow,
    TriageAssessment,
    TriageReport,
)


def test_related_alerts_requires_an_identity() -> None:
    with pytest.raises(ValidationError):
        RelatedAlertsArgs(
            start=datetime.now(timezone.utc),
            end=datetime.now(timezone.utc) + timedelta(minutes=1),
        )


def test_time_window_rejects_reversed_values() -> None:
    with pytest.raises(ValidationError):
        TimeWindow(
            start=datetime.now(timezone.utc),
            end=datetime.now(timezone.utc) - timedelta(minutes=1),
        )


def test_search_args_allow_zero_but_reject_unbounded_size_values() -> None:
    args = ElasticsearchSearchArgs(index="logs-*", query={"match_all": {}}, size=0)

    assert args.size == 0
    with pytest.raises(ValidationError):
        ElasticsearchSearchArgs(index="logs-*", query={"match_all": {}}, size=-1)
    with pytest.raises(ValidationError):
        ElasticsearchSearchArgs(index="logs-*", query={"match_all": {}}, size=1001)


@pytest.mark.parametrize(
    ("operation", "target"),
    [
        ("NONE", None),
        ("BLOCK_IP", "2001:db8::1"),
        ("ISOLATE_HOST", "endpoint-1"),
    ],
)
def test_containment_decision_accepts_supported_operations(operation: str, target: str | None) -> None:
    decision = ContainmentDecision(
        operation=operation,
        target=target,
        reason="The observed evidence supports this decision.",
    )

    assert decision.operation == operation
    assert decision.target == target


@pytest.mark.parametrize(
    "values",
    [
        {"operation": "NONE", "target": "192.0.2.1"},
        {"operation": "BLOCK_IP", "target": None},
        {"operation": "BLOCK_IP", "target": "not-an-ip"},
        {"operation": "ISOLATE_HOST", "target": None},
        {"operation": "ISOLATE_HOST", "target": "   "},
        {"operation": "BLOCK_HOST", "target": "host-1"},
    ],
)
def test_containment_decision_rejects_invalid_operation_targets(values: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        ContainmentDecision(**values)


def test_assessment_and_historical_report_default_to_no_containment() -> None:
    assessment = TriageAssessment(
        assessment="uncertain",
        severity="unknown",
        confidence=0,
        summary="Insufficient evidence.",
    )

    assert assessment.containment.model_dump() == {
        "operation": "NONE",
        "target": None,
        "reason": "No immediate containment is justified.",
    }
    historical_report = TriageReport.model_validate({
        "alert_id": "alert-1",
        "investigation_id": "investigation-1",
        "execution_status": "completed",
        "assessment": "uncertain",
        "proposed_action": "ESCALATE",
        "severity": "unknown",
        "confidence": 0,
        "summary": "Historical report without containment.",
        "tool_call_count": 0,
        "model_request_count": 1,
        "processing_duration_seconds": 1,
    })

    assert historical_report.containment == assessment.containment
