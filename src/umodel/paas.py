"""Five high-level PaaS operations exposed to the future MCP boundary."""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

from .data_agent import (
    DataAgent,
    DataAgentRequest,
    EntityRef,
    IncidentScope,
    _empty_failed_observation,
)
from .overview import analyze_system_overview as _analyze_system_overview
from .overview import system_topology as _topology
from .uspl import USPLPipelineEngine


class PaaSTools:
    """Main-Agent-facing operations; U-SPL remains hidden from Main Agent."""

    def __init__(
        self,
        project_root: Path | None = None,
        *,
        api_key: str | None = None,
        model: str | None = None,
        base_url: str | None = None,
    ) -> None:
        self._project_root = project_root or Path(__file__).resolve().parents[2]
        self._engine = USPLPipelineEngine(self._project_root)
        self._incidents = _load_incidents(self._project_root)
        self._lock = threading.Lock()
        self._agent: DataAgent | None = None
        self._agent_options = {
            "api_key": api_key,
            "model": model,
            "base_url": base_url,
        }

    def analyze_system_overview(self, incident_id: str) -> dict[str, Any]:
        with self._lock:
            return _analyze_system_overview(
                self._engine,
                self._incident(incident_id),
            )

    def analyze_metrics(
        self,
        incident_id: str,
        entity_type: str,
        entity_id: str,
        signal: str = "all",
    ) -> dict[str, Any]:
        return self._run(
            DataAgentRequest(
                operation="analyze_metrics",
                incident=self._incident(incident_id),
                target=EntityRef(entity_type, entity_id),
                signal=signal,
                max_queries=4,
                max_limit=100,
            )
        )

    def analyze_error_logs(
        self,
        incident_id: str,
        entity_type: str,
        entity_id: str,
        focus: str | None = None,
    ) -> dict[str, Any]:
        _optional_text(focus, "focus")
        return self._run(
            DataAgentRequest(
                operation="analyze_error_logs",
                incident=self._incident(incident_id),
                target=EntityRef(entity_type, entity_id),
                focus=focus,
                max_queries=6,
                max_limit=20,
            )
        )

    def analyze_traces(
        self,
        incident_id: str,
        service_id: str,
        trace_id: str | None = None,
    ) -> dict[str, Any]:
        _optional_text(trace_id, "trace_id")
        return self._run(
            DataAgentRequest(
                operation="analyze_traces",
                incident=self._incident(incident_id),
                target=EntityRef("Service", service_id),
                trace_id=trace_id,
                max_queries=6,
                max_limit=50,
            )
        )

    def analyze_relation(
        self,
        incident_id: str,
        entity_type: str,
        entity_id: str,
        relation: str,
        direction: str,
    ) -> dict[str, Any]:
        return self._run(
            DataAgentRequest(
                operation="analyze_relation",
                incident=self._incident(incident_id),
                target=EntityRef(entity_type, entity_id),
                relation=relation,
                direction=direction,
                max_depth=1 if relation == "contains" else 2,
                max_queries=8,
                max_limit=100,
            )
        )

    def _incident(self, incident_id: str) -> IncidentScope:
        if not isinstance(incident_id, str) or not incident_id:
            raise ValueError("incident_id must be a non-empty string")
        try:
            return self._incidents[incident_id]
        except KeyError as error:
            raise ValueError(f"unknown incident_id: {incident_id}") from error

    def _run(self, request: DataAgentRequest) -> dict[str, Any]:
        with self._lock:
            try:
                if self._agent is None:
                    self._agent = DataAgent(self._engine, **self._agent_options)
                return self._agent.run(request)
            except ValueError:
                raise
            except Exception as error:
                return _empty_failed_observation(
                    request,
                    self._engine,
                    f"data_agent_error.{type(error).__name__}",
                )


def _load_incidents(project_root: Path) -> dict[str, IncidentScope]:
    path = project_root / "data" / "aiopsarena" / "incidents" / "complex.json"
    with path.open(encoding="utf-8") as file:
        payload = json.load(file)
    if not isinstance(payload, dict) or set(payload) != {"version", "incidents"}:
        raise ValueError("invalid runtime Incident manifest")
    rows = payload["incidents"]
    if not isinstance(rows, list) or not rows:
        raise ValueError("runtime Incident manifest must contain incidents")

    incidents: dict[str, IncidentScope] = {}
    required = {"incident_id", "case_id", "start_time", "end_time"}
    for row in rows:
        if not isinstance(row, dict) or set(row) != required:
            raise ValueError("runtime Incident contains unknown or missing fields")
        incident = IncidentScope(
            incident_id=row["incident_id"],
            case_id=row["case_id"],
            start_time=row["start_time"],
            end_time=row["end_time"],
        )
        if incident.incident_id in incidents:
            raise ValueError(f"duplicate incident_id: {incident.incident_id}")
        incidents[incident.incident_id] = incident
    return incidents


def _optional_text(value: str | None, name: str) -> None:
    if value is None:
        return
    if not isinstance(value, str) or not value.strip() or len(value) > 200:
        raise ValueError(f"{name} must contain 1-200 characters")
