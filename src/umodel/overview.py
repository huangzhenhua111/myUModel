"""Deterministic AIOpsArena V1 system-overview scan."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .data_agent import IncidentScope
from .uspl import USPLPipelineEngine


_OVERVIEW_QUERY_COUNT = 28
_QUERY_LIMIT = 100
_CPU_METRIC = "container_cpu_usage_seconds_total"
_MEMORY_METRIC = "container_memory_working_set_bytes"
_REQUEST_METRIC = "istio_requests_total"
_DURATION_METRIC = "istio_request_duration_milliseconds_sum"
_FIXED_WARNINGS = (
    "no_pre_incident_baseline",
    "calls_topology_is_not_incident_activity",
)


@dataclass(frozen=True)
class _OverviewQuery:
    service_id: str
    data_link: str
    data_name: str
    operation: str
    group_by: tuple[str, ...]

    @property
    def query_id(self) -> str:
        return f"{self.service_id}/{self.data_name}"


def analyze_system_overview(
    engine: USPLPipelineEngine,
    incident: IncidentScope,
) -> dict[str, Any]:
    """Execute the fixed 28-query bootstrap scan without an LLM."""

    topology = system_topology(engine)
    contract = _query_contract(topology)
    if len(contract) != _OVERVIEW_QUERY_COUNT:
        return _contract_failure(incident, topology, contract)

    completed: dict[str, tuple[_OverviewQuery, dict[str, Any]]] = {}
    failed: list[str] = []
    for query in contract:
        try:
            result = engine.execute(_pipeline(query, incident))
        except Exception:
            failed.append(query.query_id)
            continue
        completed[query.query_id] = (query, result)

    coverage = _coverage(contract, completed, failed)
    warnings = _warnings(completed, failed)
    return {
        "operation": "analyze_system_overview",
        "incident_id": incident.incident_id,
        "subject": {"entity_set": "System", "entity_id": "system"},
        "status": _status(coverage),
        "topology": topology,
        "facts": _facts(topology, completed),
        "coverage": coverage,
        "warnings": warnings,
    }


def system_topology(engine: USPLPipelineEngine) -> dict[str, Any]:
    """Return the complete, stable Object Layer topology used by Overview."""

    services = sorted(entity["service_id"] for entity in engine._entity_sets["Service"])
    instances = sorted(
        (dict(entity) for entity in engine._entity_sets["ServiceInstance"]),
        key=lambda item: item["cmdb_id"],
    )
    contains = sorted(
        (list(edge) for edge in engine._entity_set_links["contains"].edges),
        key=lambda edge: (edge[0], edge[1]),
    )
    calls = sorted(
        (list(edge) for edge in engine._entity_set_links["calls"].edges),
        key=lambda edge: (edge[0], edge[1]),
    )
    return {
        "services": services,
        "service_instances": instances,
        "contains": contains,
        "calls": calls,
        "counts": {
            "services": len(services),
            "service_instances": len(instances),
            "contains": len(contains),
            "calls": len(calls),
        },
    }


def _query_contract(topology: dict[str, Any]) -> list[_OverviewQuery]:
    services = topology["services"]
    outgoing_services = sorted({source for source, _ in topology["calls"]})
    contract = [
        _OverviewQuery(
            service_id,
            "service_container_metric",
            metric,
            operation,
            ("service_instance_id",),
        )
        for service_id in services
        for metric, operation in (
            (_CPU_METRIC, "rate"),
            (_MEMORY_METRIC, "max"),
        )
    ]
    contract.extend(
        _OverviewQuery(
            service_id,
            "service_istio_source_metric",
            metric,
            "rate",
            ("destination_service_id", "kpi_name"),
        )
        for service_id in outgoing_services
        for metric in (_REQUEST_METRIC, _DURATION_METRIC)
    )
    return contract


def _pipeline(query: _OverviewQuery, incident: IncidentScope) -> str:
    return (
        f"(USearch.entity_set(name='Service', id={query.service_id!r}) | "
        "entity_call("
        f"link={query.data_link!r}, data_name={query.data_name!r}, "
        f"case_id={incident.case_id!r}, "
        f"time_range={[incident.start_time, incident.end_time]!r}, "
        f"operation={query.operation!r}, group_by={list(query.group_by)!r}, "
        f"limit={_QUERY_LIMIT}))"
    )


def _facts(
    topology: dict[str, Any],
    completed: dict[str, tuple[_OverviewQuery, dict[str, Any]]],
) -> dict[str, Any]:
    return {
        "cpu": {
            "metric": _CPU_METRIC,
            "operation": "rate",
            "unit": "seconds/second",
            "services": _container_facts(topology, completed, _CPU_METRIC, "cpu_rate"),
        },
        "memory": {
            "metric": _MEMORY_METRIC,
            "operation": "max",
            "unit": "bytes",
            "services": _container_facts(
                topology,
                completed,
                _MEMORY_METRIC,
                "max_working_set_bytes",
            ),
        },
        "rpc": {
            "request_metric": _REQUEST_METRIC,
            "duration_metric": _DURATION_METRIC,
            "operation": "rate",
            "request_rate_unit": "requests/second",
            "duration_rate_unit": "milliseconds/second",
            "mean_duration_unit": "milliseconds/request",
            "edges": _rpc_facts(completed),
        },
    }


def _container_facts(
    topology: dict[str, Any],
    completed: dict[str, tuple[_OverviewQuery, dict[str, Any]]],
    metric: str,
    value_field: str,
) -> list[dict[str, Any]]:
    services: list[dict[str, Any]] = []
    for service_id in topology["services"]:
        record = completed.get(f"{service_id}/{metric}")
        rows = _rows(record)
        instances = [
            {
                "service_instance_id": row.get("service_instance_id"),
                value_field: _rounded_number(row.get("value")),
            }
            for row in rows
        ]
        instances.sort(key=lambda row: _sort_value(row["service_instance_id"]))
        services.append({"service_id": service_id, "instances": instances})
    return services


def _rpc_facts(
    completed: dict[str, tuple[_OverviewQuery, dict[str, Any]]],
) -> list[dict[str, Any]]:
    status_rows: dict[tuple[Any, ...], dict[str, Any]] = {}
    for _, (query, result) in sorted(completed.items()):
        if query.data_name not in {_REQUEST_METRIC, _DURATION_METRIC}:
            continue
        value_field = (
            "request_rate_per_second"
            if query.data_name == _REQUEST_METRIC
            else "duration_milliseconds_per_second"
        )
        for row in result.get("result", {}).get("rows", []):
            suffix, protocol, http_status, grpc_status = _status_dimensions(
                query.data_name,
                row.get("kpi_name"),
            )
            key = (
                query.service_id,
                row.get("destination_service_id"),
                suffix,
            )
            status = status_rows.setdefault(
                key,
                {
                    "protocol": protocol,
                    "http_status": http_status,
                    "grpc_status": grpc_status,
                    "request_rate_per_second": None,
                    "duration_milliseconds_per_second": None,
                },
            )
            status[value_field] = _rounded_number(row.get("value"))

    edges: dict[tuple[Any, Any], list[dict[str, Any]]] = {}
    for (source, destination, _), status in sorted(
        status_rows.items(),
        key=lambda item: tuple(_sort_value(value) for value in item[0]),
    ):
        request_rate = status["request_rate_per_second"]
        duration_rate = status["duration_milliseconds_per_second"]
        status["mean_duration_milliseconds"] = _ratio(duration_rate, request_rate)
        edges.setdefault((source, destination), []).append(status)

    result = []
    for (source, destination), statuses in sorted(
        edges.items(),
        key=lambda item: tuple(_sort_value(value) for value in item[0]),
    ):
        total_request_rate = _sum_values(
            status["request_rate_per_second"] for status in statuses
        )
        grpc_error_rate = _sum_values(
            status["request_rate_per_second"]
            for status in statuses
            if status["grpc_status"] not in {None, "0"}
        )
        if grpc_error_rate is None and total_request_rate is not None:
            grpc_error_rate = 0.0
        paired_request_rate = _sum_values(
            status["request_rate_per_second"]
            for status in statuses
            if status["duration_milliseconds_per_second"] is not None
        )
        paired_duration_rate = _sum_values(
            status["duration_milliseconds_per_second"]
            for status in statuses
            if status["request_rate_per_second"] is not None
        )
        result.append(
            {
                "source_service_id": source,
                "destination_service_id": destination,
                "request_rate_per_second": total_request_rate,
                "grpc_error_rate_per_second": grpc_error_rate,
                "grpc_error_ratio": _ratio(grpc_error_rate, total_request_rate),
                "mean_duration_milliseconds": _ratio(
                    paired_duration_rate,
                    paired_request_rate,
                ),
                "statuses": statuses,
            }
        )
    return result


def _status_dimensions(
    metric: str,
    kpi_name: Any,
) -> tuple[Any, Any, Any, Any]:
    if not isinstance(kpi_name, str):
        return kpi_name, None, None, None
    prefix = metric + "."
    suffix = kpi_name[len(prefix) :] if kpi_name.startswith(prefix) else kpi_name
    parts = suffix.split(".")
    if len(parts) != 3:
        return suffix, None, None, None
    return suffix, parts[0], parts[1], parts[2]


def _sum_values(values: Any) -> float | None:
    present = [value for value in values if isinstance(value, (int, float))]
    return _rounded_number(sum(present)) if present else None


def _ratio(numerator: Any, denominator: Any) -> float | None:
    if not isinstance(numerator, (int, float)):
        return None
    if not isinstance(denominator, (int, float)) or denominator <= 0:
        return None
    return _rounded_number(numerator / denominator)


def _rounded_number(value: Any) -> Any:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return value
    return round(value, 9)


def _rows(
    record: tuple[_OverviewQuery, dict[str, Any]] | None,
) -> list[dict[str, Any]]:
    if record is None:
        return []
    rows = record[1].get("result", {}).get("rows", [])
    return [dict(row) for row in rows]


def _coverage(
    contract: list[_OverviewQuery],
    completed: dict[str, tuple[_OverviewQuery, dict[str, Any]]],
    failed: list[str],
) -> dict[str, Any]:
    warning_queries: dict[str, list[str]] = {
        "no_data": [],
        "partial_null_groups": [],
        "result_truncated": [],
    }
    for query_id, (_, result) in sorted(completed.items()):
        for warning in warning_queries:
            if warning in result.get("warnings", []):
                warning_queries[warning].append(query_id)
    return {
        "required_queries": len(contract),
        "completed_queries": len(completed),
        "missing_queries": sorted(failed),
        "no_data_queries": warning_queries["no_data"],
        "partial_null_group_queries": warning_queries["partial_null_groups"],
        "truncated_queries": warning_queries["result_truncated"],
    }


def _warnings(
    completed: dict[str, tuple[_OverviewQuery, dict[str, Any]]],
    failed: list[str],
) -> list[str]:
    query_warnings = [
        warning
        for _, result in completed.values()
        for warning in result.get("warnings", [])
    ]
    if failed:
        query_warnings.append("overview_query_failed")
    return list(dict.fromkeys([*query_warnings, *_FIXED_WARNINGS]))


def _status(coverage: dict[str, Any]) -> str:
    completed = coverage["completed_queries"]
    if completed == 0:
        return "failed"
    if coverage["missing_queries"]:
        return "partial"
    if len(coverage["no_data_queries"]) == completed:
        return "no_data"
    if any(
        coverage[field]
        for field in (
            "no_data_queries",
            "partial_null_group_queries",
            "truncated_queries",
        )
    ):
        return "partial"
    return "ok"


def _contract_failure(
    incident: IncidentScope,
    topology: dict[str, Any],
    contract: list[_OverviewQuery],
) -> dict[str, Any]:
    return {
        "operation": "analyze_system_overview",
        "incident_id": incident.incident_id,
        "subject": {"entity_set": "System", "entity_id": "system"},
        "status": "failed",
        "topology": topology,
        "facts": _facts(topology, {}),
        "coverage": {
            "required_queries": _OVERVIEW_QUERY_COUNT,
            "completed_queries": 0,
            "missing_queries": [query.query_id for query in contract],
            "no_data_queries": [],
            "partial_null_group_queries": [],
            "truncated_queries": [],
        },
        "warnings": ["overview_contract_mismatch", *_FIXED_WARNINGS],
    }


def _sort_value(value: Any) -> str:
    return "" if value is None else str(value)
