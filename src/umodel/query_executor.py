"""Constrained DuckDB query executor for AIOpsArena V1 raw CSV files."""

from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import duckdb


_PLAN_KEYS = {
    "source",
    "case_id",
    "start_time",
    "end_time",
    "filters",
    "operation",
    "group_by",
    "limit",
}
_SOURCES = {"container_metric", "istio_metric", "log", "trace"}
_OPERATIONS = {"rows", "count", "sum", "avg", "min", "max", "delta", "rate"}
_MAX_LIMIT = 1000
_MAX_CONTAINS_LENGTH = 256

_SOURCE_COLUMNS = {
    "container_metric": (
        "case_id",
        "timestamp",
        "service_id",
        "service_instance_id",
        "metric_name",
        "kpi_name",
        "value",
    ),
    "istio_metric": (
        "case_id",
        "timestamp",
        "reporter_instance_id",
        "reporter_role",
        "source_service_id",
        "destination_service_id",
        "metric_name",
        "kpi_name",
        "value",
    ),
    "log": (
        "case_id",
        "timestamp",
        "date",
        "service_id",
        "service_instance_id",
        "log_id",
        "message",
    ),
    "trace": (
        "case_id",
        "timestamp",
        "service_id",
        "span_id",
        "trace_id",
        "duration",
        "type",
        "status_code",
        "operation_name",
        "parent_span",
    ),
}
_NUMERIC_TARGET = {
    "container_metric": "value",
    "istio_metric": "value",
    "trace": "duration",
}
_SERIES_DIMENSIONS = {
    "container_metric": (
        "service_id",
        "service_instance_id",
        "metric_name",
        "kpi_name",
    ),
    "istio_metric": (
        "reporter_instance_id",
        "reporter_role",
        "source_service_id",
        "destination_service_id",
        "metric_name",
        "kpi_name",
    ),
}
_METRIC_FAMILY = {"container_metric": "container", "istio_metric": "istio"}
_CONTAINS_FIELDS = {"log": {"message"}}

_METRIC_COLUMNS = (
    "'timestamp': 'BIGINT', "
    "'cmdb_id': 'VARCHAR', "
    "'kpi_name': 'VARCHAR', "
    "'value': 'DOUBLE'"
)
_LOG_COLUMNS = (
    "'row_index': 'BIGINT', "
    "'log_id': 'VARCHAR', "
    "'timestamp': 'DOUBLE', "
    "'date': 'VARCHAR', "
    "'cmdb_id': 'VARCHAR', "
    "'message': 'VARCHAR'"
)
_TRACE_COLUMNS = (
    "'row_index': 'BIGINT', "
    "'timestamp': 'BIGINT', "
    "'cmdb_id': 'VARCHAR', "
    "'span_id': 'VARCHAR', "
    "'trace_id': 'VARCHAR', "
    "'duration': 'BIGINT', "
    "'type': 'VARCHAR', "
    "'status_code': 'VARCHAR', "
    "'operation_name': 'VARCHAR', "
    "'parent_span': 'VARCHAR'"
)


class LocalQueryExecutor:
    """Expose one safe query-plan entry point over immutable raw telemetry."""

    __slots__ = ("_connection", "_case_ids")

    def __init__(self, project_root: Path | None = None) -> None:
        project_root = project_root or Path(__file__).resolve().parents[2]
        with (project_root / "config" / "aiopsarena-v1.json").open(
            encoding="utf-8"
        ) as file:
            contract = json.load(file)

        cases = contract.get("cases")
        if not isinstance(cases, list) or not cases:
            raise ValueError("the data contract must define at least one case")

        roots: dict[str, Path] = {}
        for case in cases:
            case_id = case.get("case_id")
            relative_root = case.get("root")
            if not isinstance(case_id, str) or not isinstance(relative_root, str):
                raise ValueError("each case must define string case_id and root")
            if case_id in roots:
                raise ValueError(f"duplicate case_id: {case_id}")
            roots[case_id] = (project_root / relative_root).resolve()

        self._case_ids = frozenset(roots)
        self._connection = duckdb.connect(":memory:")
        self._create_views(roots)

    def execute(self, plan: Mapping[str, Any]) -> dict[str, Any]:
        """Validate and execute a constrained plan; arbitrary SQL is never accepted."""

        normalized = self._validate_plan(plan)
        sql, parameters = self._compile(normalized)
        cursor = self._connection.execute(sql, parameters)
        columns = [description[0] for description in cursor.description]
        records = cursor.fetchall()

        limit = normalized["limit"]
        truncated = len(records) > limit
        records = records[:limit]
        return {
            "columns": columns,
            "rows": [dict(zip(columns, record)) for record in records],
            "row_count": len(records),
            "truncated": truncated,
        }

    def _create_views(self, roots: Mapping[str, Path]) -> None:
        builders = {
            "container_metric": self._container_metric_select,
            "istio_metric": self._istio_metric_select,
            "log": self._log_select,
            "trace": self._trace_select,
        }
        for source, builder in builders.items():
            branches = [builder(case_id, root) for case_id, root in roots.items()]
            self._connection.execute(
                f'CREATE VIEW "{source}" AS ' + " UNION ALL ".join(branches)
            )

    @staticmethod
    def _container_metric_select(case_id: str, root: Path) -> str:
        pattern = root / "metric" / "container" / "kpi_*.csv"
        return f"""
            SELECT
                case_id,
                timestamp,
                service_id,
                service_instance_id,
                metric_name,
                kpi_name,
                SUM(value) AS value
            FROM (
                SELECT DISTINCT
                    {_literal(case_id)} AS case_id,
                    CAST(timestamp AS DOUBLE) AS timestamp,
                    regexp_replace(
                        split_part(cmdb_id, '.', 2), '-[0-9]+$', ''
                    ) AS service_id,
                    split_part(cmdb_id, '.', 2) AS service_instance_id,
                    regexp_replace(
                        parse_filename(filename, true), '^kpi_', ''
                    ) AS metric_name,
                    kpi_name,
                    value
                FROM read_csv(
                    {_literal(str(pattern))},
                    header = true,
                    columns = {{{_METRIC_COLUMNS}}},
                    delim = ',',
                    quote = '"',
                    escape = '"',
                    filename = true
                )
            ) AS distinct_export_rows
            GROUP BY ALL
        """

    @staticmethod
    def _istio_metric_select(case_id: str, root: Path) -> str:
        pattern = root / "metric" / "istio" / "kpi_*.csv"
        return f"""
            SELECT
                case_id,
                timestamp,
                reporter_instance_id,
                reporter_role,
                source_service_id,
                destination_service_id,
                metric_name,
                kpi_name,
                SUM(value) AS value
            FROM (
                SELECT DISTINCT
                    {_literal(case_id)} AS case_id,
                    CAST(timestamp AS DOUBLE) AS timestamp,
                    split_part(cmdb_id, '.', 1) AS reporter_instance_id,
                    split_part(cmdb_id, '.', 2) AS reporter_role,
                    split_part(cmdb_id, '.', 3) AS source_service_id,
                    split_part(cmdb_id, '.', 4) AS destination_service_id,
                    regexp_replace(
                        parse_filename(filename, true), '^kpi_', ''
                    ) AS metric_name,
                    kpi_name,
                    value
                FROM read_csv(
                    {_literal(str(pattern))},
                    header = true,
                    columns = {{{_METRIC_COLUMNS}}},
                    delim = ',',
                    quote = '"',
                    escape = '"',
                    filename = true
                )
            ) AS distinct_export_rows
            GROUP BY ALL
        """

    @staticmethod
    def _log_select(case_id: str, root: Path) -> str:
        path = root / "log" / "log.csv"
        return f"""
            SELECT
                {_literal(case_id)} AS case_id,
                timestamp,
                date,
                regexp_replace(cmdb_id, '-[0-9]+$', '') AS service_id,
                cmdb_id AS service_instance_id,
                log_id,
                message
            FROM read_csv(
                {_literal(str(path))},
                header = true,
                columns = {{{_LOG_COLUMNS}}},
                delim = ',',
                quote = '"',
                escape = '"'
            )
        """

    @staticmethod
    def _trace_select(case_id: str, root: Path) -> str:
        path = root / "trace" / "trace.csv"
        return f"""
            SELECT DISTINCT
                {_literal(case_id)} AS case_id,
                CAST(timestamp AS DOUBLE) / 1000000.0 AS timestamp,
                cmdb_id AS service_id,
                span_id,
                trace_id,
                duration,
                type,
                status_code,
                operation_name,
                NULLIF(parent_span, '') AS parent_span
            FROM read_csv(
                {_literal(str(path))},
                header = true,
                columns = {{{_TRACE_COLUMNS}}},
                delim = ',',
                quote = '"',
                escape = '"'
            )
        """

    def _validate_plan(self, plan: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(plan, Mapping):
            raise ValueError("plan must be a mapping")
        unknown_keys = set(plan) - _PLAN_KEYS
        if unknown_keys:
            raise ValueError(f"unknown plan keys: {sorted(unknown_keys)}")

        required = {
            "source",
            "case_id",
            "start_time",
            "end_time",
            "filters",
            "operation",
        }
        missing = required - set(plan)
        if missing:
            raise ValueError(f"missing plan keys: {sorted(missing)}")

        source = plan["source"]
        if source not in _SOURCES:
            raise ValueError(f"unknown source: {source}")
        case_id = plan["case_id"]
        if case_id not in self._case_ids:
            raise ValueError(f"unknown case_id: {case_id}")

        start_time = _finite_number(plan["start_time"], "start_time")
        end_time = _finite_number(plan["end_time"], "end_time")
        if start_time >= end_time:
            raise ValueError("start_time must be less than end_time")

        operation = plan["operation"]
        if operation not in _OPERATIONS:
            raise ValueError(f"unknown operation: {operation}")
        if source == "log" and operation not in {"rows", "count"}:
            raise ValueError("log supports only rows and count")
        if operation in {"sum", "avg", "min", "max"} and source not in _NUMERIC_TARGET:
            raise ValueError(f"{operation} is not supported for {source}")
        if operation in {"delta", "rate"} and source not in _SERIES_DIMENSIONS:
            raise ValueError(f"{operation} is supported only for metric sources")

        filters = plan["filters"]
        if not isinstance(filters, Mapping):
            raise ValueError("filters must be a mapping")
        normalized_filters = dict(filters)
        metric_family = normalized_filters.pop("metric_family", None)
        if metric_family is not None:
            expected_family = _METRIC_FAMILY.get(source)
            if metric_family != expected_family:
                raise ValueError(
                    f"metric_family {metric_family!r} does not match source {source!r}"
                )

        filterable = set(_SOURCE_COLUMNS[source]) - {"case_id", "timestamp"}
        unknown_filters = set(normalized_filters) - filterable
        if unknown_filters:
            raise ValueError(f"unknown filters for {source}: {sorted(unknown_filters)}")
        for name, value in normalized_filters.items():
            if isinstance(value, Mapping) and name not in _CONTAINS_FIELDS.get(
                source, set()
            ):
                raise ValueError(
                    f"contains is not supported for {source}.{name}"
                )
            _validate_filter_value(name, value)

        group_by = plan.get("group_by", [])
        if not isinstance(group_by, Sequence) or isinstance(group_by, (str, bytes)):
            raise ValueError("group_by must be a list of field names")
        group_by = list(group_by)
        if len(set(group_by)) != len(group_by):
            raise ValueError("group_by must not contain duplicates")
        groupable = set(_SOURCE_COLUMNS[source]) - {"case_id", "timestamp"}
        unknown_groups = set(group_by) - groupable
        if unknown_groups:
            raise ValueError(f"unknown group_by fields for {source}: {sorted(unknown_groups)}")
        if operation == "rows" and group_by:
            raise ValueError("rows does not accept group_by")
        if operation in {"delta", "rate"}:
            invalid_groups = set(group_by) - set(_SERIES_DIMENSIONS[source])
            if invalid_groups:
                raise ValueError(
                    f"{operation} group_by must use metric series fields: "
                    f"{sorted(invalid_groups)}"
                )
            metric_is_separated = (
                "metric_name" in group_by
                or "kpi_name" in group_by
                or _is_scalar_filter(normalized_filters.get("metric_name"))
                or _is_scalar_filter(normalized_filters.get("kpi_name"))
            )
            if not metric_is_separated:
                raise ValueError(
                    f"{operation} requires one metric filter or metric_name/kpi_name group_by"
                )

        limit = plan.get("limit", 100)
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise ValueError("limit must be an integer")
        if limit < 1 or limit > _MAX_LIMIT:
            raise ValueError(f"limit must be between 1 and {_MAX_LIMIT}")

        return {
            "source": source,
            "case_id": case_id,
            "start_time": start_time,
            "end_time": end_time,
            "filters": normalized_filters,
            "operation": operation,
            "group_by": group_by,
            "limit": limit,
        }

    def _compile(self, plan: Mapping[str, Any]) -> tuple[str, list[Any]]:
        source = plan["source"]
        where_sql, parameters = _where_clause(plan)
        operation = plan["operation"]
        group_by = plan["group_by"]
        limit = plan["limit"] + 1

        if operation == "rows":
            columns = ", ".join(_identifier(name) for name in _SOURCE_COLUMNS[source])
            sql = (
                f'SELECT {columns} FROM {_identifier(source)} {where_sql} '
                "ORDER BY timestamp ASC, "
                + ", ".join(
                    _identifier(name)
                    for name in _SOURCE_COLUMNS[source]
                    if name not in {"case_id", "timestamp", "message"}
                )
                + " LIMIT ?"
            )
            return sql, parameters + [limit]

        if operation in {"delta", "rate"}:
            return _compile_counter_operation(plan, where_sql, parameters, limit)

        selected_groups = ", ".join(_identifier(name) for name in group_by)
        if operation == "count":
            aggregate = "COUNT(*) AS value"
        else:
            target = _identifier(_NUMERIC_TARGET[source])
            aggregate = f"{operation.upper()}({target}) AS value"

        select = f"{selected_groups}, {aggregate}" if group_by else aggregate
        sql = f'SELECT {select} FROM {_identifier(source)} {where_sql}'
        if group_by:
            sql += f" GROUP BY {selected_groups} ORDER BY {selected_groups}"
        sql += " LIMIT ?"
        return sql, parameters + [limit]


def _compile_counter_operation(
    plan: Mapping[str, Any],
    where_sql: str,
    parameters: list[Any],
    limit: int,
) -> tuple[str, list[Any]]:
    source = plan["source"]
    operation = plan["operation"]
    group_by = plan["group_by"]
    dimensions = _SERIES_DIMENSIONS[source]
    dimension_sql = ", ".join(_identifier(name) for name in dimensions)

    series_value = "delta_value"
    if operation == "rate":
        series_value = (
            "CASE WHEN elapsed_seconds > 0 "
            "THEN delta_value / elapsed_seconds ELSE NULL END"
        )
    aggregate = f"SUM({series_value}) AS value"
    selected_groups = ", ".join(_identifier(name) for name in group_by)
    outer_select = f"{selected_groups}, {aggregate}" if group_by else aggregate

    sql = f"""
        WITH ordered AS (
            SELECT
                {dimension_sql},
                timestamp,
                value,
                LAG(value) OVER (
                    PARTITION BY {dimension_sql}
                    ORDER BY timestamp
                ) AS previous_value
            FROM {_identifier(source)}
            {where_sql}
        ), increments AS (
            SELECT
                {dimension_sql},
                timestamp,
                CASE
                    WHEN previous_value IS NULL THEN 0
                    WHEN value >= previous_value THEN value - previous_value
                    ELSE value
                END AS increment
            FROM ordered
        ), series AS (
            SELECT
                {dimension_sql},
                SUM(increment) AS delta_value,
                MAX(timestamp) - MIN(timestamp) AS elapsed_seconds
            FROM increments
            GROUP BY {dimension_sql}
        )
        SELECT {outer_select}
        FROM series
    """
    if group_by:
        sql += f" GROUP BY {selected_groups} ORDER BY {selected_groups}"
    sql += " LIMIT ?"
    return sql, parameters + [limit]


def _where_clause(plan: Mapping[str, Any]) -> tuple[str, list[Any]]:
    clauses = ["case_id = ?", "timestamp >= ?", "timestamp < ?"]
    parameters: list[Any] = [
        plan["case_id"],
        plan["start_time"],
        plan["end_time"],
    ]
    for name, value in plan["filters"].items():
        column = _identifier(name)
        if isinstance(value, list):
            placeholders = ", ".join("?" for _ in value)
            clauses.append(f"{column} IN ({placeholders})")
            parameters.extend(value)
        elif isinstance(value, Mapping):
            clauses.append(f"contains(lower({column}), lower(?))")
            parameters.append(value["contains"])
        else:
            clauses.append(f"{column} = ?")
            parameters.append(value)
    return "WHERE " + " AND ".join(clauses), parameters


def _validate_filter_value(name: str, value: Any) -> None:
    if isinstance(value, Mapping):
        if set(value) != {"contains"}:
            raise ValueError(f"filter {name!r} accepts only the contains operator")
        needle = value["contains"]
        if not isinstance(needle, str) or not needle:
            raise ValueError(f"filter {name!r} contains value must be a non-empty string")
        if len(needle) > _MAX_CONTAINS_LENGTH:
            raise ValueError(
                f"filter {name!r} contains value must be at most "
                f"{_MAX_CONTAINS_LENGTH} characters"
            )
        return
    if isinstance(value, list):
        if not value or len(value) > 100:
            raise ValueError(f"filter {name!r} list must contain 1 to 100 values")
        for item in value:
            _validate_scalar(name, item)
        return
    _validate_scalar(name, value)


def _validate_scalar(name: str, value: Any) -> None:
    if value is None or isinstance(value, (dict, list, tuple, set)):
        raise ValueError(f"filter {name!r} must use a scalar value")
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError(f"filter {name!r} must be finite")
    if not isinstance(value, (str, int, float, bool)):
        raise ValueError(f"filter {name!r} has an unsupported value type")


def _is_scalar_filter(value: Any) -> bool:
    return value is not None and not isinstance(value, (list, Mapping))


def _finite_number(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite number")
    number = float(value)
    if not math.isfinite(number):
        raise ValueError(f"{name} must be a finite number")
    return number


def _identifier(value: str) -> str:
    if not re.fullmatch(r"[a-z_]+", value):
        raise ValueError(f"unsafe identifier: {value!r}")
    return f'"{value}"'


def _literal(value: str) -> str:
    """Quote only constructor-controlled paths and case IDs, never plan input."""

    return "'" + value.replace("'", "''") + "'"
