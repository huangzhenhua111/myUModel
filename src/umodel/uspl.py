"""Minimal U-SPL pipeline engine for AIOpsArena V1."""

from __future__ import annotations

import ast
import math
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .object_layer import DataLink, DataSet, EntitySet, EntitySetLink, _build_object_layer
from .query_executor import LocalQueryExecutor


_MAX_PIPELINE_LENGTH = 4096
_MAX_AST_NODES = 256
_COUNTER_OPERATIONS = {"rows", "count", "delta", "rate"}
_GAUGE_OPERATIONS = {"rows", "count", "avg", "min", "max"}
_NON_METRIC_OPERATIONS = {
    "Log": {"rows", "count"},
    "Trace": {"rows", "count", "avg", "min", "max"},
}
_SOURCE_BY_DATASET = {"Log": "log", "Trace": "trace"}
_SOURCE_BY_METRIC_FAMILY = {
    "container": "container_metric",
    "istio": "istio_metric",
}


@dataclass(frozen=True)
class _PipelineDescriptor:
    """Immutable facts used by the Stage 4 authorization gate."""

    search: str
    action: str
    entity_set: str | None = None
    entity_id: str | None = None
    object_name: str | None = None
    data_link: str | None = None
    dataset: str | None = None
    data_name: str | None = None
    metric_type: str | None = None
    case_id: str | None = None
    time_range: tuple[float, float] | None = None
    operation: str | None = None
    selector: tuple[tuple[str, Any], ...] = ()
    where: tuple[tuple[str, Any], ...] = ()
    group_by: tuple[str, ...] = ()
    limit: int | None = None
    relation: str | None = None
    direction: str | None = None
    depth: int | None = None


class USPLPipelineEngine:
    """Validate and execute only the three V1 U-SPL search forms."""

    __slots__ = (
        "_entity_sets",
        "_entity_set_links",
        "_datasets",
        "_data_links",
        "_executor",
    )

    def __init__(self, project_root: Path | None = None) -> None:
        project_root = project_root or Path(__file__).resolve().parents[2]
        (
            self._entity_sets,
            self._entity_set_links,
            self._datasets,
            data_links,
        ) = _build_object_layer(project_root)
        self._data_links = {link.name: link for link in data_links}
        self._executor = LocalQueryExecutor(project_root)

    def validate(self, pipeline: str) -> list[str]:
        """Return an empty list for a valid pipeline, otherwise one clear error."""

        try:
            self._prepare(pipeline)
        except (KeyError, OverflowError, TypeError, ValueError) as error:
            return [str(error)]
        return []

    def execute(self, pipeline: str) -> dict[str, Any]:
        """Execute a validated MetaSearch, USearch, or GSearch pipeline."""

        try:
            prepared = self._prepare(pipeline)
        except ValueError:
            raise
        except (KeyError, OverflowError, TypeError) as error:
            raise ValueError(str(error)) from error
        return self._execute_prepared(prepared)

    def _execute_authorized(
        self,
        pipeline: str,
        authorize: Callable[[_PipelineDescriptor], None],
    ) -> dict[str, Any]:
        """Prepare once, authorize immutable facts, then execute that preparation."""

        try:
            prepared = self._prepare(pipeline)
        except ValueError:
            raise
        except (KeyError, OverflowError, TypeError) as error:
            raise ValueError(str(error)) from error
        authorize(prepared["descriptor"])
        return self._execute_prepared(prepared)

    def _execute_prepared(self, prepared: Mapping[str, Any]) -> dict[str, Any]:
        search = prepared["search"]
        if search == "MetaSearch":
            return self._execute_meta(prepared)
        if search == "GSearch":
            return self._execute_graph(prepared)

        result = self._executor.execute(prepared["plan"])
        warnings = list(prepared["warnings"])
        if _is_no_data(result, prepared["operation"]):
            warnings.append("no_data")
        elif _has_partial_null_groups(result, prepared["operation"]):
            warnings.append("partial_null_groups")
        if result["truncated"]:
            warnings.append("result_truncated")
        return {"search": "USearch", "result": result, "warnings": warnings}

    def _prepare(self, pipeline: str) -> dict[str, Any]:
        stages = _parse_pipeline(pipeline)
        first_name, first_arguments = stages[0]
        search, separator, action = first_name.partition(".")
        if not separator or search not in {"MetaSearch", "USearch", "GSearch"}:
            raise ValueError("pipeline must start with MetaSearch, USearch, or GSearch")

        if search == "MetaSearch":
            return self._prepare_meta(action, first_arguments, stages)
        if action != "entity_set":
            raise ValueError(f"{search} must start with {search}.entity_set")
        if search == "USearch":
            return self._prepare_usearch(first_arguments, stages)
        return self._prepare_graph(first_arguments, stages)

    def _prepare_meta(
        self,
        action: str,
        arguments: Mapping[str, Any],
        stages: list[tuple[str, dict[str, Any]]],
    ) -> dict[str, Any]:
        if len(stages) != 1:
            raise ValueError("MetaSearch contains exactly one stage")
        if action == "entity_set":
            _check_arguments(arguments, {"name"})
            entity_set = self._get_entity_set(arguments["name"])
            return {
                "search": "MetaSearch",
                "action": action,
                "object": entity_set,
                "descriptor": _PipelineDescriptor(
                    "MetaSearch", action, entity_set=entity_set.name,
                    object_name=entity_set.name,
                ),
            }
        if action == "entity_set_link":
            _check_arguments(arguments, {"name"})
            link = self._get_entity_set_link(arguments["name"])
            return {
                "search": "MetaSearch",
                "action": action,
                "object": link,
                "descriptor": _PipelineDescriptor(
                    "MetaSearch", action, object_name=link.name,
                    relation=link.name,
                ),
            }
        if action == "dataset":
            _check_arguments(arguments, {"name", "data_name"})
            dataset = self._get_dataset(arguments["name"])
            data_name = _string(arguments["data_name"], "data_name")
            description = dataset.describe(data_name)
            return {
                "search": "MetaSearch",
                "action": action,
                "dataset": dataset,
                "description": dict(description),
                "descriptor": _PipelineDescriptor(
                    "MetaSearch", action, object_name=dataset.name,
                    dataset=dataset.name, data_name=data_name,
                    metric_type=description.get("metric_type"),
                ),
            }
        if action == "data_link":
            _check_arguments(arguments, {"name"})
            link = self._get_data_link(arguments["name"])
            return {
                "search": "MetaSearch",
                "action": action,
                "object": link,
                "descriptor": _PipelineDescriptor(
                    "MetaSearch", action, entity_set=link.entity_set.name,
                    object_name=link.name, data_link=link.name,
                    dataset=link.data_set.name,
                ),
            }
        raise ValueError(f"unknown MetaSearch action: {action}")

    def _prepare_usearch(
        self,
        entity_arguments: Mapping[str, Any],
        stages: list[tuple[str, dict[str, Any]]],
    ) -> dict[str, Any]:
        if len(stages) != 2 or stages[1][0] != "entity_call":
            raise ValueError("USearch requires entity_set | entity_call")
        _check_arguments(entity_arguments, {"name", "id"})
        entity_set = self._get_entity_set(entity_arguments["name"])
        entity_id = _string(entity_arguments["id"], "id")
        if entity_set.get(entity_id) is None:
            raise ValueError(f"unknown {entity_set.name} entity: {entity_id}")

        arguments = stages[1][1]
        _check_arguments(
            arguments,
            {"link", "case_id", "time_range", "operation"},
            {"data_name", "where", "group_by", "limit"},
        )
        data_link = self._get_data_link(arguments["link"])
        if data_link.entity_set is not entity_set:
            raise ValueError(
                f"DataLink {data_link.name!r} belongs to "
                f"{data_link.entity_set.name}, not {entity_set.name}"
            )

        selector = dict(data_link.selector(entity_id))
        where = arguments.get("where", {})
        if not isinstance(where, Mapping):
            raise ValueError("where must be a mapping")
        where = dict(where)
        overlap = set(selector) & set(where)
        if overlap:
            raise ValueError(
                f"where cannot override DataLink selector fields: {sorted(overlap)}"
            )

        operation = _string(arguments["operation"], "operation")
        source, metric_warning, metric_type = self._resolve_source_and_metric(
            data_link,
            selector,
            arguments.get("data_name"),
            operation,
            where,
        )
        time_range = arguments["time_range"]
        if not isinstance(time_range, list) or len(time_range) != 2:
            raise ValueError("time_range must be [start_time, end_time]")

        filters = {**selector, **where}
        data_name = arguments.get("data_name")
        if data_name is not None:
            filters["metric_name"] = data_name
        plan = {
            "source": source,
            "case_id": _string(arguments["case_id"], "case_id"),
            "start_time": time_range[0],
            "end_time": time_range[1],
            "filters": filters,
            "operation": operation,
            "group_by": arguments.get("group_by", []),
            "limit": arguments.get("limit", 100),
        }
        normalized_plan = self._executor._validate_plan(plan)
        warnings = [metric_warning] if metric_warning else []
        return {
            "search": "USearch",
            "plan": normalized_plan,
            "operation": operation,
            "warnings": warnings,
            "descriptor": _PipelineDescriptor(
                "USearch",
                "entity_call",
                entity_set=entity_set.name,
                entity_id=entity_id,
                data_link=data_link.name,
                dataset=data_link.data_set.name,
                data_name=data_name,
                metric_type=metric_type,
                case_id=normalized_plan["case_id"],
                time_range=(
                    normalized_plan["start_time"],
                    normalized_plan["end_time"],
                ),
                operation=normalized_plan["operation"],
                selector=_freeze_mapping(selector),
                where=_freeze_mapping(where),
                group_by=tuple(normalized_plan["group_by"]),
                limit=normalized_plan["limit"],
            ),
        }

    def _resolve_source_and_metric(
        self,
        data_link: DataLink,
        selector: Mapping[str, str],
        data_name: Any,
        operation: str,
        where: Mapping[str, Any],
    ) -> tuple[str, str | None, str | None]:
        dataset_name = data_link.data_set.name
        if dataset_name != "Metric":
            if data_name is not None:
                raise ValueError(f"data_name is allowed only for Metric, not {dataset_name}")
            if operation not in _NON_METRIC_OPERATIONS[dataset_name]:
                raise ValueError(
                    f"operation {operation!r} is invalid for {dataset_name}"
                )
            return _SOURCE_BY_DATASET[dataset_name], None, None

        if data_name is None:
            raise ValueError("Metric entity_call requires data_name")
        data_name = _string(data_name, "data_name")
        if "metric_name" in where or "metric_family" in where:
            raise ValueError("where cannot contain metric_name or metric_family")
        if "kpi_name" in where:
            _validate_kpi_name_filter(data_name, where["kpi_name"])
        description = data_link.data_set.describe(data_name)
        metric_type = description.get("metric_type")
        if metric_type not in {"counter", "gauge"}:
            raise ValueError(f"{data_name!r} is not a Metric definition")
        allowed = _COUNTER_OPERATIONS if metric_type == "counter" else _GAUGE_OPERATIONS
        if operation not in allowed:
            raise ValueError(
                f"operation {operation!r} is invalid for {metric_type} metric {data_name!r}"
            )

        family = selector.get("metric_family")
        expected_scope = {
            "container": "ServiceInstance",
            "istio": "Service calls relation",
        }.get(family)
        if description.get("entity_scope") != expected_scope:
            raise ValueError(
                f"metric {data_name!r} does not belong to {family!r} family"
            )
        try:
            source = _SOURCE_BY_METRIC_FAMILY[family]
        except KeyError as error:
            raise ValueError(f"unknown Metric family on DataLink {data_link.name!r}") from error
        warning = (
            "projected_metric_series_rate_is_approximate"
            if operation in {"delta", "rate"}
            else None
        )
        return source, warning, metric_type

    def _prepare_graph(
        self,
        entity_arguments: Mapping[str, Any],
        stages: list[tuple[str, dict[str, Any]]],
    ) -> dict[str, Any]:
        _check_arguments(entity_arguments, {"name"}, {"id"})
        entity_set = self._get_entity_set(entity_arguments["name"])
        entity_id = entity_arguments.get("id")
        if entity_id is not None:
            entity_id = _string(entity_id, "id")
            if entity_set.get(entity_id) is None:
                raise ValueError(f"unknown {entity_set.name} entity: {entity_id}")

        if len(stages) == 1:
            return {
                "search": "GSearch",
                "action": "entities",
                "entity_set": entity_set,
                "entity_id": entity_id,
                "descriptor": _PipelineDescriptor(
                    "GSearch", "entities", entity_set=entity_set.name,
                    entity_id=entity_id,
                ),
            }
        if len(stages) != 2 or stages[1][0] != "relation_call":
            raise ValueError("GSearch accepts entity_set or entity_set | relation_call")
        if entity_id is None:
            raise ValueError("relation_call requires an entity id")

        arguments = stages[1][1]
        _check_arguments(arguments, {"link", "direction"}, {"depth"})
        link = self._get_entity_set_link(arguments["link"])
        direction = _string(arguments["direction"], "direction")
        if direction not in {"out", "in", "both"}:
            raise ValueError("direction must be 'out', 'in', or 'both'")
        depth = arguments.get("depth", 1)
        if not isinstance(depth, int) or isinstance(depth, bool) or depth not in {1, 2}:
            raise ValueError("depth must be 1 or 2")
        _validate_graph_endpoint(entity_set, link, direction)
        return {
            "search": "GSearch",
            "action": "relation",
            "entity_set": entity_set,
            "entity_id": entity_id,
            "link": link,
            "direction": direction,
            "depth": depth,
            "descriptor": _PipelineDescriptor(
                "GSearch",
                "relation",
                entity_set=entity_set.name,
                entity_id=entity_id,
                relation=link.name,
                direction=direction,
                depth=depth,
            ),
        }

    def _execute_meta(self, prepared: Mapping[str, Any]) -> dict[str, Any]:
        action = prepared["action"]
        if action == "entity_set":
            entity_set = prepared["object"]
            result = {
                "name": entity_set.name,
                "id_field": entity_set.id_field,
                "data_links": [link.name for link in entity_set.data_links],
            }
        elif action == "entity_set_link":
            link = prepared["object"]
            result = {
                "name": link.name,
                "left_entity_set": link.left_entity_set.name,
                "right_entity_set": link.right_entity_set.name,
            }
        elif action == "dataset":
            result = prepared["description"]
        else:
            link = prepared["object"]
            result = {
                "name": link.name,
                "entity_set": link.entity_set.name,
                "dataset": link.data_set.name,
            }
        return {"search": "MetaSearch", "result": result, "warnings": []}

    def _execute_graph(self, prepared: Mapping[str, Any]) -> dict[str, Any]:
        if prepared["action"] == "entities":
            entity_set = prepared["entity_set"]
            entity_id = prepared["entity_id"]
            entities = (
                [dict(entity_set.get(entity_id))]
                if entity_id is not None
                else [dict(entity) for entity in entity_set]
            )
            return {
                "search": "GSearch",
                "result": {
                    "entity_set": entity_set.name,
                    "entities": entities,
                    "count": len(entities),
                },
                "warnings": [] if entities else ["no_data"],
            }

        link = prepared["link"]
        frontier = {prepared["entity_id"]}
        visited = set(frontier)
        layers = []
        for layer_depth in range(1, prepared["depth"] + 1):
            neighbors = {
                neighbor
                for entity_id in frontier
                for neighbor in link.neighbors(entity_id, prepared["direction"])
            }
            frontier = neighbors - visited
            layers.append({"depth": layer_depth, "entity_ids": sorted(frontier)})
            visited.update(frontier)
            if not frontier:
                break
        result = {
            "start_id": prepared["entity_id"],
            "link": link.name,
            "direction": prepared["direction"],
            "depth": prepared["depth"],
            "layers": layers,
        }
        warnings = ["no_data"] if not layers or not layers[0]["entity_ids"] else []
        return {"search": "GSearch", "result": result, "warnings": warnings}

    def _get_entity_set(self, name: Any) -> EntitySet:
        name = _string(name, "name")
        try:
            return self._entity_sets[name]
        except KeyError as error:
            raise ValueError(f"unknown EntitySet: {name}") from error

    def _get_entity_set_link(self, name: Any) -> EntitySetLink:
        name = _string(name, "name")
        try:
            return self._entity_set_links[name]
        except KeyError as error:
            raise ValueError(f"unknown EntitySetLink: {name}") from error

    def _get_dataset(self, name: Any) -> DataSet:
        name = _string(name, "name")
        try:
            return self._datasets[name]
        except KeyError as error:
            raise ValueError(f"unknown DataSet: {name}") from error

    def _get_data_link(self, name: Any) -> DataLink:
        name = _string(name, "name")
        try:
            return self._data_links[name]
        except KeyError as error:
            raise ValueError(f"unknown DataLink: {name}") from error


def _parse_pipeline(pipeline: str) -> list[tuple[str, dict[str, Any]]]:
    if not isinstance(pipeline, str) or not pipeline.strip():
        raise ValueError("pipeline must be a non-empty string")
    if len(pipeline) > _MAX_PIPELINE_LENGTH:
        raise ValueError(f"pipeline exceeds {_MAX_PIPELINE_LENGTH} characters")
    try:
        expression = ast.parse(pipeline, mode="eval")
    except SyntaxError as error:
        raise ValueError(f"invalid U-SPL syntax: {error.msg}") from error
    if sum(1 for _ in ast.walk(expression)) > _MAX_AST_NODES:
        raise ValueError("pipeline is too complex")

    stages = []
    for node in _flatten_pipeline(expression.body):
        if not isinstance(node, ast.Call):
            raise ValueError("each pipeline stage must be a function call")
        if node.args:
            raise ValueError("U-SPL accepts keyword arguments only")
        if any(keyword.arg is None for keyword in node.keywords):
            raise ValueError("U-SPL does not accept **kwargs")
        names = [keyword.arg for keyword in node.keywords]
        if len(set(names)) != len(names):
            raise ValueError("duplicate U-SPL argument")
        name = _stage_name(node.func)
        arguments = {
            keyword.arg: _literal(keyword.value) for keyword in node.keywords
        }
        stages.append((name, arguments))
    return stages


def _flatten_pipeline(node: ast.AST) -> list[ast.AST]:
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return _flatten_pipeline(node.left) + _flatten_pipeline(node.right)
    return [node]


def _stage_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name) and node.id in {"entity_call", "relation_call"}:
        return node.id
    if (
        isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id in {"MetaSearch", "USearch", "GSearch"}
        and not node.attr.startswith("_")
    ):
        return f"{node.value.id}.{node.attr}"
    raise ValueError("unknown U-SPL stage")


def _literal(node: ast.AST) -> Any:
    try:
        value = ast.literal_eval(node)
    except (ValueError, TypeError, SyntaxError) as error:
        raise ValueError("U-SPL arguments must be literal values") from error
    _validate_literal(value)
    return value


def _validate_literal(value: Any) -> None:
    if value is None or isinstance(value, (str, int, bool)):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("U-SPL numeric values must be finite")
        return
    if isinstance(value, list):
        for item in value:
            _validate_literal(item)
        return
    if isinstance(value, dict):
        if not all(isinstance(key, str) for key in value):
            raise ValueError("U-SPL mapping keys must be strings")
        for item in value.values():
            _validate_literal(item)
        return
    raise ValueError("U-SPL supports only JSON-like literal values")


def _freeze_mapping(value: Mapping[str, Any]) -> tuple[tuple[str, Any], ...]:
    return tuple(sorted((key, _freeze_value(item)) for key, item in value.items()))


def _freeze_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        return _freeze_mapping(value)
    if isinstance(value, list):
        return tuple(_freeze_value(item) for item in value)
    return value


def _check_arguments(
    arguments: Mapping[str, Any],
    required: set[str],
    optional: set[str] | None = None,
) -> None:
    optional = optional or set()
    missing = required - set(arguments)
    if missing:
        raise ValueError(f"missing U-SPL arguments: {sorted(missing)}")
    unknown = set(arguments) - required - optional
    if unknown:
        raise ValueError(f"unknown U-SPL arguments: {sorted(unknown)}")


def _string(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{name} must be a non-empty string")
    return value


def _validate_graph_endpoint(
    entity_set: EntitySet,
    link: EntitySetLink,
    direction: str,
) -> None:
    if direction == "out" and entity_set is not link.left_entity_set:
        raise ValueError(f"{link.name!r} out traversal must start from {link.left_entity_set.name}")
    if direction == "in" and entity_set is not link.right_entity_set:
        raise ValueError(f"{link.name!r} in traversal must start from {link.right_entity_set.name}")
    if direction == "both" and entity_set not in {
        link.left_entity_set,
        link.right_entity_set,
    }:
        raise ValueError(f"{link.name!r} is not connected to {entity_set.name}")


def _validate_kpi_name_filter(data_name: str, value: Any) -> None:
    values = value if isinstance(value, list) else [value]
    if not values or not all(isinstance(item, str) for item in values):
        raise ValueError("kpi_name filter must contain string values")
    if any(item != data_name and not item.startswith(data_name + ".") for item in values):
        raise ValueError(f"kpi_name filter must belong to {data_name!r}")


def _is_no_data(result: Mapping[str, Any], operation: str) -> bool:
    if result["row_count"] == 0:
        return True
    if operation == "count":
        return all(row.get("value") == 0 for row in result["rows"])
    if operation in {"sum", "avg", "min", "max", "delta", "rate"}:
        return all(row.get("value") is None for row in result["rows"])
    return False


def _has_partial_null_groups(result: Mapping[str, Any], operation: str) -> bool:
    if operation not in {"sum", "avg", "min", "max", "delta", "rate"}:
        return False
    values = [row.get("value") for row in result["rows"]]
    return any(value is None for value in values) and any(
        value is not None for value in values
    )
