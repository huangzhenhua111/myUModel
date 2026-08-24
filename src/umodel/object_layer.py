"""Minimal UModel object layer for the AIOpsArena V1 dataset."""

from __future__ import annotations

import csv
import json
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from typing import Any, Optional


Entity = Mapping[str, str]
Selector = dict[str, str]
Resolver = Callable[[Mapping[str, Any]], Optional[str]]


class EntitySet:
    __slots__ = ("name", "id_field", "data_links", "_entities")

    def __init__(self, name: str, id_field: str, entities: list[dict[str, str]]) -> None:
        self.name = name
        self.id_field = id_field
        self.data_links: tuple[DataLink, ...] = ()
        self._entities = {entity[id_field]: dict(entity) for entity in entities}
        if len(self._entities) != len(entities):
            raise ValueError(f"duplicate entity IDs in {name}")

    def __iter__(self) -> Iterator[Entity]:
        return iter(self._entities.values())

    def get(self, entity_id: str) -> Entity | None:
        return self._entities.get(entity_id)


class EntitySetLink:
    __slots__ = ("name", "left_entity_set", "right_entity_set", "edges")

    def __init__(
        self,
        name: str,
        left_entity_set: EntitySet,
        right_entity_set: EntitySet,
        edges: set[tuple[str, str]],
    ) -> None:
        self.name = name
        self.left_entity_set = left_entity_set
        self.right_entity_set = right_entity_set
        self.edges = tuple(sorted(edges))

    def neighbors(self, entity_id: str, direction: str) -> tuple[str, ...]:
        if direction == "out":
            return tuple(right for left, right in self.edges if left == entity_id)
        if direction == "in":
            return tuple(left for left, right in self.edges if right == entity_id)
        if direction == "both":
            values = {
                right if left == entity_id else left
                for left, right in self.edges
                if left == entity_id or right == entity_id
            }
            return tuple(sorted(values))
        raise ValueError("direction must be 'out', 'in', or 'both'")


class DataSet:
    __slots__ = ("name", "_descriptions")

    def __init__(self, name: str, descriptions: list[dict[str, Any]]) -> None:
        self.name = name
        self._descriptions = {item["name"]: dict(item) for item in descriptions}
        if len(self._descriptions) != len(descriptions):
            raise ValueError(f"duplicate data definitions in {name}")

    def describe(self, data_name: str) -> Mapping[str, Any]:
        try:
            return self._descriptions[data_name]
        except KeyError as error:
            raise KeyError(f"unknown {self.name} data: {data_name}") from error


class DataLink:
    __slots__ = ("name", "entity_set", "data_set", "_selector", "_resolver")

    def __init__(
        self,
        name: str,
        entity_set: EntitySet,
        data_set: DataSet,
        selector: Callable[[str], Selector],
        resolver: Resolver,
    ) -> None:
        self.name = name
        self.entity_set = entity_set
        self.data_set = data_set
        self._selector = selector
        self._resolver = resolver

    def selector(self, entity_id: str) -> Selector:
        if self.entity_set.get(entity_id) is None:
            raise KeyError(f"unknown {self.entity_set.name} entity: {entity_id}")
        return self._selector(entity_id)

    def resolve(self, row: Mapping[str, Any]) -> Entity | None:
        entity_id = self._resolver(row)
        if entity_id is None:
            return None
        return self.entity_set.get(entity_id)


def _load_contract(project_root: Path) -> dict[str, Any]:
    path = project_root / "config" / "aiopsarena-v1.json"
    with path.open(encoding="utf-8") as file:
        return json.load(file)


def _instance_from_container(row: Mapping[str, Any]) -> str | None:
    normalized = row.get("service_instance_id")
    if normalized:
        return str(normalized)
    _, separator, instance_id = str(row.get("cmdb_id", "")).partition(".")
    return instance_id if separator and instance_id else None


def _instance_from_log(row: Mapping[str, Any]) -> str | None:
    value = row.get("service_instance_id", row.get("cmdb_id"))
    return str(value) if value else None


def _service_from_trace(row: Mapping[str, Any]) -> str | None:
    value = row.get("service_id", row.get("cmdb_id"))
    return str(value) if value else None


def _istio_identity(row: Mapping[str, Any]) -> tuple[str, str, str] | None:
    reporter = row.get("reporter_instance_id")
    source = row.get("source_service_id")
    destination = row.get("destination_service_id")
    if reporter and source and destination:
        return str(reporter), str(source), str(destination)

    parts = str(row.get("cmdb_id", "")).split(".")
    if len(parts) != 4 or parts[1] not in {"source", "destination"}:
        return None
    return parts[0], parts[2], parts[3]


def _recover_calls(
    project_root: Path,
    contract: Mapping[str, Any],
    service_ids: set[str],
) -> set[tuple[str, str]]:
    aliases = contract["canonical"]["service_aliases"]
    metric_names = contract["relations"]["calls"]["evidence_metrics"]
    calls: set[tuple[str, str]] = set()

    for case in contract["cases"]:
        root = project_root / case["root"] / "metric" / "istio"
        for metric_name in metric_names:
            path = root / f"kpi_{metric_name}.csv"
            with path.open(newline="", encoding="utf-8") as file:
                for row in csv.DictReader(file):
                    identity = _istio_identity(row)
                    if identity is None or float(row["value"]) <= 0:
                        continue
                    _, source, destination = identity
                    source = aliases.get(source, source)
                    destination = aliases.get(destination, destination)
                    if source not in service_ids or destination not in service_ids:
                        raise ValueError(f"unknown calls endpoint: {source} -> {destination}")
                    if source != destination:
                        calls.add((source, destination))
    return calls


def _build_object_layer(
    project_root: Path | None = None,
) -> tuple[
    dict[str, EntitySet],
    dict[str, EntitySetLink],
    dict[str, DataSet],
    tuple[DataLink, ...],
]:
    """Internal construction helper; not part of the Object Layer query interface."""

    project_root = project_root or Path(__file__).resolve().parents[2]
    contract = _load_contract(project_root)
    inventory = contract["canonical"]["service_instances"]

    services = EntitySet(
        "Service",
        "service_id",
        [{"service_id": service_id} for service_id in inventory],
    )
    instances = EntitySet(
        "ServiceInstance",
        "cmdb_id",
        [
            {"cmdb_id": instance_id, "service_id": service_id}
            for service_id, instance_ids in inventory.items()
            for instance_id in instance_ids
        ],
    )
    entity_sets = {services.name: services, instances.name: instances}

    contains_edges = {
        (service_id, instance_id)
        for service_id, instance_ids in inventory.items()
        for instance_id in instance_ids
    }
    service_ids = {entity["service_id"] for entity in services}
    calls_edges = _recover_calls(project_root, contract, service_ids)
    entity_set_links = {
        "contains": EntitySetLink("contains", services, instances, contains_edges),
        "calls": EntitySetLink("calls", services, services, calls_edges),
    }

    metric_contract = contract["datasets"]["Metric"]
    metric_descriptions = metric_contract["raw_fields"] + metric_contract["metrics"]
    metric = DataSet("Metric", metric_descriptions)
    log = DataSet("Log", contract["datasets"]["Log"]["fields"])
    trace = DataSet("Trace", contract["datasets"]["Trace"]["fields"])
    datasets = {metric.name: metric, log.name: log, trace.name: trace}

    def service_from_instance(row: Mapping[str, Any], source: Resolver) -> str | None:
        instance_id = source(row)
        entity = instances.get(instance_id) if instance_id else None
        return entity["service_id"] if entity else None

    def istio_part(row: Mapping[str, Any], index: int) -> str | None:
        identity = _istio_identity(row)
        return identity[index] if identity else None

    data_links = (
        DataLink(
            "service_container_metric",
            services,
            metric,
            lambda entity_id: {"metric_family": "container", "service_id": entity_id},
            lambda row: service_from_instance(row, _instance_from_container),
        ),
        DataLink(
            "service_log",
            services,
            log,
            lambda entity_id: {"service_id": entity_id},
            lambda row: service_from_instance(row, _instance_from_log),
        ),
        DataLink(
            "service_trace",
            services,
            trace,
            lambda entity_id: {"service_id": entity_id},
            _service_from_trace,
        ),
        DataLink(
            "service_istio_source_metric",
            services,
            metric,
            lambda entity_id: {
                "metric_family": "istio",
                "reporter_role": "source",
                "source_service_id": entity_id,
            },
            lambda row: istio_part(row, 1),
        ),
        DataLink(
            "service_istio_destination_metric",
            services,
            metric,
            lambda entity_id: {
                "metric_family": "istio",
                "reporter_role": "destination",
                "destination_service_id": entity_id,
            },
            lambda row: istio_part(row, 2),
        ),
        DataLink(
            "instance_container_metric",
            instances,
            metric,
            lambda entity_id: {
                "metric_family": "container",
                "service_instance_id": entity_id,
            },
            _instance_from_container,
        ),
        DataLink(
            "instance_log",
            instances,
            log,
            lambda entity_id: {"service_instance_id": entity_id},
            _instance_from_log,
        ),
        DataLink(
            "instance_istio_reporter_metric",
            instances,
            metric,
            lambda entity_id: {
                "metric_family": "istio",
                "reporter_instance_id": entity_id,
            },
            lambda row: istio_part(row, 0),
        ),
    )
    services.data_links = data_links[:5]
    instances.data_links = data_links[5:]

    return entity_sets, entity_set_links, datasets, data_links
