"""MCP stdio boundary exposing only the five V1 PaaS tools."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from mcp.server import MCPServer
from mcp.types import ToolAnnotations
from pydantic import Field

from .paas import PaaSTools


IncidentId = Annotated[
    str,
    Field(
        min_length=1,
        pattern=r"\S",
        description="Incident ID supplied by the current Alert/Incident.",
    ),
]
EntityId = Annotated[
    str,
    Field(
        min_length=1,
        pattern=r"\S",
        description=(
            "Canonical service_id for Service or cmdb_id for ServiceInstance, "
            "normally taken from system overview."
        ),
    ),
]
ServiceId = Annotated[
    str,
    Field(
        min_length=1,
        pattern=r"\S",
        description="Canonical Service ID from system overview.",
    ),
]
OptionalShortText = Annotated[
    str | None,
    Field(min_length=1, max_length=200, pattern=r"\S"),
]

EntityType = Literal["Service", "ServiceInstance"]
MetricSignal = Literal["all", "cpu", "memory", "traffic", "latency", "errors"]
Relation = Literal["contains", "calls"]
Direction = Literal["in", "out", "both"]

_READ_ONLY = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    open_world_hint=False,
)


def build_server(paas: PaaSTools | None = None) -> MCPServer:
    """Build the closed-world MCP server; dependency injection is for tests only."""

    server = MCPServer(
        "umodel-aiopsarena",
        instructions=(
            "Closed-world, read-only AIOpsArena investigation tools. Results are "
            "Incident-window evidence, not root-cause conclusions. Always inspect "
            "status, coverage, and warnings. U-SPL and storage details remain internal."
        ),
    )
    paas_instance = paas

    def get_paas() -> PaaSTools:
        nonlocal paas_instance
        if paas_instance is None:
            paas_instance = PaaSTools()
        return paas_instance

    @server.tool(
        title="Analyze system overview",
        annotations=_READ_ONLY,
        structured_output=True,
    )
    async def analyze_system_overview(incident_id: IncidentId) -> dict[str, Any]:
        """Return the deterministic Incident bootstrap: complete topology plus fixed CPU, memory, and RPC facts. Use once at Incident start. This reports evidence and coverage, not anomalies or root causes."""

        return get_paas().analyze_system_overview(incident_id)

    @server.tool(
        title="Analyze metrics",
        annotations=_READ_ONLY,
        structured_output=True,
    )
    async def analyze_metrics(
        incident_id: IncidentId,
        entity_type: Annotated[EntityType, Field(description="UModel entity kind.")],
        entity_id: EntityId,
        signal: Annotated[
            MetricSignal,
            Field(description="Metric investigation focus, not a metric name."),
        ] = "all",
    ) -> dict[str, Any]:
        """Investigate metric evidence for one Service or ServiceInstance in the Incident. signal is an investigation focus, not a metric name or anomaly label. Returns host-grounded evidence with coverage and warnings."""

        return get_paas().analyze_metrics(
            incident_id,
            entity_type,
            entity_id,
            signal,
        )

    @server.tool(
        title="Analyze error logs",
        annotations=_READ_ONLY,
        structured_output=True,
    )
    async def analyze_error_logs(
        incident_id: IncidentId,
        entity_type: Annotated[EntityType, Field(description="UModel entity kind.")],
        entity_id: EntityId,
        focus: Annotated[
            OptionalShortText,
            Field(
                description=(
                    "Optional 1-200 character log clue; omit for general "
                    "error-log inspection."
                )
            ),
        ] = None,
    ) -> dict[str, Any]:
        """Investigate error-relevant logs for one Service or ServiceInstance in the Incident. Raw log messages are redacted from the result; inspect coverage and truncation warnings."""

        return get_paas().analyze_error_logs(
            incident_id,
            entity_type,
            entity_id,
            focus,
        )

    @server.tool(
        title="Analyze traces",
        annotations=_READ_ONLY,
        structured_output=True,
    )
    async def analyze_traces(
        incident_id: IncidentId,
        service_id: ServiceId,
        trace_id: Annotated[
            OptionalShortText,
            Field(
                description=(
                    "Optional exact trace identifier; omit for Service-level "
                    "trace inspection."
                )
            ),
        ] = None,
    ) -> dict[str, Any]:
        """Investigate spans for one Service in the Incident. When trace_id is supplied it remains an exact filter. Trace and parent-span coverage may be incomplete."""

        return get_paas().analyze_traces(incident_id, service_id, trace_id)

    @server.tool(
        title="Analyze relation",
        annotations=_READ_ONLY,
        structured_output=True,
    )
    async def analyze_relation(
        incident_id: IncidentId,
        entity_type: Annotated[EntityType, Field(description="UModel entity kind.")],
        entity_id: EntityId,
        relation: Annotated[
            Relation,
            Field(
                description=(
                    "contains for deployment membership; calls for "
                    "Service-to-Service topology."
                )
            ),
        ],
        direction: Annotated[
            Direction,
            Field(description="out target-to-neighbor, in neighbor-to-target, both union."),
        ],
    ) -> dict[str, Any]:
        """Inspect contains deployment topology or calls Service topology relative to the target. Static calls topology is not Incident activity; window Istio evidence may also be returned."""

        return get_paas().analyze_relation(
            incident_id,
            entity_type,
            entity_id,
            relation,
            direction,
        )

    return server


mcp = build_server()


if __name__ == "__main__":
    mcp.run()
