"""Local client management reads and scoped heartbeat ingestion."""

from typing import Literal
from uuid import NAMESPACE_URL, uuid5

from fastapi import Depends, FastAPI, Request, Response
from pydantic import UUID4, BaseModel, ConfigDict, Field

from security_engine.storage.admin_clients import list_clients, record_heartbeat

BROWSER_HEARTBEAT = "/api/browser-heartbeat"


class ExtensionHeartbeat(BaseModel):
    model_config = ConfigDict(extra="forbid")
    installation_id: UUID4
    version: str = Field(pattern=r"^[0-9]{1,5}(\.[0-9]{1,5}){0,3}$")
    protection: Literal["on", "off", "unknown"]


class ProxyHeartbeat(BaseModel):
    model_config = ConfigDict(extra="forbid")


def mount_client_routes(
    app: FastAPI,
    store,
    authenticate,
    authenticate_observer,
    parse_body,
    require_organization,
    reporting_organization: str,
):
    @app.get("/api/clients")
    def clients(organization_id: str = Depends(require_organization)):
        return list_clients(store, organization_id)

    @app.post(BROWSER_HEARTBEAT, dependencies=[Depends(authenticate_observer)])
    async def browser_heartbeat(request: Request):
        report = await parse_body(request, ExtensionHeartbeat, 512)
        # Bind each installation to its authenticated extension origin.
        identifier = str(
            uuid5(NAMESPACE_URL, f"{request.headers['origin']}/{report.installation_id}")
        )
        record_heartbeat(
            store,
            reporting_organization,
            "extension",
            identifier,
            version=report.version,
            protection=report.protection,
        )
        return Response(status_code=204)

    @app.post("/internal/proxy-heartbeat", dependencies=[Depends(authenticate)])
    async def proxy_heartbeat(request: Request):
        await parse_body(request, ProxyHeartbeat, 64)
        record_heartbeat(store, reporting_organization, "proxy", "local-web-proxy")
        return Response(status_code=204)
