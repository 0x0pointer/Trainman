"""The control daemon's HTTP API (FastAPI), published on host loopback only.

Every route except /health needs the service token. Routes that approve, widen, reopen a
tripped breaker, stop a run as an incident or sign off also need the operator passphrase
in the request body (FR-31, FR-39, FR-44). The passphrase cannot be set through this API.
"""
from __future__ import annotations

import asyncio
import contextlib
import os
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

from trainman import __version__
from trainman.report import keys
from trainman.sensor.link import SensorLink

from .netd_client import NetdClient
from .service import Service, ServiceError

REPORT_FILES = {"report.html": "text/html", "report.json": "application/json",
                "manifest.json": "application/json", "signoff.json": "application/json"}


class Attach(BaseModel):
    bridge: str
    subnets: list[str]
    target: str = ""
    start_path: str = "wizard"
    client: str | None = None
    model: str | None = None


class Propose(BaseModel):
    policy: str | dict
    source: str = "wizard"


class Approve(BaseModel):
    policy_hash: str
    passphrase: str = Field(repr=False)
    approver: str


class Sources(BaseModel):
    containers: list[dict] = []
    removed: list[str] = []


class Statements(BaseModel):
    events: list[dict]


class Pause(BaseModel):
    reason: str = "operator pause"
    by: str = "operator"


class Resume(BaseModel):
    decision: str
    passphrase: str = Field(repr=False)
    approver: str
    policy_hash: str | None = None


class Stop(BaseModel):
    passphrase: str = Field(repr=False)
    approver: str


class Seal(BaseModel):
    reason: str = "completed"


class Signoff(BaseModel):
    passphrase: str = Field(repr=False)
    reviewer: str
    verdict: str
    comment: str = ""
    decisions: list[dict] = []


def create_app(service: Service, *, run_background: bool = True, netd_events=None) -> FastAPI:
    @contextlib.asynccontextmanager
    async def lifespan(_app):
        tasks = []
        if run_background:
            tasks.append(asyncio.create_task(_ticker(service)))
            if netd_events is not None:
                tasks.append(asyncio.create_task(_consume(service, netd_events)))
        yield
        for t in tasks:
            t.cancel()

    app = FastAPI(title="Trainman control", version=__version__, lifespan=lifespan,
                  docs_url=None, redoc_url=None, openapi_url=None)

    def token(authorization: str | None = Header(default=None)) -> None:
        presented = authorization[7:] if authorization and authorization.startswith("Bearer ") else None
        if not service.auth.check_token(presented):
            raise HTTPException(401, "missing or wrong service token")

    @app.exception_handler(ServiceError)
    async def _service_error(_req: Request, exc: ServiceError):
        return JSONResponse({"error": exc.message}, status_code=exc.status)

    @app.get("/health")
    async def health():
        sensor = "absent"
        if service.sensor is not None:
            doc = service.sensor.status()
            sensor = "up" if doc and service.sensor.clock() - float(doc.get("ts", 0)) <= 3 else "down"
        return {"status": "ok" if service.watcher_healthy() and sensor != "down" else "degraded",
                "version": __version__, "watcher": "up" if service.watcher_healthy() else "down", "sensor": sensor,
                "passphrase_set": service.auth.passphrase_set(), "runs": len(service.runs)}

    @app.get("/v1/pubkey", dependencies=[Depends(token)])
    async def pubkey():
        return PlainTextResponse(keys.public_pem(service.key.public_key()).decode())

    @app.get("/v1/runs", dependencies=[Depends(token)])
    async def list_runs():
        return [service.status(r) for r in service.runs]

    @app.post("/v1/runs/{run_id}/attach", dependencies=[Depends(token)])
    async def attach(run_id: str, body: Attach):
        return await service.attach(run_id, body.bridge, body.subnets, target=body.target,
                                    start_path=body.start_path, client=body.client, model=body.model)

    @app.post("/v1/runs/{run_id}/policy", dependencies=[Depends(token)])
    async def propose(run_id: str, body: Propose):
        return await service.propose(run_id, body.policy, body.source)

    @app.post("/v1/runs/{run_id}/approve", dependencies=[Depends(token)])
    async def approve(run_id: str, body: Approve):
        return await service.approve(run_id, body.policy_hash, body.passphrase, body.approver)

    @app.post("/v1/runs/{run_id}/sources", dependencies=[Depends(token)])
    async def sources(run_id: str, body: Sources):
        return await service.register_sources(run_id, body.containers, body.removed)

    @app.post("/v1/runs/{run_id}/statements", dependencies=[Depends(token)])
    async def statements(run_id: str, body: Statements):
        return service.statements(run_id, body.events)

    @app.post("/v1/runs/{run_id}/pause", dependencies=[Depends(token)])
    async def pause(run_id: str, body: Pause):
        return await service.pause(run_id, body.reason, body.by)

    @app.post("/v1/runs/{run_id}/resume", dependencies=[Depends(token)])
    async def resume(run_id: str, body: Resume):
        return await service.resume(run_id, body.decision, body.passphrase, body.approver, body.policy_hash)

    @app.post("/v1/runs/{run_id}/stop", dependencies=[Depends(token)])
    async def stop(run_id: str, body: Stop):
        return await service.stop_incident(run_id, body.passphrase, body.approver)

    @app.post("/v1/runs/{run_id}/seal", dependencies=[Depends(token)])
    async def seal(run_id: str, body: Seal):
        return await service.seal(run_id, body.reason)

    @app.post("/v1/runs/{run_id}/detach", dependencies=[Depends(token)])
    async def detach(run_id: str):
        return await service.detach(run_id)

    @app.get("/v1/runs/{run_id}/status", dependencies=[Depends(token)])
    async def status(run_id: str):
        return service.status(run_id)

    @app.get("/v1/runs/{run_id}/report/{name}", dependencies=[Depends(token)])
    async def report(run_id: str, name: str):
        if name not in REPORT_FILES:
            raise HTTPException(404, "no such report file")
        run = service._run(run_id)
        path = run.dir / "report" / name
        if not path.exists():
            raise HTTPException(404, "not sealed yet" if name != "signoff.json" else "not signed off yet")
        return FileResponse(path, media_type=REPORT_FILES[name])

    @app.post("/v1/runs/{run_id}/signoff", dependencies=[Depends(token)])
    async def signoff(run_id: str, body: Signoff):
        return service.signoff(run_id, body.passphrase, body.reviewer, body.verdict, body.comment, body.decisions)

    return app


async def _ticker(service: Service) -> None:
    while True:
        await asyncio.sleep(1)
        try:
            for run in list(service.runs.values()):
                # The sensor's counters are read before the tick judges whether it is blind.
                await service.ingest_sensor(run)
                await service.ingest_dns(run)
            await service.tick()
            await service.apply_soft_pauses()
        except Exception as exc:  # the ticker must survive one bad run
            print(f"[trainman] tick failed: {type(exc).__name__}: {exc}", flush=True)


async def _consume(service: Service, events) -> None:
    async for ev in events:
        try:
            await service.handle_event(ev)
            if ev.get("ev") == "report" and ev.get("kind") == "v":
                await service.apply_soft_pauses()
        except Exception as exc:
            print(f"[trainman] event failed: {type(exc).__name__}: {exc}", flush=True)


def main() -> None:
    import uvicorn

    state = Path(os.environ.get("TRAINMAN_STATE", "/var/lib/trainman"))
    sock = Path(os.environ.get("TRAINMAN_NETD_SOCKET", state / "sock" / "netd.sock"))
    netd = NetdClient(sock)
    sensor_root = os.environ.get("TRAINMAN_SENSOR_STATE")
    sensor = SensorLink(Path(sensor_root)) if sensor_root else None
    service = Service(state, netd, image_digest=os.environ.get("TRAINMAN_IMAGE_DIGEST", "unknown"), sensor=sensor)
    print(f"[trainman] control {__version__}: passive sensor {'at ' + sensor_root if sensor else 'not installed'}",
          flush=True)
    app = create_app(service, netd_events=netd.events())
    uvicorn.run(app, host=os.environ.get("TRAINMAN_BIND", "127.0.0.1"),
                port=int(os.environ.get("TRAINMAN_PORT", "8765")), log_level="warning")
