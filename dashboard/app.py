import os

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware

from dashboard.auth import create_initial_admin
from dashboard.config import Settings
from dashboard.database import init_db
from dashboard.routes import analytics, audit, auth, devices, overview, threats, trust
from dashboard.websocket import manager


def create_app() -> FastAPI:
    settings = Settings()

    app = FastAPI(
        title="SYMPACT Security Dashboard",
        description="USB/HID Security Monitoring Dashboard",
        version="1.0.0",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.include_router(auth.router)
    app.include_router(overview.router)
    app.include_router(devices.router)
    app.include_router(threats.router)
    app.include_router(trust.router)
    app.include_router(audit.router)
    app.include_router(analytics.router)

    @app.on_event("startup")
    def startup():
        init_db()
        create_initial_admin()

    @app.websocket("/ws")
    async def websocket_endpoint(websocket: WebSocket):
        client_id = f"{websocket.client.host}:{websocket.client.port}"
        await manager.connect(client_id, websocket)
        try:
            while True:
                data = await websocket.receive_text()
                if data == "ping":
                    await websocket.send_text("pong")
        except WebSocketDisconnect:
            manager.disconnect(client_id)

    @app.get("/api/health")
    def health_check():
        return {"status": "ok", "service": "sympact-dashboard"}

    return app


app = create_app()


if __name__ == "__main__":
    import uvicorn

    port = int(os.environ.get("SYMPACT_DASHBOARD_PORT", "8000"))
    uvicorn.run(app, host="0.0.0.0", port=port)
