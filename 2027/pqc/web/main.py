import secrets
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from models import (
    DecapsulationRequest,
    DecapsulationResponse,
    EncapsulationRequest,
    EncapsulationResponse,
    KeyGenRequest,
    KeyGenResponse,
)
from operations import RunError, artifact, decap, encap, keygen

ROOT = Path(__file__).resolve().parent
FRONTEND = ROOT / "frontend"

app = FastAPI(
    title="ML-KEM FIPS 203",
    description="Browser interface for the ML-KEM FIPS 203 standard implementation.",
    version="0.1.0",
)
app.mount("/static", StaticFiles(directory=FRONTEND / "static"), name="static")
templates = Jinja2Templates(directory=FRONTEND / "templates")
chat_rooms: dict[str, dict[str, WebSocket]] = {}


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return templates.TemplateResponse(request, "index.html")


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.get("/chat", response_class=HTMLResponse)
async def chat(request: Request):
    return templates.TemplateResponse(request, "chat.html")


@app.get("/api/chat/session")
async def create_chat_session():
    return {"session_id": secrets.token_urlsafe(9)}


async def relay(room: dict[str, WebSocket], message: dict, exclude: str | None = None):
    for name, socket in list(room.items()):
        if name != exclude:
            await socket.send_json(message)


@app.websocket("/ws/chat/{session_id}")
async def chat_socket(websocket: WebSocket, session_id: str, role: str):
    if role not in {"alice", "bob"}:
        await websocket.close(code=1008)
        return

    room = chat_rooms.setdefault(session_id, {})
    if role in room:
        await websocket.close(code=1008)
        return

    await websocket.accept()
    room[role] = websocket
    await websocket.send_json({"type": "connected", "role": role, "peer_present": len(room) == 2})
    if len(room) == 2:
        await relay(room, {"type": "peer_joined"})

    try:
        while True:
            message = await websocket.receive_json()
            if message.get("type") not in {"kem_ek", "kem_stage", "kem_ct", "kem_ready"}:
                continue
            await relay(room, message, exclude=role)
    except WebSocketDisconnect:
        room.pop(role, None)
        if room:
            await relay(room, {"type": "peer_left"})
        else:
            chat_rooms.pop(session_id, None)


@app.post("/api/keygen/run", response_model=KeyGenResponse)
async def run_keygen(request: KeyGenRequest):
    try:
        return KeyGenResponse(**await keygen(request))
    except RunError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail="Key generation failed.") from exc


@app.get("/api/keygen/download/{run_id}/{name}")
async def download_key(run_id: str, name: str):
    if name not in {"ek", "dk"}:
        raise HTTPException(status_code=404, detail="Unknown key artifact.")
    path = artifact(run_id, name)
    if path is None:
        raise HTTPException(status_code=404, detail="Key artifact not found.")
    return FileResponse(path, media_type="application/octet-stream", filename=path.name)


@app.post("/api/operations/encapsulate", response_model=EncapsulationResponse)
async def run_encap(request: EncapsulationRequest):
    try:
        return EncapsulationResponse(**await encap(request))
    except RunError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail="Encapsulation failed.") from exc


@app.post("/api/operations/decapsulate", response_model=DecapsulationResponse)
async def run_decap(request: DecapsulationRequest):
    try:
        return DecapsulationResponse(**await decap(request))
    except RunError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail="Decapsulation failed.") from exc


@app.get("/api/operations/download/{run_id}/{name}")
async def download_operation(run_id: str, name: str):
    path = artifact(run_id, name)
    if path is None or name in {"ek", "dk"}:
        raise HTTPException(status_code=404, detail="Artifact not found.")
    return FileResponse(path, media_type="application/octet-stream", filename=path.name)
