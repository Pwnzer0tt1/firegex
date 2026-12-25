import asyncio
import importlib
import os
import traceback

import httpx
from fastapi.responses import FileResponse
from starlette.responses import StreamingResponse

from utils import DEBUG, ON_DOCKER, ROUTERS_DIR, list_files, safe_join
from utils.models import ResetRequest

REACT_BUILD_DIR: str = (
    ("../frontend/dist/" if os.path.isdir("../frontend/dist/") else "../frontend/build/")
    if not ON_DOCKER
    else "frontend/"
)
REACT_HTML_PATH: str = os.path.join(REACT_BUILD_DIR,"index.html")

async def frontend_debug_proxy(path):
    httpc = httpx.AsyncClient()
    try:
        req = httpc.build_request("GET",f"http://127.0.0.1:{os.getenv('F_PORT','5173')}/"+path)
        resp = await httpc.send(req, stream=True)
    except Exception:
        await httpc.aclose()
        raise

    async def _stream():
        try:
            # As it arrived: the headers going with it still say how it was encoded.
            async for chunk in resp.aiter_raw():
                yield chunk
        finally:
            await resp.aclose()
            await httpc.aclose()

    return StreamingResponse(_stream(), status_code=resp.status_code, headers=resp.headers)

async def react_deploy(path):
    file_request = safe_join(REACT_BUILD_DIR, path)
    if not os.path.isfile(file_request):
        return FileResponse(REACT_HTML_PATH, media_type='text/html')
    else:
        return FileResponse(file_request)

def frontend_deploy(app):
    @app.get("/{full_path:path}", include_in_schema=False)
    async def catch_all(full_path:str):
        if DEBUG:
            try:
                return await frontend_debug_proxy(full_path)
            except Exception:
                return {"details":"Frontend not started at "+f"http://127.0.0.1:{os.getenv('F_PORT','5173')}"}
        else:
            return await react_deploy(full_path)
        
def load_routers(app):
    """Mount every module in `routers/` under its own name, and return what they do
    together: `reset`, `startup` and `shutdown`, each an async function of the module's."""
    modules = []
    for name in sorted(f[:-3] for f in list_files(ROUTERS_DIR)
                       if f.endswith(".py") and f != "__init__.py"):
        try:
            module = importlib.import_module(f"routers.{name}")
        except Exception as e:
            traceback.print_exc()
            print(f"Router {name} failed to load: {e}")
            continue
        app.include_router(module.app, prefix=f"/{name}", tags=[name])
        modules.append(module)

    async def reset(params: ResetRequest):
        await asyncio.gather(*(module.reset(params) for module in modules))

    async def startup():
        await asyncio.gather(*(module.startup() for module in modules))

    async def shutdown():
        await asyncio.gather(*(module.shutdown() for module in modules))

    return reset, startup, shutdown
