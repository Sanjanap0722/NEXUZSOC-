from fastapi import FastAPI
import uvicorn

from startup import lifespan
from routers import predict

app = FastAPI(
    title="NexuzSOC Inference API",
    description="AI-driven SOC model inference service — 4 domain models",
    version="1.0.0",
    lifespan=lifespan,
)

app.include_router(predict.router)

@app.get("/health")
def health():
    return {"status": "ok", "service": "NexuzSOC Inference API"}

if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=False)
