"""
Add this lifespan handler to main.py if you want startup logs.
Already wired in main.py via the load_all_models() call.

This file is a reference — main.py imports from here.
"""
from contextlib import asynccontextmanager
from fastapi import FastAPI
from model_loader import load_all_models
import logging

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s"
)

@asynccontextmanager
async def lifespan(app: FastAPI):
    logging.getLogger(__name__).info("NexuzSOC — loading models...")
    load_all_models()
    logging.getLogger(__name__).info("All models loaded. API ready.")
    yield
    logging.getLogger(__name__).info("NexuzSOC — shutting down.")
