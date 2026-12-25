import logging
import os
import time
import uuid
from contextlib import asynccontextmanager
from typing import List, Optional

import psycopg2
from psycopg2.extras import RealDictCursor
from fastapi import FastAPI, HTTPException, Request, status
from fastapi.responses import PlainTextResponse
from passlib.context import CryptContext
from pydantic import BaseModel, Field
from prometheus_client import Counter, Histogram, generate_latest, CONTENT_TYPE_LATEST

# ------------------------------------------------------------------------------
# Logging Configuration
# ------------------------------------------------------------------------------
logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format='{"timestamp":"%(asctime)s","level":"%(levelname)s","message":"%(message)s"}',
)
logger = logging.getLogger("devsecops-api")

# ------------------------------------------------------------------------------
# Security & Metrics
# ------------------------------------------------------------------------------
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

REQUEST_COUNT = Counter(
    "http_requests_total",
    "Total HTTP requests",
    ["method", "endpoint", "status_code"],
)
REQUEST_LATENCY = Histogram(
    "http_request_duration_seconds",
    "HTTP request latency in seconds",
    ["method", "endpoint"],
)

# ------------------------------------------------------------------------------
# Database Helper
# ------------------------------------------------------------------------------
DATABASE_URL = os.getenv("DATABASE_URL")

# Lightweight in-memory fallback for local unit testing without Postgres
_in_memory_users = {}
_in_memory_products = [
    {"id": 1, "name": "Cloud Starter Kit", "price": 1999.0},
    {"id": 2, "name": "Kubernetes Field Guide", "price": 899.0},
]


def get_db_connection():
    if not DATABASE_URL:
        return None
    return psycopg2.connect(DATABASE_URL, cursor_factory=RealDictCursor)


def init_db():
    conn = get_db_connection()
    if conn is None:
        logger.info("DATABASE_URL not set; running with in-memory store.")
        return
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS users (
                        id SERIAL PRIMARY KEY,
                        username VARCHAR(100) UNIQUE NOT NULL,
                        password_hash TEXT NOT NULL,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    );
                    CREATE TABLE IF NOT EXISTS products (
                        id SERIAL PRIMARY KEY,
                        name VARCHAR(150) NOT NULL,
                        price NUMERIC(10, 2) NOT NULL
                    );
                    """
                )
                cur.execute("SELECT COUNT(*) AS cnt FROM products;")
                if cur.fetchone()["cnt"] == 0:
                    cur.executemany(
                        "INSERT INTO products (name, price) VALUES (%s, %s);",
                        [
                            ("Cloud Starter Kit", 1999.0),
                            ("Kubernetes Field Guide", 899.0),
                        ],
                    )
        logger.info("Database initialized successfully.")
    finally:
        conn.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(title="AWS EKS DevSecOps API", version="1.0.0", lifespan=lifespan)


# ------------------------------------------------------------------------------
# Middleware: Request ID + Prometheus Metrics
# ------------------------------------------------------------------------------
@app.middleware("http")
async def add_observability(request: Request, call_next):
    request_id = request.headers.get("X-Request-ID", str(uuid.uuid4()))
    start_time = time.time()

    response = await call_next(request)
    duration = time.time() - start_time

    response.headers["X-Request-ID"] = request_id
    endpoint = request.url.path

    REQUEST_COUNT.labels(
        method=request.method,
        endpoint=endpoint,
        status_code=response.status_code,
    ).inc()
    REQUEST_LATENCY.labels(method=request.method, endpoint=endpoint).observe(duration)

    logger.info(
        f"request_id={request_id} method={request.method} "
        f"path={endpoint} status={response.status_code} duration={duration:.4f}s"
    )
    return response


# ------------------------------------------------------------------------------
# Schemas
# ------------------------------------------------------------------------------
class UserCreate(BaseModel):
    username: str = Field(..., min_length=3, max_length=100)
    password: str = Field(..., min_length=6)


class ProductOut(BaseModel):
    id: int
    name: str
    price: float


# ------------------------------------------------------------------------------
# Routes
# ------------------------------------------------------------------------------
@app.get("/health", tags=["Health"])
def health_check():
    """Readiness/Liveness probe endpoint."""
    db_status = "in-memory"
    conn = get_db_connection()
    if conn is not None:
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT 1;")
            db_status = "connected"
        except Exception as exc:
            logger.error(f"Database health check failed: {exc}")
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Database unavailable",
            )
        finally:
            conn.close()
    return {"status": "ok", "database": db_status}


@app.get("/metrics", tags=["Observability"])
def metrics():
    """Expose Prometheus metrics."""
    return PlainTextResponse(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.get("/api/products", response_model=List[ProductOut], tags=["Products"])
def list_products():
    conn = get_db_connection()
    if conn is None:
        return _in_memory_products
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT id, name, price FROM products ORDER BY id;")
            return cur.fetchall()
    finally:
        conn.close()


@app.post("/api/users", status_code=status.HTTP_201_CREATED, tags=["Auth"])
def register_user(payload: UserCreate):
    password_hash = pwd_context.hash(payload.password)
    conn = get_db_connection()
    if conn is None:
        if payload.username in _in_memory_users:
            raise HTTPException(status_code=409, detail="Username already exists")
        _in_memory_users[payload.username] = password_hash
        return {"message": "User registered successfully", "username": payload.username}

    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO users (username, password_hash) VALUES (%s, %s);",
                    (payload.username, password_hash),
                )
        return {"message": "User registered successfully", "username": payload.username}
    except psycopg2.IntegrityError:
        raise HTTPException(status_code=409, detail="Username already exists")
    finally:
        conn.close()


@app.post("/api/login", tags=["Auth"])
def login(payload: UserCreate):
    conn = get_db_connection()
    stored_hash: Optional[str] = None
    if conn is None:
        stored_hash = _in_memory_users.get(payload.username)
    else:
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT password_hash FROM users WHERE username = %s;",
                    (payload.username,),
                )
                row = cur.fetchone()
                stored_hash = row["password_hash"] if row else None
        finally:
            conn.close()

    if not stored_hash or not pwd_context.verify(payload.password, stored_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )
    return {"message": "Login successful", "username": payload.username}
