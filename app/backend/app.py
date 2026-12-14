"""
LogixPay-API - Backend de Liquidacion y Trazabilidad de Carga (FinLogix Austral SpA)

Controles de seguridad aplicados en el codigo:
  - Ninguna credencial en el codigo: usuario/clave y llave de firma JWT se leen en
    tiempo de ejecucion desde AWS Secrets Manager (NIST IA-5, SC-28).
  - Las credenciales AWS NO estan en el contenedor: boto3 usa el rol IAM de la
    instancia (IAM Instance Profile) via IMDSv2 (NIST AC-6).
  - Endpoint protegido con token JWT firmado (HS256) y de vida corta (NIST AC-3, IA-2).
  - Registro de eventos de autenticacion en formato JSON (NIST AU-2, AU-3).
"""
import datetime
import hmac
import json
import logging
import os
import sys
import time
from functools import wraps

import boto3
import jwt
from flask import Flask, g, jsonify, request

# ---------------------------------------------------------------------------
# Configuracion (solo identificadores, nunca valores secretos)
# ---------------------------------------------------------------------------
REGION = os.environ.get("AWS_REGION", "us-east-1")
CREDENTIALS_SECRET_ARN = os.environ.get("APP_CREDENTIALS_SECRET_ARN", "")
JWT_SECRET_ARN = os.environ.get("JWT_SECRET_ARN", "")
INSTANCE_ID = os.environ.get("INSTANCE_ID", "local")
AVAILABILITY_ZONE = os.environ.get("AVAILABILITY_ZONE", "local")
TOKEN_TTL_SECONDS = int(os.environ.get("TOKEN_TTL_SECONDS", "900"))  # 15 minutos
SECRET_CACHE_SECONDS = 300
JWT_ISSUER = "logixpay-api"

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024  # limita el tamano de las peticiones
app.json.sort_keys = False

# Logs estructurados en JSON hacia stdout (los recoge Docker)
logger = logging.getLogger("logixpay")
logger.setLevel(logging.INFO)
_handler = logging.StreamHandler(sys.stdout)
_handler.setFormatter(logging.Formatter("%(message)s"))
logger.addHandler(_handler)


def audit(event, **fields):
    record = {
        "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "event": event,
        "instance_id": INSTANCE_ID,
        "az": AVAILABILITY_ZONE,
        "source_ip": request.headers.get("X-Forwarded-For", request.remote_addr),
    }
    record.update(fields)
    logger.info(json.dumps(record))


# ---------------------------------------------------------------------------
# Lectura de secretos desde AWS Secrets Manager (con cache corto)
# ---------------------------------------------------------------------------
_secret_cache = {}


def get_secret(secret_arn):
    if not secret_arn:
        raise RuntimeError("ARN de secreto no configurado")
    cached = _secret_cache.get(secret_arn)
    if cached and time.time() - cached[0] < SECRET_CACHE_SECONDS:
        return cached[1]
    client = boto3.client("secretsmanager", region_name=REGION)
    value = json.loads(client.get_secret_value(SecretId=secret_arn)["SecretString"])
    _secret_cache[secret_arn] = (time.time(), value)
    return value


def jwt_key():
    return get_secret(JWT_SECRET_ARN)["signing_key"]


# ---------------------------------------------------------------------------
# Datos de ejemplo (en produccion vendrian de una base de datos)
# ---------------------------------------------------------------------------
LIQUIDACIONES = [
    {"id": "LQ-2026-0001", "guia_despacho": "GD-884512", "transportista": "Transportes Biobio Ltda.",
     "cliente": "Agroindustrial Malleco SpA", "monto_clp": 1850000, "estado": "PAGADA"},
    {"id": "LQ-2026-0002", "guia_despacho": "GD-884533", "transportista": "Fletes Cautin SpA",
     "cliente": "Forestal Araucania S.A.", "monto_clp": 2420500, "estado": "AUTORIZADA"},
    {"id": "LQ-2026-0003", "guia_despacho": "GD-884560", "transportista": "Logistica Sur Express",
     "cliente": "Distribuidora Temuco Ltda.", "monto_clp": 975300, "estado": "EN_VALIDACION"},
]


# ---------------------------------------------------------------------------
# Control de acceso: decorador que exige un JWT valido
# ---------------------------------------------------------------------------
def require_token(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        header = request.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            audit("access_denied", reason="missing_token", path=request.path)
            return jsonify(error="Token requerido"), 401
        token = header.split(" ", 1)[1]
        try:
            claims = jwt.decode(token, jwt_key(), algorithms=["HS256"], issuer=JWT_ISSUER,
                                options={"require": ["exp", "iat", "sub"]})
        except jwt.ExpiredSignatureError:
            audit("access_denied", reason="expired_token", path=request.path)
            return jsonify(error="Token expirado"), 401
        except jwt.InvalidTokenError:
            audit("access_denied", reason="invalid_token", path=request.path)
            return jsonify(error="Token invalido"), 401
        except Exception:  # error al leer el secreto
            logger.exception("Error validando token")
            return jsonify(error="Servicio de autenticacion no disponible"), 503
        g.user = claims["sub"]
        return view(*args, **kwargs)
    return wrapper


# ---------------------------------------------------------------------------
# Rutas
# ---------------------------------------------------------------------------
@app.get("/health")
def health():
    # Chequeo de salud para el Application Load Balancer.
    # Incluye la AZ para evidenciar el balanceo/failover en las pruebas.
    return jsonify(status="ok", service="logixpay-api", instance_id=INSTANCE_ID, az=AVAILABILITY_ZONE)


@app.post("/api/v1/auth/login")
def login():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", ""))
    password = str(data.get("password", ""))
    try:
        creds = get_secret(CREDENTIALS_SECRET_ARN)
        key = jwt_key()
    except Exception:
        logger.exception("No se pudo leer Secrets Manager")
        return jsonify(error="Servicio de autenticacion no disponible"), 503

    user_ok = hmac.compare_digest(username.encode(), creds["username"].encode())
    pass_ok = hmac.compare_digest(password.encode(), creds["password"].encode())
    if not (user_ok and pass_ok):
        audit("login_failed", username=username[:64])
        return jsonify(error="Credenciales invalidas"), 401

    now = datetime.datetime.now(datetime.timezone.utc)
    token = jwt.encode(
        {"sub": username, "role": "operador", "iss": JWT_ISSUER, "iat": now,
         "exp": now + datetime.timedelta(seconds=TOKEN_TTL_SECONDS)},
        key, algorithm="HS256")
    audit("login_success", username=username)
    return jsonify(access_token=token, token_type="Bearer", expires_in=TOKEN_TTL_SECONDS)


@app.get("/api/v1/liquidaciones")
@require_token
def liquidaciones():
    audit("data_access", resource="liquidaciones", user=g.user)
    return jsonify(usuario=g.user, atendido_por={"instance_id": INSTANCE_ID, "az": AVAILABILITY_ZONE},
                   total=len(LIQUIDACIONES), liquidaciones=LIQUIDACIONES)


@app.errorhandler(404)
def not_found(_):
    return jsonify(error="Recurso no encontrado"), 404


@app.errorhandler(405)
def method_not_allowed(_):
    return jsonify(error="Metodo no permitido"), 405


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Frame-Options"] = "DENY"
    return response


if __name__ == "__main__":  # solo para pruebas locales
    app.run(host="127.0.0.1", port=5000)
