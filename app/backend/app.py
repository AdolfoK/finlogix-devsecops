"""
LogixPay-API - Backend de Liquidacion y Trazabilidad de Carga (FinLogix Austral SpA)

Controles de seguridad aplicados en el codigo:
  - Identidad gestionada por Amazon Cognito: altas solo por el administrador,
    politica de contrasenas y grupos que actuan como roles (NIST AC-2, IA-2, IA-5).
  - Control de acceso por rol: transportistas y clientes ven solo sus liquidaciones,
    auditores ven todo; pedir datos de otro titular responde 403 (NIST AC-3, AC-6).
  - Tokens JWT RS256 emitidos por Cognito, verificados con sus llaves publicas (JWKS)
    y revocacion comprobada en cada solicitud (NIST AC-12).
  - El secreto del app client de Cognito se lee en ejecucion desde AWS Secrets Manager;
    las credenciales AWS vienen del rol de la instancia (NIST IA-5, AC-6).
  - Registro de eventos de autenticacion y acceso en formato JSON (NIST AU-2, AU-3).
"""
import base64
import datetime
import hashlib
import hmac
import json
import logging
import os
import sys
import time
from functools import wraps

import boto3
import jwt
from botocore.exceptions import ClientError
from flask import Flask, g, jsonify, request

# ---------------------------------------------------------------------------
# Configuracion (solo identificadores, nunca valores secretos)
# ---------------------------------------------------------------------------
REGION = os.environ.get("AWS_REGION", "us-east-1")
USER_POOL_ID = os.environ.get("COGNITO_USER_POOL_ID", "")
CLIENT_ID = os.environ.get("COGNITO_CLIENT_ID", "")
CLIENT_SECRET_ARN = os.environ.get("COGNITO_CLIENT_SECRET_ARN", "")
INSTANCE_ID = os.environ.get("INSTANCE_ID", "local")
AVAILABILITY_ZONE = os.environ.get("AVAILABILITY_ZONE", "local")
ISSUER = f"https://cognito-idp.{REGION}.amazonaws.com/{USER_POOL_ID}"
SECRET_CACHE_SECONDS = 300

ROLE_GROUPS = ("auditores", "transportistas", "clientes")

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024
app.json.sort_keys = False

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
# Clientes AWS y secretos
# ---------------------------------------------------------------------------
_clients = {}
_secret_cache = {}
_jwks_client = None


def aws(service):
    if service not in _clients:
        _clients[service] = boto3.client(service, region_name=REGION)
    return _clients[service]


def client_secret():
    cached = _secret_cache.get("client")
    if cached and time.time() - cached[0] < SECRET_CACHE_SECONDS:
        return cached[1]
    value = json.loads(aws("secretsmanager").get_secret_value(SecretId=CLIENT_SECRET_ARN)["SecretString"])
    _secret_cache["client"] = (time.time(), value["client_secret"])
    return value["client_secret"]


def secret_hash(username):
    digest = hmac.new(client_secret().encode(), (username + CLIENT_ID).encode(), hashlib.sha256).digest()
    return base64.b64encode(digest).decode()


def signing_key(token):
    global _jwks_client
    if _jwks_client is None:
        _jwks_client = jwt.PyJWKClient(f"{ISSUER}/.well-known/jwks.json", cache_keys=True)
    return _jwks_client.get_signing_key_from_jwt(token).key


# ---------------------------------------------------------------------------
# Datos de ejemplo (en produccion vendrian de una base de datos)
# ---------------------------------------------------------------------------
LIQUIDACIONES = [
    {"id": "LQ-2026-0001", "guia_despacho": "GD-884512", "transportista": "transportista01",
     "cliente": "cliente01", "monto_clp": 1850000, "estado": "PAGADA"},
    {"id": "LQ-2026-0002", "guia_despacho": "GD-884533", "transportista": "transportista02",
     "cliente": "cliente01", "monto_clp": 2420500, "estado": "AUTORIZADA"},
    {"id": "LQ-2026-0003", "guia_despacho": "GD-884560", "transportista": "transportista01",
     "cliente": "cliente02", "monto_clp": 975300, "estado": "EN_VALIDACION"},
    {"id": "LQ-2026-0004", "guia_despacho": "GD-884577", "transportista": "transportista02",
     "cliente": "cliente02", "monto_clp": 3105000, "estado": "PAGADA"},
]


# ---------------------------------------------------------------------------
# Control de acceso: token de Cognito valido, no revocado y con rol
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
            claims = jwt.decode(token, signing_key(token), algorithms=["RS256"], issuer=ISSUER,
                                options={"require": ["exp", "iat", "sub"], "verify_aud": False})
            if claims.get("token_use") != "access" or claims.get("client_id") != CLIENT_ID:
                raise jwt.InvalidTokenError("token_use/client_id")
        except jwt.ExpiredSignatureError:
            audit("access_denied", reason="expired_token", path=request.path)
            return jsonify(error="Token expirado"), 401
        except jwt.InvalidTokenError:
            audit("access_denied", reason="invalid_token", path=request.path)
            return jsonify(error="Token invalido"), 401
        except Exception:
            logger.exception("No se pudo verificar el token")
            return jsonify(error="Servicio de autenticacion no disponible"), 503
        # Revocacion: Cognito rechaza un token cerrado con GlobalSignOut
        try:
            aws("cognito-idp").get_user(AccessToken=token)
        except ClientError as e:
            if e.response["Error"]["Code"] == "NotAuthorizedException":
                audit("access_denied", reason="revoked_token", path=request.path, user=claims.get("username"))
                return jsonify(error="Token revocado"), 401
            logger.exception("Error consultando Cognito")
            return jsonify(error="Servicio de autenticacion no disponible"), 503
        except Exception:
            logger.exception("Error consultando Cognito")
            return jsonify(error="Servicio de autenticacion no disponible"), 503
        g.user = claims.get("username", "")
        g.groups = [x for x in claims.get("cognito:groups", []) if x in ROLE_GROUPS]
        g.token = token
        return view(*args, **kwargs)
    return wrapper


# ---------------------------------------------------------------------------
# Rutas
# ---------------------------------------------------------------------------
@app.get("/health")
def health():
    return jsonify(status="ok", service="logixpay-api", instance_id=INSTANCE_ID, az=AVAILABILITY_ZONE)


@app.post("/api/v1/auth/login")
def login():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", ""))[:128]
    password = str(data.get("password", ""))[:256]
    if not username or not password:
        return jsonify(error="Credenciales invalidas"), 401
    try:
        resp = aws("cognito-idp").initiate_auth(
            AuthFlow="USER_PASSWORD_AUTH", ClientId=CLIENT_ID,
            AuthParameters={"USERNAME": username, "PASSWORD": password, "SECRET_HASH": secret_hash(username)})
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code == "TooManyRequestsException":
            return jsonify(error="Demasiados intentos"), 429
        if code in ("NotAuthorizedException", "UserNotFoundException", "PasswordResetRequiredException",
                    "UserNotConfirmedException", "InvalidParameterException"):
            audit("login_failed", username=username[:64], reason=code)
            return jsonify(error="Credenciales invalidas"), 401
        logger.exception("Error en Cognito")
        return jsonify(error="Servicio de autenticacion no disponible"), 503
    except Exception:
        logger.exception("Error de autenticacion")
        return jsonify(error="Servicio de autenticacion no disponible"), 503
    if "AuthenticationResult" not in resp:
        # Desafios (cambio de contrasena, MFA) no soportados por este portal: mensaje unico
        audit("login_failed", username=username[:64], reason=resp.get("ChallengeName", "challenge"))
        return jsonify(error="Credenciales invalidas"), 401
    result = resp["AuthenticationResult"]
    audit("login_success", username=username)
    return jsonify(access_token=result["AccessToken"], token_type="Bearer", expires_in=result["ExpiresIn"])


@app.post("/api/v1/auth/logout")
@require_token
def logout():
    aws("cognito-idp").global_sign_out(AccessToken=g.token)
    audit("logout", user=g.user)
    return jsonify(status="sesion cerrada")


@app.get("/api/v1/liquidaciones")
@require_token
def liquidaciones():
    titular = request.args.get("titular")
    if "auditores" in g.groups:
        rol = "auditores"
        datos = [l for l in LIQUIDACIONES if not titular or titular in (l["transportista"], l["cliente"])]
    elif "transportistas" in g.groups or "clientes" in g.groups:
        rol = "transportistas" if "transportistas" in g.groups else "clientes"
        campo = "transportista" if rol == "transportistas" else "cliente"
        if titular and titular != g.user:
            audit("access_denied", reason="other_owner", user=g.user, requested=titular[:64])
            return jsonify(error="No autorizado para consultar otro titular"), 403
        datos = [l for l in LIQUIDACIONES if l[campo] == g.user]
    else:
        audit("access_denied", reason="no_role", user=g.user)
        return jsonify(error="Usuario sin rol asignado"), 403
    audit("data_access", resource="liquidaciones", user=g.user, role=rol, total=len(datos))
    return jsonify(usuario=g.user, rol=rol, atendido_por={"instance_id": INSTANCE_ID, "az": AVAILABILITY_ZONE},
                   total=len(datos), liquidaciones=datos)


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


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
