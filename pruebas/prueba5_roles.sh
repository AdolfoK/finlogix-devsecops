#!/usr/bin/env bash
# Prueba de control de acceso por roles (Cognito) via DNS del ALB.
# Uso: bash prueba5_roles.sh http://<DNS-del-ALB>
URL="${1:?Indique la URL del ALB}"
echo "Contrasena de los usuarios de prueba:"; read -rs PASS; echo
N=0; OK=0
login() {  # imprime el access token o vacio
  curl -s -m 10 -X POST "$URL/api/v1/auth/login" -H 'Content-Type: application/json' \
    -d "{\"username\":\"$1\",\"password\":\"$2\"}" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("access_token",""))' 2>/dev/null
}
check() {  # check "descripcion" esperado obtenido [detalle]
  N=$((N+1)); R="FALLA"; [ "$2" = "$3" ] && { R="OK"; OK=$((OK+1)); }
  printf "%2d. %-52s esperado %-3s obtenido %-3s %-5s %s\n" "$N" "$1" "$2" "$3" "$R" "$4"
}
code() { curl -s -m 10 -o /tmp/r.json -w "%{http_code}" "$@"; }
total() { python3 -c 'import json;d=json.load(open("/tmp/r.json"));print("total=%s rol=%s" % (d.get("total"), d.get("rol")))' 2>/dev/null; }

echo "=== Autenticacion ==="
C=$(code -X POST "$URL/api/v1/auth/login" -H 'Content-Type: application/json' -d '{"username":"transportista01","password":"ClaveErronea#1"}')
check "Login con contrasena erronea" 401 "$C"
C=$(code -X POST "$URL/api/v1/auth/login" -H 'Content-Type: application/json' -d '{"username":"noexiste","password":"ClaveErronea#1"}')
check "Login con usuario inexistente (mismo mensaje)" 401 "$C"
C=$(code "$URL/api/v1/liquidaciones"); check "Consulta sin token" 401 "$C"

T=$(login transportista01 "$PASS"); Cl=$(login cliente01 "$PASS"); A=$(login auditor01 "$PASS")
[ -n "$T" ] && check "Login transportista01" 200 200 || check "Login transportista01" 200 401
[ -n "$Cl" ] && check "Login cliente01" 200 200 || check "Login cliente01" 200 401
[ -n "$A" ] && check "Login auditor01" 200 200 || check "Login auditor01" 200 401

echo; echo "=== Roles (grupos de Cognito) ==="
C=$(code -H "Authorization: Bearer $T" "$URL/api/v1/liquidaciones"); check "transportista01 consulta lo propio" 200 "$C" "$(total)"
C=$(code -H "Authorization: Bearer $T" "$URL/api/v1/liquidaciones?titular=transportista02"); check "transportista01 pide otro titular" 403 "$C"
C=$(code -H "Authorization: Bearer $Cl" "$URL/api/v1/liquidaciones"); check "cliente01 consulta lo propio" 200 "$C" "$(total)"
C=$(code -H "Authorization: Bearer $Cl" "$URL/api/v1/liquidaciones?titular=cliente02"); check "cliente01 pide otro titular" 403 "$C"
C=$(code -H "Authorization: Bearer $A" "$URL/api/v1/liquidaciones"); check "auditor01 consulta todo" 200 "$C" "$(total)"
C=$(code -H "Authorization: Bearer $A" "$URL/api/v1/liquidaciones?titular=cliente02"); check "auditor01 filtra cualquier titular" 200 "$C" "$(total)"

echo; echo "=== Tokens ==="
C=$(code -H "Authorization: Bearer ${A}x" "$URL/api/v1/liquidaciones"); check "Token alterado" 401 "$C"
C=$(code -X POST -H "Authorization: Bearer $T" "$URL/api/v1/auth/logout"); check "Cierre de sesion transportista01 (revoca)" 200 "$C"
C=$(code -H "Authorization: Bearer $T" "$URL/api/v1/liquidaciones"); check "Token revocado tras cierre de sesion" 401 "$C"
echo "-------------------------------------------------------------------------------------"
echo "Resultado: $OK de $N casos correctos"
