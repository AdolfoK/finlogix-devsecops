#!/usr/bin/env bash
# Prueba 2 - Alta Disponibilidad (Failover Multi-AZ)
# Uso:  bash prueba2_failover.sh http://<DNS-del-ALB> [segundos]
# Hace una peticion por segundo a /health y muestra que nodo/AZ responde.
# Mientras corre, detenga una instancia desde la consola EC2.
URL="${1:?Indique la URL del ALB, ej: http://finlogix-alb-123.us-east-1.elb.amazonaws.com}"
DURACION="${2:-180}"
OK=0; FAIL=0
echo "hora      | HTTP | instancia            | AZ"
for ((i=1; i<=DURACION; i++)); do
  RESP=$(curl -s -m 3 -w ' %{http_code}' "$URL/health")
  CODE="${RESP##* }"; BODY="${RESP% *}"
  if [ "$CODE" = "200" ]; then
    OK=$((OK+1))
    IID=$(echo "$BODY" | sed -n 's/.*"instance_id":"\([^"]*\)".*/\1/p')
    AZ=$(echo "$BODY" | sed -n 's/.*"az":"\([^"]*\)".*/\1/p')
  else
    FAIL=$((FAIL+1)); IID="-"; AZ="-"
  fi
  printf "%s | %s  | %-20s | %s\n" "$(date +%H:%M:%S)" "$CODE" "$IID" "$AZ"
  sleep 1
done
TOTAL=$((OK+FAIL))
echo "--------------------------------------------------------------"
echo "Peticiones: $TOTAL | Exitosas: $OK | Fallidas: $FAIL | Disponibilidad: $(awk "BEGIN{printf \"%.2f\", $OK*100/$TOTAL}")%"
