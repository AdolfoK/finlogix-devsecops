#!/usr/bin/env bash
# Prueba 4 - Auditoria y trazabilidad con AWS CloudTrail
# Ejecutar en AWS CloudShell:  bash prueba4_cloudtrail.sh
export AWS_DEFAULT_REGION=us-east-1
q() {
  echo; echo "=== $1 ==="
  aws cloudtrail lookup-events --lookup-attributes "AttributeKey=$2,AttributeValue=$3" --max-results "${4:-15}" \
    --query 'Events[].{Hora:EventTime,Evento:EventName,Usuario:Username,Recurso:Resources[0].ResourceName}' --output table
}
q "1. Despliegue del stack (CloudFormation)" EventSource cloudformation.amazonaws.com 20
q "2. Acceso a secretos (GetSecretValue)"   EventName GetSecretValue
q "3. Cambios de estado de instancias (StopInstances)" EventName StopInstances
q "4. Reemplazo automatico de nodos (RunInstances)"   EventName RunInstances
q "5. Intentos bloqueados de borrar buckets (DeleteBucket)" EventName DeleteBucket
q "6. Intentos bloqueados de escalar privilegios (AttachRolePolicy)" EventName AttachRolePolicy

echo; echo "=== 7. Detalle JSON de un intento denegado (errorCode = AccessDenied) ==="
aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventName,AttributeValue=AttachRolePolicy --max-results 1 \
  --query 'Events[0].CloudTrailEvent' --output text | python3 -m json.tool | grep -E '"(eventTime|eventName|errorCode|errorMessage|arn|sourceIPAddress)"'
