#!/usr/bin/env bash
# Prueba 3 - Control de acceso y segmentacion
# Ejecutar DENTRO de un nodo de aplicacion (EC2 > Conectar > Session Manager):
#   bash prueba3_comandos_en_nodo.sh <ArtifactsBucketName> <LogsBucketName> <IP-privada-del-OTRO-nodo>
ART="${1:?Falta ArtifactsBucketName}"; LOGS="${2:?Falta LogsBucketName}"; OTRO="${3:?Falta IP privada del otro nodo}"
export AWS_DEFAULT_REGION=us-east-1
run() { echo; echo ">>> $*"; "$@" 2>&1 | tail -3; echo "(codigo de salida: ${PIPESTATUS[0]})"; }

echo "=== Identidad con la que se ejecutan los comandos (rol de la instancia) ==="
run aws sts get-caller-identity

echo; echo "=== A) Segmentacion: acceso directo al otro nodo saltandose el ALB (debe fallar por timeout) ==="
run curl -s -m 5 "http://$OTRO:5000/health"
run curl -s -m 5 "http://$OTRO:8080/"

echo; echo "=== B) Acciones destructivas sobre S3 (deben ser AccessDenied) ==="
run aws s3api delete-bucket --bucket "$ART"
run aws s3api delete-bucket-policy --bucket "$ART"
run aws s3api put-bucket-versioning --bucket "$ART" --versioning-configuration Status=Suspended
run aws s3 rm "s3://$LOGS/cloudtrail/" --recursive --dryrun
run aws s3api delete-bucket --bucket "$LOGS"

echo; echo "=== C) Escalamiento de privilegios IAM (deben ser AccessDenied) ==="
run aws iam attach-role-policy --role-name LabRole --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
run aws iam create-user --user-name atacante-prueba
run aws iam create-access-key --user-name awsstudent

echo; echo "=== D) Control: lo permitido sigue funcionando (contenedores sanos) ==="
run sudo docker ps --format '{{.Names}} {{.Status}}'
run curl -s -m 3 http://127.0.0.1:5000/health
