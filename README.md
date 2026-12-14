# FinLogix Austral SpA – Plataforma DevSecOps en AWS

Proyecto ABPro – Gestión de Seguridad de la Información (TI3062), Unidad 4.

Rediseño seguro de **LogixPortal** (frontend) y **LogixPay-API** (backend) sobre AWS, con
Infraestructura como Código (AWS CloudFormation), arquitectura Multi-AZ de alta disponibilidad
y un pipeline DevSecOps en GitHub Actions con tres Security Gates (Gitleaks, Checkov/cfn-lint y Trivy).

## Arquitectura

```
                         Internet
                            │  HTTP :80
                ┌───────────▼────────────┐
                │ Application Load Balancer│  SG-ALB: solo 80 desde 0.0.0.0/0
                │  /        → Frontend    │
                │  /api/*, /health → API  │
                └──────┬───────────┬──────┘
   VPC 10.20.0.0/16    │           │
 ┌─────────────────────┼───────────┼──────────────────────┐
 │ us-east-1a          │           │          us-east-1b  │
 │ Pública 10.20.1.0/24│           │ Pública 10.20.2.0/24 │
 │   [NAT Gateway]     │           │                      │
 │ Privada 10.20.11.0/24           │ Privada 10.20.12.0/24│
 │ ┌───────────────────▼┐   ┌──────▼─────────────────┐    │
 │ │ Nodo EC2 (AZ a)    │   │ Nodo EC2 (AZ b)        │    │  SG-APP: 8080/5000
 │ │ LogixPortal :8080  │   │ LogixPortal :8080      │    │  solo desde SG-ALB
 │ │ LogixPay-API :5000 │   │ LogixPay-API :5000     │    │  (sin SSH)
 │ └────────────────────┘   └────────────────────────┘    │
 │        Auto Scaling Group (mín. 2, uno por AZ)         │
 └────────────────────────────────────────────────────────┘
  IAM Instance Profile · Secrets Manager · S3 cifrado/versionado · CloudTrail · VPC Flow Logs · ECR
```

## Estructura del repositorio

| Ruta | Contenido |
|---|---|
| `app/backend/` | API Flask (`/health`, `POST /api/v1/auth/login`, `GET /api/v1/liquidaciones`) + Dockerfile no-root |
| `app/frontend/` | Portal web estático + Nginx no-root (puerto 8080) con cabeceras de seguridad |
| `infra/ecr.yaml` | Repositorios privados ECR (escaneo al subir, tags inmutables) |
| `infra/template.yaml` | Plataforma completa: VPC, subredes, NAT, SGs encadenados, ALB, ASG, Secrets Manager, S3, CloudTrail |
| `.github/workflows/devsecops.yml` | Pipeline con los 3 Security Gates y despliegue |
| `pruebas/` | Scripts de apoyo para las pruebas 2, 3 y 4 |

## Pipeline DevSecOps

```
push ──► Gate 1 Gitleaks ──┐
     ──► Gate 2 cfn-lint + Checkov ──┼──► (solo rama main) Deploy: ECR ► push imágenes ► CloudFormation ► prueba de humo
     ──► Gate 3 Trivy (CRITICAL) ────┘
```

Si **cualquier** gate falla, el job `deploy` no se ejecuta. Las imágenes que se publican en ECR son
exactamente las que Trivy escaneó (se pasan entre jobs como artefacto).

Endurecimiento de la cadena de suministro: todas las Actions están fijadas por SHA de commit y
Gitleaks/Trivy se descargan con versión fija y verificación SHA-256.

## Controles NIST SP 800-53 Rev. 5 implementados

| Control | Implementación |
|---|---|
| AC-2 / AC-6 | Rol de instancia (Instance Profile) sin llaves estáticas; bucket policies que niegan al rol de la app acciones destructivas |
| AC-3 | Endpoint `/api/v1/liquidaciones` protegido con JWT firmado (15 min) |
| AC-4 / SC-7 | Subredes privadas, Security Groups encadenados ALB → nodos, sin SSH, egress solo 443 |
| IA-2 / IA-5 | Credenciales y llave JWT generadas por Secrets Manager; nada en código ni Dockerfile; Gitleaks en el pipeline |
| SC-28 | S3 (SSE-KMS / SSE-S3), EBS cifrado, Secrets Manager cifrado con KMS |
| AU-2 / AU-12 | CloudTrail multi-región con validación de integridad, VPC Flow Logs, access logs del ALB y S3, logs JSON de la API |
| AU-9 | Bucket de logs versionado y con denegación explícita de borrado/escritura al rol de la app |
| CP-10 / SC-5 | ALB + Auto Scaling Multi-AZ con health checks y reemplazo automático |
| SA-11 / RA-5 / CM-6 | Gates de Gitleaks, Checkov/cfn-lint y Trivy antes del despliegue |
| SI-10 | Límite de tamaño de peticiones, validación de entrada, IMDSv2 obligatorio |

## Despliegue (resumen)

1. Iniciar el Learner Lab de AWS Academy y copiar las credenciales de **AWS Details → AWS CLI**.
2. En GitHub: *Settings → Secrets and variables → Actions* y crear `AWS_ACCESS_KEY_ID`,
   `AWS_SECRET_ACCESS_KEY` y `AWS_SESSION_TOKEN`.
3. Subir este repositorio a la rama `main`. El pipeline despliega automáticamente.
4. La URL pública aparece en el resumen del job *Deploy* y en *CloudFormation → finlogix-platform → Outputs → AppUrl*.

> Las credenciales de AWS Academy duran solo mientras dure la sesión del laboratorio (≈4 h).
> En cada nueva sesión hay que actualizar los tres secretos en GitHub antes de volver a ejecutar el pipeline.

Para obtener la contraseña del usuario `operador` (queda registrado en CloudTrail como `GetSecretValue`):

```bash
aws secretsmanager get-secret-value --secret-id finlogix/logixpay/app-credentials \
  --query SecretString --output text
```

## Pruebas de seguridad

| Prueba | Cómo |
|---|---|
| 1. Bloqueo Shift-Left | Commit en una rama de prueba con un secreto simulado o con SSH 0.0.0.0/0 en la plantilla → el pipeline falla antes del deploy |
| 2. Failover Multi-AZ | `bash pruebas/prueba2_failover.sh http://<ALB>` y detener una instancia en EC2 |
| 3. Acceso y segmentación | `bash pruebas/prueba3_comandos_en_nodo.sh <ArtifactsBucket> <LogsBucket> <IP-otro-nodo>` dentro de un nodo (Session Manager) |
| 4. Auditoría | `bash pruebas/prueba4_cloudtrail.sh` en CloudShell |

## Limitaciones del entorno AWS Academy

- No se pueden crear roles IAM ni proveedores OIDC: se usa `LabInstanceProfile`/`LabRole` y credenciales
  temporales de sesión en GitHub Secrets (en producción se usaría GitHub OIDC + rol de mínimo privilegio).
- No se puede habilitar MFA sobre el usuario federado del laboratorio; MFA se aplica en la cuenta GitHub.
- Sin dominio propio ni certificado ACM: el ALB opera en HTTP (riesgo residual documentado).

## Limpieza

Eliminar el stack `finlogix-platform` y luego `finlogix-ecr` desde CloudFormation. Los buckets S3
tienen `DeletionPolicy: Retain` (evidencia de auditoría) y deben vaciarse y borrarse manualmente si se desea.
