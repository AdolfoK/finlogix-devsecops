#!/usr/bin/env bash
# Crea los usuarios de validacion en Cognito, uno por rol (ejecutar en AWS CloudShell).
# Uso: bash crear_usuarios.sh
set -euo pipefail
export AWS_DEFAULT_REGION=us-east-1
POOL=$(aws cloudformation describe-stacks --stack-name finlogix-platform \
  --query "Stacks[0].Outputs[?OutputKey=='UserPoolId'].OutputValue" --output text)
echo "User Pool: $POOL"
echo "Contrasena para los usuarios de prueba (min. 10 caracteres, mayuscula, minuscula, numero y simbolo):"
read -rs PASS; echo
for par in transportista01:transportistas cliente01:clientes auditor01:auditores; do
  U=${par%%:*}; G=${par##*:}
  aws cognito-idp admin-create-user --user-pool-id "$POOL" --username "$U" --message-action SUPPRESS >/dev/null 2>&1 || true
  aws cognito-idp admin-set-user-password --user-pool-id "$POOL" --username "$U" --password "$PASS" --permanent
  aws cognito-idp admin-add-user-to-group --user-pool-id "$POOL" --username "$U" --group-name "$G"
  echo "  $U -> grupo $G"
done
echo; echo "=== Usuarios por grupo (roles) ==="
for G in transportistas clientes auditores; do
  printf "%-15s %s\n" "$G:" "$(aws cognito-idp list-users-in-group --user-pool-id "$POOL" --group-name "$G" --query 'Users[].Username' --output text)"
done
echo; echo "=== Politica de contrasenas y altas ==="
aws cognito-idp describe-user-pool --user-pool-id "$POOL" \
  --query 'UserPool.{Largo:Policies.PasswordPolicy.MinimumLength,Simbolos:Policies.PasswordPolicy.RequireSymbols,SoloAdminCreaUsuarios:AdminCreateUserConfig.AllowAdminCreateUserOnly}' --output table
