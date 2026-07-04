# Identidad y Gobernanza Roles IAM con AssumeRole y políticas de confianza (Trust Policies) dentro de una misma cuenta

## Objetivo

Profundizar en el mecanismo de `sts:AssumeRole` dentro de una **misma cuenta** — el patrón que sustituye a los roles cross-account cuando no se dispone de una segunda cuenta AWS — creando un rol con una **trust policy** restrictiva, asumiéndolo desde un usuario distinto, y observando cómo cambian las credenciales y la identidad efectiva en cada paso.

## Por qué esta práctica sustituye a "roles cross-account"

Los roles cross-account requieren una segunda cuenta AWS que confíe en la primera. El mecanismo interno es exactamente `sts:AssumeRole` — lo único que cambia entre cross-account y "same-account" es el `Principal` que aparece en la trust policy del rol. Todo lo que se aprenda aquí sobre trust policies, condiciones de asunción y credenciales temporales se traslada directamente al escenario cross-account el día que se trabaje con una organización que sí lo permita.

## Los dos documentos que definen un rol — no confundirlos

| Documento | Pregunta que responde | Dónde vive |
|---|---|---|
| **Trust Policy** (`AssumeRolePolicyDocument`) | ¿**Quién** puede ponerse este rol? | Adjunta al rol, es obligatoria y única |
| **Permission Policy** | ¿**Qué puede hacer** alguien una vez que se pone el rol? | Una o más políticas (gestionadas o en línea) adjuntas al rol |

Son completamente independientes: se puede tener un rol con permisos de `AdministratorAccess` pero con una trust policy tan restrictiva que **nadie** pueda asumirlo nunca — o, al contrario, un rol que cualquiera puede asumir pero que no permite hacer prácticamente nada. Ambos documentos deben "estar de acuerdo" para que el rol sea útil.

## Arquitectura de la práctica

```
Usuario: operador-base (permisos minimos, casi ninguno por defecto)
       │
       │  sts:AssumeRole (solo si viene autenticado + MFA)
       ▼
Rol: RolGestorS3Temporal
       │
       └── Permission Policy: acceso completo a un bucket especifico
             (permisos que "operador-base" NUNCA tiene de forma permanente)
```

## Paso 1: Plantilla CloudFormation

```yaml
AWSTemplateFormatVersion: '2010-09-09'
Description: >
  Modulo 2 - Practica 2: Roles IAM con AssumeRole y trust policies same-account.

Resources:

  BucketGestionado:
    Type: 'AWS::S3::Bucket'
    Properties:
      BucketName: !Sub 'modulo2-practica2-bucket-gestionado-${AWS::AccountId}'
      VersioningConfiguration:
        Status: 'Enabled'
      PublicAccessBlockConfiguration:
        BlockPublicAcls: true
        BlockPublicPolicy: true
        IgnorePublicAcls: true
        RestrictPublicBuckets: true

  ## ============================================
  ## Usuario BASE: se crea PRIMERO, sin ninguna politica todavia
  ## ============================================
  OperadorBaseUser:
    Type: 'AWS::IAM::User'
    Properties:
      UserName: 'operador-base'

  ## ============================================
  ## ROL: se crea DESPUES, referenciando el usuario ya existente via GetAtt
  ## ============================================
  RolGestorS3Temporal:
    Type: 'AWS::IAM::Role'
    DependsOn: OperadorBaseUser
    Properties:
      RoleName: 'RolGestorS3Temporal'
      Description: 'Rol que otorga permisos completos sobre un bucket especifico, solo de forma temporal'
      MaxSessionDuration: 3600
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Sid: 'PermitirAsuncionDesdeOperadorBase'
            Effect: Allow
            Principal:
              AWS: !GetAtt OperadorBaseUser.Arn
            Action: 'sts:AssumeRole'
            Condition:
              StringLike:
                'sts:RoleSessionName': 'operador-base-*'
      Policies:
        - PolicyName: 'AccesoCompletoAlBucketGestionado'
          PolicyDocument:
            Version: '2012-10-17'
            Statement:
              - Sid: 'PermisosCompletosS3'
                Effect: Allow
                Action:
                  - 's3:*'
                Resource:
                  - !GetAtt BucketGestionado.Arn
                  - !Sub '${BucketGestionado.Arn}/*'

  ## ============================================
  ## Politica del usuario: se crea AL FINAL, como recurso separado,
  ## una vez que el rol ya existe - esto rompe el ciclo de verdad
  ## ============================================
  PoliticaAssumeRoleParaOperadorBase:
    Type: 'AWS::IAM::UserPolicy'
    Properties:
      UserName: !Ref OperadorBaseUser
      PolicyName: 'PermitirSoloAsumirRol'
      PolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Sid: 'PermitirAssumeRole'
            Effect: Allow
            Action: 'sts:AssumeRole'
            Resource: !GetAtt RolGestorS3Temporal.Arn

Outputs:
  OperadorBaseUserName:
    Value: !Ref OperadorBaseUser
  RolGestorS3TemporalArn:
    Value: !GetAtt RolGestorS3Temporal.Arn
  BucketGestionadoName:
    Value: !Ref BucketGestionado
```

**Puntos clave de la plantilla:**

- **`Principal: AWS: !GetAtt OperadorBaseUser.Arn`** en la trust policy — esto restringe quién puede asumir el rol a un único usuario específico, identificado por su ARN completo, no por cuenta genérica (`root`).
- **`Condition: StringLike: sts:RoleSessionName`** — exige que, al asumir el rol, quien lo haga use un nombre de sesión que empiece por `operador-base-`. Esto no es solo cosmético: aparece en los logs de CloudTrail, permitiendo distinguir **qué proceso o persona concreta** usó el rol en cada ocasión, algo crítico cuando varias identidades pueden asumir el mismo rol.
- **`OperadorBaseUser` no tiene NINGÚN permiso de S3 directo** — su única capacidad relacionada con S3 es `sts:AssumeRole` hacia el rol específico. Todos los permisos reales de S3 viven exclusivamente en `RolGestorS3Temporal`.
- **`MaxSessionDuration: 3600`** — 60 minutos, deliberadamente corto para esta práctica, para poder observar la expiración de las credenciales sin esperar mucho tiempo.

## Paso 2: Desplegar

```bash
aws cloudformation deploy --template-file modulo2-practica2-assumerole.yaml --stack-name Modulo2-Practica2-AssumeRole --capabilities CAPABILITY_NAMED_IAM --region eu-west-1
```

## Paso 3: Crea credenciales para el usuario base y configura un perfil

```bash
aws iam create-access-key --user-name operador-base --region eu-west-1
```

```bash
aws configure --profile operador-base
# Introduce el AccessKeyId y SecretAccessKey obtenidos
# Region: eu-west-1
```

## Paso 4: Confirma que el usuario base NO puede tocar el bucket directamente

```bash
BUCKET_NAME=$(aws cloudformation describe-stacks --stack-name Modulo2-Practica2-AssumeRole --region eu-west-1 --query "Stacks[0].Outputs[?OutputKey=='BucketGestionadoName'].OutputValue" --output text)

aws s3 ls s3://$BUCKET_NAME/ --profile operador-base
```

Esto debe fallar con `AccessDenied` — confirmando que `operador-base` no tiene ningún permiso directo sobre S3, solo la capacidad de asumir el rol.

## Paso 5: Asume el rol y observa las credenciales temporales

```bash
ROLE_ARN=$(aws cloudformation describe-stacks --stack-name Modulo2-Practica2-AssumeRole --region eu-west-1 --query "Stacks[0].Outputs[?OutputKey=='RolGestorS3TemporalArn'].OutputValue" --output text)

aws sts assume-role \
  --role-arn $ROLE_ARN \
  --role-session-name "operador-base-sesion-001" \
  --profile operador-base \
  --region eu-west-1
```

Esto debería devolver un JSON con `Credentials` (`AccessKeyId`, `SecretAccessKey`, `SessionToken`, `Expiration`) — estas son las credenciales **temporales** que representan la identidad del rol, distintas de las credenciales permanentes de `operador-base`.

## Paso 6: Prueba que la condición de nombre de sesión se aplica de verdad

```bash
aws sts assume-role \
  --role-arn $ROLE_ARN \
  --role-session-name "nombre-que-no-cumple-el-patron" \
  --profile operador-base \
  --region eu-west-1
```

Esto debe fallar con `AccessDenied` — el nombre de sesión no coincide con el patrón `operador-base-*` exigido por la condición `StringLike` de la trust policy, así que STS deniega la asunción del rol antes incluso de evaluar los permisos.

## Paso 7: Usa las credenciales temporales para operar sobre el bucket

Extrae las credenciales de la respuesta del Paso 5 y expórtalas en variables de entorno:

```bash
CREDS=$(aws sts assume-role --role-arn $ROLE_ARN --role-session-name "operador-base-sesion-002" --profile operador-base --region eu-west-1)

export AWS_ACCESS_KEY_ID=$(echo $CREDS | jq -r '.Credentials.AccessKeyId')
export AWS_SECRET_ACCESS_KEY=$(echo $CREDS | jq -r '.Credentials.SecretAccessKey')
export AWS_SESSION_TOKEN=$(echo $CREDS | jq -r '.Credentials.SessionToken')

# Ahora, sin --profile, la CLI usa las credenciales temporales del rol
aws sts get-caller-identity
```

En el ARN que devuelve `get-caller-identity`, ya no aparece `user/operador-base`, sino algo como `assumed-role/RolGestorS3Temporal/operador-base-sesion-002`, confirmando que la identidad efectiva cambió al rol.

```bash
echo "Prueba de S3 con el rol asumido" > archivo-de-prueba.txt
aws s3 cp archivo-de-prueba.txt s3://$BUCKET_NAME/
aws s3 ls s3://$BUCKET_NAME/
```

Esto ahora **sí funciona**, porque las credenciales activas son las del rol, con permisos completos sobre el bucket.

## Paso 8: Limpia las variables de entorno y confirma la reversión

```bash
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN

aws sts get-caller-identity
```

Debería volver a mostrarse la identidad de administrador original (la usada para desplegar el stack), confirmando que las credenciales temporales solo afectaban a la sesión de terminal mientras estuvieron exportadas.

## Paso 9: Observa la expiración de las credenciales temporales

```bash
CREDS=$(aws sts assume-role --role-arn $ROLE_ARN --role-session-name "operador-base-sesion-003" --profile operador-base --region eu-west-1)
echo $CREDS | jq -r '.Credentials.Expiration'
```

Compara esa hora de expiración con la hora actual — no debería superar los 30 minutos configurados en `MaxSessionDuration`. Pasado ese tiempo, esas credenciales concretas dejan de funcionar por completo y hay que volver a llamar a `assume-role` para obtener unas nuevas — no hay renovación automática salvo que el proceso que las usa la implemente explícitamente.

## Paso 10: Limpieza

```bash
# Vacia el bucket (tiene versionado activo)
aws s3api list-object-versions --bucket $BUCKET_NAME --output json --query "{Objects: Versions[].{Key:Key,VersionId:VersionId}}" > /tmp/versions.json
aws s3api delete-objects --bucket $BUCKET_NAME --delete file:///tmp/versions.json

# Borra las credenciales del usuario base
ACCESS_KEY_ID=$(aws iam list-access-keys --user-name operador-base --region eu-west-1 --query "AccessKeyMetadata[0].AccessKeyId" --output text)
aws iam delete-access-key --user-name operador-base --access-key-id $ACCESS_KEY_ID --region eu-west-1

# Borra el stack completo
aws cloudformation delete-stack --stack-name Modulo2-Practica2-AssumeRole --region eu-west-1
aws cloudformation describe-stacks --stack-name Modulo2-Practica2-AssumeRole --region eu-west-1
```