# Runbook: conta comprometida no Entra ID

Roteiro para quem atende o incidente. Os tempos são referência para um atendimento comum.

## 0. Antes de começar (5 min)

- Abra o registro do incidente e anote a hora de início em UTC.
- Confirme o UPN da conta afetada e se ela tem função administrativa. Se tiver, é preciso ter Administrador de Autenticação **Privilegiada**.
- Avise o usuário por um canal fora da conta comprometida (telefone ou presencial).

## 1. Preservar evidências

```powershell
.\Invoke-EntraIncidentResponse.ps1 -Upn <upn> -Etapa Registrar
```

Confira no `*-auditoria-metodos.csv` se algum método foi cadastrado por IP ou país incomuns. Esse é o principal indicador de persistência do atacante. Exporte também, pelo portal ou pelo SIEM, os sign-in logs da conta nos últimos 7 a 30 dias.

## 2. Cortar o acesso

1. Troque a senha (portal ou AD, se a conta for sincronizada) e marque a troca obrigatória no próximo logon.
2. Revogue as sessões:

```powershell
.\Invoke-EntraIncidentResponse.ps1 -Upn <upn> -Etapa Revogar
```

## 3. Remover persistência

```powershell
.\Invoke-EntraIncidentResponse.ps1 -Upn <upn> -Etapa Excluir -WhatIf   # confira a lista
.\Invoke-EntraIncidentResponse.ps1 -Upn <upn> -Etapa Excluir
.\Invoke-EntraIncidentResponse.ps1 -Upn <upn> -Etapa Dispositivos
```

Desabilite só os dispositivos que o usuário não reconhecer ou que tenham sido registrados durante a janela do incidente.

Verifique também, fora do script:

- regras de caixa de correio (encaminhamento e exclusão automática);
- consentimentos a aplicativos concedidos pelo usuário;
- delegações e permissões de caixa adicionadas no período.

## 4. Recadastro

Gere um Temporary Access Pass de uso único ou faça o recadastro presencial, com identidade confirmada. Depois:

```powershell
.\Invoke-EntraIncidentResponse.ps1 -Upn <upn> -Etapa Conferir
```

O resultado esperado é que só os métodos novos, cadastrados na data do recadastro, apareçam.

## 5. Encerramento

Anexe ao registro todos os arquivos da pasta de saída e descreva a origem provável (phishing, reutilização de senha, vazamento), a linha do tempo em UTC e as ações tomadas.

## Rollback

Não há rollback automático, e isso é intencional: os métodos excluídos não devem voltar. Um dispositivo desabilitado por engano é reabilitado no portal do Entra ID (Dispositivos > Habilitar) ou com `PATCH /devices/{id}` usando `accountEnabled = true`.
