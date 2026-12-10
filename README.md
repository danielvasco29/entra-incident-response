# entra-incident-response

Contenção de conta comprometida no **Microsoft Entra ID** em etapas curtas, auditáveis e reversíveis: registrar evidências, revogar sessões, remover métodos de MFA, desabilitar dispositivos e conferir o novo cadastro.

> *Step-by-step containment of a compromised Entra ID account (evidence, session revocation, MFA reset, device disable) using only Microsoft Graph REST calls.*

> **Status:** em validação. O fluxo foi usado em produção, mas esta versão generalizada ainda está sendo testada num tenant de laboratório. Use `-WhatIf` antes de qualquer etapa que altere.

## Por que existe

Quando uma credencial é comprometida, trocar a senha não basta. O atacante pode ter cadastrado o próprio método de MFA, guardado refresh tokens e registrado um dispositivo. Pelo portal, a limpeza é manual, espalhada em várias telas e não deixa evidência organizada para o registro do incidente.

Este script resolve isso com três escolhas de projeto:

- **Uma etapa por execução.** Quem responde ao incidente confere a saída antes de seguir, e cada etapa pode ser repetida sem efeito colateral.
- **Evidência antes da alteração.** A etapa `Registrar` exporta métodos, histórico de cadastro (quem cadastrou, quando e de qual IP) e dispositivos antes de qualquer mudança.
- **Dependência mínima.** Só o módulo `Microsoft.Graph.Authentication` e chamadas REST diretas (`Invoke-MgGraphRequest`). Não depende do SDK completo nem de versões específicas de cmdlets.

## Fluxo

```mermaid
flowchart LR
    A[Registrar<br/>somente leitura] --> B[Revogar<br/>sessões e tokens]
    B --> C[Excluir<br/>métodos de MFA]
    C --> D[Dispositivos<br/>desabilitar suspeitos]
    D --> E[Usuário refaz o cadastro<br/>com TAP ou presencial]
    E --> F[Conferir<br/>somente leitura]
```

Troque a senha e investigue os sign-in logs em paralelo. O roteiro completo, com a ordem e os cuidados, está em [docs/runbook.md](docs/runbook.md).

## Uso

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser

# 1. Evidências (não altera nada)
.\Invoke-EntraIncidentResponse.ps1 -Upn usuario@contoso.com -Etapa Registrar

# 2. Simular antes de alterar
.\Invoke-EntraIncidentResponse.ps1 -Upn usuario@contoso.com -Etapa Excluir -WhatIf

# 3. Contenção
.\Invoke-EntraIncidentResponse.ps1 -Upn usuario@contoso.com -Etapa Revogar
.\Invoke-EntraIncidentResponse.ps1 -Upn usuario@contoso.com -Etapa Excluir
.\Invoke-EntraIncidentResponse.ps1 -Upn usuario@contoso.com -Etapa Dispositivos

# 4. Depois do novo cadastro
.\Invoke-EntraIncidentResponse.ps1 -Upn usuario@contoso.com -Etapa Conferir
```

| Etapa | Altera? | Escopos do Graph | Função mínima |
|---|---|---|---|
| Registrar | Não | User.Read.All, UserAuthenticationMethod.Read.All, AuditLog.Read.All, Directory.Read.All | Leitor de segurança + Administrador de Autenticação |
| Revogar | Sim | + User.RevokeSessions.All | Administrador de Autenticação |
| Excluir | Sim | + UserAuthenticationMethod.ReadWrite.All | Administrador de Autenticação (Privilegiada, se o usuário for admin) |
| Dispositivos | Sim | + Directory.AccessAsUser.All | Administrador de Dispositivos de Nuvem |
| Conferir | Não | mesmos de Registrar | Administrador de Autenticação |

## Saídas

Tudo vai para `%USERPROFILE%\Incidente-MFA` (ou `-PastaSaida`), com o prefixo `<alias>-<data-hora>-<etapa>`:

| Arquivo | Conteúdo |
|---|---|
| `*-metodos.csv` / `.json` | Métodos cadastrados no momento da coleta |
| `*-auditoria-metodos.csv` | Cadastros e alterações de métodos: data, quem fez e IP de origem |
| `*-dispositivos.csv` | Dispositivos registrados e de propriedade do usuário |
| `*-revogacao.txt` | Horário local e UTC da revogação |
| `*-exclusao.csv` | Cada método excluído, ou o erro |
| `*-transcript.txt` | Transcript completo da execução |

Exemplos com dados fictícios em [examples/](examples/).

## Limites conhecidos

- A revogação invalida refresh tokens, mas tokens de acesso já emitidos valem até expirar (cerca de 1 hora), exceto em aplicações com avaliação contínua de acesso (CAE).
- A auditoria do Entra ID tem retenção limitada (7 dias sem licença P1/P2, 30 dias com). Para incidentes antigos, consulte o SIEM.
- O método padrão do usuário só pode ser excluído depois dos demais. Por isso o script faz até três passagens.

## Origem

Generalizado de um procedimento usado na contenção de uma conta comprometida em ambiente de produção. Domínios, contas e identificadores foram trocados por exemplos fictícios.

## Licença

MIT
