<#
.SYNOPSIS
    Contenção de conta comprometida no Entra ID: registra evidências, revoga sessões,
    remove métodos de MFA e desabilita dispositivos, uma etapa por vez.

.DESCRIPTION
    Executar as etapas nesta ordem, conferindo a saída de cada uma antes de seguir:

      Registrar    Exporta métodos de autenticação, histórico de cadastro (auditoria) e
                   dispositivos do usuário. Somente leitura.
      Revogar      Revoga todas as sessões e refresh tokens no Entra ID e grava o horário. ALTERA.
      Excluir      Exclui todos os métodos de autenticação, exceto a senha. ALTERA.
      Dispositivos Lista os dispositivos do usuário e desabilita os que forem confirmados. ALTERA.
      Conferir     Lista os métodos atuais, depois do novo cadastro feito pelo usuário. Somente leitura.

    As etapas que alteram aceitam -WhatIf. Cada execução grava um transcript e arquivos
    CSV/JSON com carimbo de data e hora, que servem de evidência para o registro do incidente.

    Requisitos:
      - Módulo Microsoft.Graph.Authentication (Install-Module Microsoft.Graph.Authentication -Scope CurrentUser)
      - Função Administrador de Autenticação (ou Administrador de Autenticação Privilegiada,
        se o usuário tiver função administrativa).
      - Etapa Dispositivos: Administrador de Dispositivos de Nuvem.

.PARAMETER Upn
    UserPrincipalName da conta afetada.

.PARAMETER Etapa
    Registrar, Revogar, Excluir, Dispositivos ou Conferir.

.PARAMETER PastaSaida
    Pasta onde ficam as evidências. Padrão: %USERPROFILE%\Incidente-MFA

.EXAMPLE
    .\Invoke-EntraIncidentResponse.ps1 -Upn usuario@contoso.com -Etapa Registrar

.EXAMPLE
    .\Invoke-EntraIncidentResponse.ps1 -Upn usuario@contoso.com -Etapa Excluir -WhatIf
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)][ValidatePattern('^[^@\s]+@[^@\s]+$')][string]$Upn,
    [Parameter(Mandatory)][ValidateSet('Registrar', 'Revogar', 'Excluir', 'Dispositivos', 'Conferir')][string]$Etapa,
    [string]$PastaSaida = (Join-Path $env:USERPROFILE 'Incidente-MFA')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# --- Conexão: só os escopos que a etapa precisa ------------------------------
$scopes = @('User.Read.All', 'UserAuthenticationMethod.Read.All', 'AuditLog.Read.All', 'Directory.Read.All')
switch ($Etapa) {
    'Revogar'      { $scopes += 'User.RevokeSessions.All' }
    'Excluir'      { $scopes += 'UserAuthenticationMethod.ReadWrite.All' }
    'Dispositivos' { $scopes += 'Directory.AccessAsUser.All' }
}
Connect-MgGraph -Scopes $scopes -NoWelcome

$user = Invoke-MgGraphRequest -Method GET -Uri "v1.0/users/$([uri]::EscapeDataString($Upn))?`$select=id,displayName,userPrincipalName"
$uid = $user.id
$carimbo = (Get-Date).ToString('yyyyMMdd-HHmmss')
$alias = ($Upn -split '@')[0]
if (-not (Test-Path $PastaSaida)) { New-Item -ItemType Directory -Path $PastaSaida | Out-Null }
$prefixo = Join-Path $PastaSaida "$alias-$carimbo-$Etapa"
Start-Transcript -Path "$prefixo-transcript.txt" | Out-Null

Write-Host "Usuário: $($user.displayName) <$($user.userPrincipalName)>  Etapa: $Etapa" -ForegroundColor Cyan

# --- Rotas do Graph por tipo de método ---------------------------------------
$segmento = @{
    'microsoftAuthenticatorAuthenticationMethod'  = 'microsoftAuthenticatorMethods'
    'phoneAuthenticationMethod'                   = 'phoneMethods'
    'emailAuthenticationMethod'                   = 'emailMethods'
    'fido2AuthenticationMethod'                   = 'fido2Methods'
    'softwareOathAuthenticationMethod'            = 'softwareOathMethods'
    'hardwareOathAuthenticationMethod'            = 'hardwareOathMethods'
    'windowsHelloForBusinessAuthenticationMethod' = 'windowsHelloForBusinessMethods'
    'temporaryAccessPassAuthenticationMethod'     = 'temporaryAccessPassMethods'
    'platformCredentialAuthenticationMethod'      = 'platformCredentialMethods'
}

function Get-TodasPaginas([string]$Uri) {
    $itens = @()
    while ($Uri) {
        $r = Invoke-MgGraphRequest -Method GET -Uri $Uri
        $itens += $r.value
        $Uri = $r.'@odata.nextLink'
    }
    return $itens
}

function Get-Metodos {
    foreach ($m in (Get-TodasPaginas "v1.0/users/$uid/authentication/methods")) {
        [pscustomobject]@{
            Tipo     = ($m.'@odata.type' -replace '#microsoft.graph.', '')
            Detalhe  = (@($m.displayName, $m.phoneNumber, $m.phoneType, $m.emailAddress, $m.model, $m.deviceTag) | Where-Object { $_ }) -join ' | '
            Cadastro = $m.createdDateTime
            Id       = $m.id
            Bruto    = $m
        }
    }
}

function Get-Dispositivos {
    $sel = '$select=id,deviceId,displayName,operatingSystem,operatingSystemVersion,trustType,accountEnabled,registrationDateTime,approximateLastSignInDateTime'
    $d = @(Get-TodasPaginas "v1.0/users/$uid/registeredDevices/microsoft.graph.device?$sel") +
         @(Get-TodasPaginas "v1.0/users/$uid/ownedDevices/microsoft.graph.device?$sel")
    $d | Sort-Object { $_.id } -Unique | ForEach-Object { [pscustomobject]$_ }
}

try {
    switch ($Etapa) {

        'Registrar' {
            $metodos = @(Get-Metodos)
            $metodos | Select-Object Tipo, Detalhe, Cadastro, Id | Export-Csv "$prefixo-metodos.csv" -NoTypeInformation -Encoding UTF8
            $metodos.Bruto | ConvertTo-Json -Depth 6 | Out-File "$prefixo-metodos.json" -Encoding UTF8
            Write-Host "`nMétodos cadastrados: $($metodos.Count)" -ForegroundColor Yellow
            $metodos | Format-Table Tipo, Detalhe, Cadastro -AutoSize

            # Quem cadastrou ou alterou métodos, e de onde (a retenção da auditoria do Entra ID é limitada)
            try {
                $filtro = [uri]::EscapeDataString("loggedByService eq 'Authentication Methods' and targetResources/any(t:t/id eq '$uid')")
                $hist = foreach ($a in (Get-TodasPaginas "v1.0/auditLogs/directoryAudits?`$filter=$filtro")) {
                    [pscustomobject]@{
                        Data        = $a.activityDateTime
                        Atividade   = $a.activityDisplayName
                        Resultado   = $a.result
                        IniciadoPor = if ($a.initiatedBy.user) { $a.initiatedBy.user.userPrincipalName } else { $a.initiatedBy.app.displayName }
                        IP          = $a.initiatedBy.user.ipAddress
                        Detalhes    = ($a.additionalDetails | ForEach-Object { "$($_.key)=$($_.value)" }) -join '; '
                    }
                }
                $hist | Sort-Object Data | Export-Csv "$prefixo-auditoria-metodos.csv" -NoTypeInformation -Encoding UTF8
                Write-Host "Eventos de auditoria de métodos: $(@($hist).Count)" -ForegroundColor Yellow
                $hist | Sort-Object Data | Format-Table Data, Atividade, Resultado, IniciadoPor, IP -AutoSize
            } catch { Write-Warning "Não foi possível consultar a auditoria: $($_.Exception.Message)" }

            $disp = @(Get-Dispositivos)
            $disp | Export-Csv "$prefixo-dispositivos.csv" -NoTypeInformation -Encoding UTF8
            Write-Host "Dispositivos vinculados: $($disp.Count)" -ForegroundColor Yellow
            $disp | Format-Table displayName, operatingSystem, trustType, accountEnabled, approximateLastSignInDateTime -AutoSize
        }

        'Revogar' {
            if ($PSCmdlet.ShouldProcess($Upn, 'Revogar todas as sessões e refresh tokens')) {
                Invoke-MgGraphRequest -Method POST -Uri "v1.0/users/$uid/revokeSignInSessions" | Out-Null
                $agora = Get-Date
                $linha = "Sessões revogadas: $($agora.ToString('dd/MM/yyyy HH:mm:ss')) (local) / $($agora.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')) UTC"
                $linha | Out-File "$prefixo-revogacao.txt" -Encoding UTF8
                Write-Host $linha -ForegroundColor Green
                Write-Host 'Observação: tokens de acesso já emitidos continuam válidos até expirar (cerca de 1 hora), salvo em aplicações com avaliação contínua de acesso (CAE).'
            }
        }

        'Excluir' {
            if (-not $WhatIfPreference) {
                $conf = Read-Host "Digite o UPN ($Upn) para confirmar a exclusão de TODOS os métodos de MFA"
                if ($conf -ne $Upn) { Write-Warning 'Confirmação não confere. Nada foi alterado.'; return }
            }
            $log = @()
            # Até 3 passagens: o método padrão só pode ser excluído depois dos demais
            for ($passo = 1; $passo -le 3; $passo++) {
                $restantes = @(Get-Metodos | Where-Object { $_.Tipo -ne 'passwordAuthenticationMethod' })
                if ($restantes.Count -eq 0 -or ($WhatIfPreference -and $passo -gt 1)) { break }
                foreach ($m in $restantes) {
                    $seg = $segmento[$m.Tipo]
                    if (-not $seg) { Write-Warning "Tipo sem rota conhecida: $($m.Tipo) ($($m.Id))"; continue }
                    if (-not $PSCmdlet.ShouldProcess("$($m.Tipo) $($m.Detalhe)", 'Excluir método de autenticação')) { continue }
                    try {
                        Invoke-MgGraphRequest -Method DELETE -Uri "v1.0/users/$uid/authentication/$seg/$($m.Id)" | Out-Null
                        $log += [pscustomobject]@{ Data = Get-Date; Tipo = $m.Tipo; Detalhe = $m.Detalhe; Id = $m.Id; Resultado = 'Excluído' }
                        Write-Host "Excluído: $($m.Tipo)  $($m.Detalhe)" -ForegroundColor Green
                    } catch {
                        if ($passo -eq 3) {
                            $log += [pscustomobject]@{ Data = Get-Date; Tipo = $m.Tipo; Detalhe = $m.Detalhe; Id = $m.Id; Resultado = "Falha: $($_.Exception.Message)" }
                            Write-Warning "Falha ao excluir $($m.Tipo): $($_.Exception.Message)"
                        }
                    }
                }
            }
            if ($log) { $log | Export-Csv "$prefixo-exclusao.csv" -NoTypeInformation -Encoding UTF8 }
            Write-Host "`nMétodos restantes:" -ForegroundColor Yellow
            Get-Metodos | Format-Table Tipo, Detalhe, Cadastro -AutoSize
        }

        'Dispositivos' {
            $log = @()
            foreach ($d in (Get-Dispositivos)) {
                Write-Host "`n$($d.displayName)  SO: $($d.operatingSystem)  Tipo: $($d.trustType)  Habilitado: $($d.accountEnabled)  Último login: $($d.approximateLastSignInDateTime)"
                if (-not $d.accountEnabled) { continue }
                if ($PSCmdlet.ShouldProcess($d.displayName, 'Desabilitar dispositivo no Entra ID')) {
                    Invoke-MgGraphRequest -Method PATCH -Uri "v1.0/devices/$($d.id)" -Body @{ accountEnabled = $false } | Out-Null
                    $log += [pscustomobject]@{ Data = Get-Date; Dispositivo = $d.displayName; SO = $d.operatingSystem; Tipo = $d.trustType; Acao = 'Desabilitado' }
                    Write-Host 'Desabilitado.' -ForegroundColor Green
                }
            }
            if ($log) { $log | Export-Csv "$prefixo-dispositivos-acao.csv" -NoTypeInformation -Encoding UTF8 }
        }

        'Conferir' {
            $metodos = @(Get-Metodos)
            $metodos | Select-Object Tipo, Detalhe, Cadastro, Id | Export-Csv "$prefixo-conferencia.csv" -NoTypeInformation -Encoding UTF8
            Write-Host 'Métodos atuais:' -ForegroundColor Yellow
            $metodos | Format-Table Tipo, Detalhe, Cadastro -AutoSize
        }
    }
    Write-Host "`nEvidências em $PastaSaida" -ForegroundColor Green
}
finally {
    Stop-Transcript | Out-Null
}
