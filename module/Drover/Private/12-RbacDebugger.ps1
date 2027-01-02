# Native PowerShell Cross-Plane RBAC Debugger (Azure RBAC + Entra + Defender URBAC + GDAP + Lighthouse, PS 5.1 & 7+ compatible)

$script:DroverBuiltInAzureRoles = @{
    '8e3af657-a8ff-443c-a75c-2fe8c4bcb635' = 'Owner'
    'b24988ac-6180-42a0-ab88-20f7382dd24c' = 'Contributor'
    'acdd72a7-3385-48ef-bd42-f606fba81ae7' = 'Reader'
    '18d7d88d-d35e-4fb5-a5c3-7773c20a72d9' = 'User Access Administrator'
    '8d289c81-5878-46d4-8554-54e1e3d8b5cb' = 'Microsoft Sentinel Reader'
    '3e150937-b8fe-4cfb-8069-0eaf05ecd056' = 'Microsoft Sentinel Responder'
    'ab8e14d6-4a74-4a29-9ba8-549422addade' = 'Microsoft Sentinel Contributor'
    '51d6186e-6489-4900-b93f-92e23144cca5' = 'Microsoft Sentinel Playbook Operator'
    'f4c81013-99ee-4d62-a7ee-b3f1f648599a' = 'Microsoft Sentinel Automation Contributor'
    '73c42c96-874c-492b-b04d-ab87d138a893' = 'Log Analytics Reader'
    '92aaf0da-9dab-42b6-94a3-d43ce8d16293' = 'Log Analytics Contributor'
    '87a39d53-fc1b-424a-814c-f7e04687dc9e' = 'Logic App Contributor'
    '515c2055-d9d4-4321-b1b9-bd0c9a0f79fe' = 'Logic App Operator'
    '749f88d5-cbae-40b8-bcfc-e573ddc772fa' = 'Monitoring Contributor'
}

$script:DroverBuiltInEntraRoles = @{
    '62e90394-69f5-4237-9190-012177145e10' = 'Global Administrator'
    '194ae4cb-b126-40b2-bd5b-6091b380977d' = 'Security Administrator'
    '5f2222b1-57c3-48ba-8ad5-d4759f1fde6f' = 'Security Operator'
    '5d6b6bb7-de71-4623-b4af-96380a352509' = 'Security Reader'
    '88d8e3e3-8f55-4a1e-953a-9b9898b8876b' = 'Directory Readers'
}

function Resolve-DroverAzureRoleName {
    param([string]$RoleIdOrName)
    $leaf = ([string]$RoleIdOrName).TrimEnd('/').Split('/')[-1].ToLowerInvariant()
    if ($script:DroverBuiltInAzureRoles.ContainsKey($leaf)) { return $script:DroverBuiltInAzureRoles[$leaf] }
    return [string]$RoleIdOrName
}

function Resolve-DroverEntraRoleName {
    param([string]$RoleIdOrName)
    $leaf = ([string]$RoleIdOrName).TrimEnd('/').Split('/')[-1].ToLowerInvariant()
    if ($script:DroverBuiltInEntraRoles.ContainsKey($leaf)) { return $script:DroverBuiltInEntraRoles[$leaf] }
    return [string]$RoleIdOrName
}

function Read-DroverRbacSnapshot {
    param([string]$Path)
    $raw = ConvertFrom-DroverJson ([System.IO.File]::ReadAllText((Resolve-DroverPath $Path)))
    return @{
        WorkspaceName            = [string](Get-DroverDictValue $raw @('WorkspaceName', 'workspaceName') '')
        TenantId                 = [string](Get-DroverDictValue $raw @('TenantId', 'tenantId') '')
        SentinelUrbacEnabled     = [bool](Get-DroverDictValue $raw @('SentinelUrbacEnabled', 'sentinelUrbacEnabled') $false)
        Principals               = (Get-DroverDictList $raw @('Principals', 'principals'))
        AzureAssignments         = (Get-DroverDictList $raw @('AzureAssignments', 'azureAssignments'))
        EntraAssignments         = (Get-DroverDictList $raw @('EntraAssignments', 'entraAssignments'))
        DefenderUrbacAssignments = (Get-DroverDictList $raw @('DefenderUrbacAssignments', 'defenderUrbacAssignments'))
        LighthouseDelegations    = (Get-DroverDictList $raw @('LighthouseDelegations', 'lighthouseDelegations'))
        GdapRelationships        = (Get-DroverDictList $raw @('GdapRelationships', 'gdapRelationships'))
        CollectionWarnings       = @((Get-DroverDictList $raw @('CollectionWarnings', 'collectionWarnings')) | ForEach-Object { [string]$_ })
    }
}

function Invoke-DroverCollectRbacSnapshot {
    param(
        [object]$Client,
        [string]$TenantId = $null,
        [string]$GraphAccessToken = $null,
        [string]$Cloud = 'AzurePublic'
    )
    $principals = [System.Collections.Generic.List[object]]::new()
    $azAssign = [System.Collections.Generic.List[object]]::new()
    $entraAssign = [System.Collections.Generic.List[object]]::new()
    $defAssign = [System.Collections.Generic.List[object]]::new()
    $lhList = [System.Collections.Generic.List[object]]::new()
    $gdapList = [System.Collections.Generic.List[object]]::new()
    $warnings = [System.Collections.Generic.List[string]]::new()
    $urbacOn = $false

    $ensureP = {
        param([string]$Pid, [string]$PType, [string]$Name)
        foreach ($p in $principals) {
            if ([string](Get-DroverDictValue $p @('PrincipalId', 'principalId') '') -ieq $Pid) { return }
        }
        $principals.Add(@{ PrincipalId = $Pid; DisplayName = $(if ([string]::IsNullOrWhiteSpace($Name)) { $Pid } else { $Name }); PrincipalType = $(if ([string]::IsNullOrWhiteSpace($PType)) { 'User' } else { $PType }); MemberOfGroupIds = @(); GraphAppPermissions = @() })
    }

    $wsScope = $Client.Target.WorkspaceResourcePath
    try {
        $rawAz = @(Invoke-DroverClient -Client $Client -Action 'ListArmCollection' -Payload @{ Path = "$wsScope/providers/Microsoft.Authorization/roleAssignments"; ApiVersion = '2022-04-01'; Query = '&$filter=atScope()' })
        foreach ($a in $rawAz) {
            $props = Get-DroverDictValue $a @('properties')
            if (-not ($props -is [System.Collections.IDictionary])) { continue }
            $pid = [string](Get-DroverDictValue $props @('principalId') '')
            if ([string]::IsNullOrWhiteSpace($pid)) { continue }
            $pt = [string](Get-DroverDictValue $props @('principalType') '')
            $rid = ([string](Get-DroverDictValue $props @('roleDefinitionId') '')).TrimEnd('/').Split('/')[-1]
            $rName = Resolve-DroverAzureRoleName $rid
            $azAssign.Add(@{ PrincipalId = $pid; PrincipalType = $pt; RoleDefinitionId = $rid; RoleName = $rName; Scope = [string](Get-DroverDictValue $props @('scope') $wsScope); IsLighthouseDelegated = $false })
            & $ensureP $pid $pt $pid
        }
    }
    catch { $warnings.Add("Could not list Azure RBAC role assignments: $(($_.Exception.Message -split "`n")[0])") }

    $rgScope = "/subscriptions/$($Client.Target.SubscriptionId)/resourceGroups/$($Client.Target.ResourceGroupName)"
    try {
        $rawLh = @(Invoke-DroverClient -Client $Client -Action 'ListArmCollection' -Payload @{ Path = "$rgScope/providers/Microsoft.ManagedServices/registrationAssignments"; ApiVersion = '2022-10-01'; Query = '&$expandRegistrationDefinition=true' })
        foreach ($lh in $rawLh) {
            $regProps = Get-DroverDictValue (Get-DroverDictValue (Get-DroverDictValue $lh @('properties')) @('registrationDefinition')) @('properties')
            $mTenant = [string](Get-DroverDictValue $regProps @('managedByTenantId') '')
            $assignId = [string](Get-DroverDictValue $lh @('id') (Get-DroverDictValue $lh @('name') ''))
            foreach ($auth in (Get-DroverDictList $regProps @('authorizations'))) {
                $pid = [string](Get-DroverDictValue $auth @('principalId') '')
                if ([string]::IsNullOrWhiteSpace($pid)) { continue }
                $rid = ([string](Get-DroverDictValue $auth @('roleDefinitionId') '')).TrimEnd('/').Split('/')[-1]
                $dn = [string](Get-DroverDictValue $auth @('principalIdDisplayName') $pid)
                $rName = Resolve-DroverAzureRoleName $rid
                $lhList.Add(@{ AssignmentId = $assignId; ManagingTenantId = $mTenant; PrincipalId = $pid; PrincipalDisplayName = $dn; RoleDefinitionId = $rid; RoleName = $rName; Scope = $rgScope })
                $azAssign.Add(@{ PrincipalId = $pid; PrincipalType = 'ServicePrincipal'; RoleDefinitionId = $rid; RoleName = $rName; Scope = $rgScope; IsLighthouseDelegated = $true })
                & $ensureP $pid 'ServicePrincipal' $dn
            }
        }
    }
    catch { $warnings.Add("Could not read Azure Lighthouse delegations: $(($_.Exception.Message -split "`n")[0])") }

    $hasGraph = ($Client.Kind -eq 'Mock') -or (-not [string]::IsNullOrWhiteSpace($TenantId)) -or (-not [string]::IsNullOrWhiteSpace($GraphAccessToken)) -or (-not [string]::IsNullOrWhiteSpace($env:GRAPH_ACCESS_TOKEN))
    if ($hasGraph) {
        try {
            foreach ($ea in @(Invoke-DroverGraphGetPaged -RelativePath '/v1.0/roleManagement/directory/roleAssignments' -Client $Client -TenantId $TenantId -GraphAccessToken $GraphAccessToken -Cloud $Cloud)) {
                $pid = [string](Get-DroverDictValue $ea @('principalId') '')
                $rid = [string](Get-DroverDictValue $ea @('roleDefinitionId') '')
                if ([string]::IsNullOrWhiteSpace($pid) -or [string]::IsNullOrWhiteSpace($rid)) { continue }
                $entraAssign.Add(@{ PrincipalId = $pid; RoleDefinitionId = $rid; RoleName = (Resolve-DroverEntraRoleName $rid) })
                & $ensureP $pid 'User' $pid
            }
        }
        catch { $warnings.Add("Could not read Entra directory role assignments: $(($_.Exception.Message -split "`n")[0])") }

        try {
            foreach ($da in @(Invoke-DroverGraphGetPaged -RelativePath '/beta/roleManagement/defender/roleAssignments' -Client $Client -TenantId $TenantId -GraphAccessToken $GraphAccessToken -Cloud $Cloud)) {
                $pid = [string](Get-DroverDictValue $da @('principalId') '')
                if ([string]::IsNullOrWhiteSpace($pid)) { continue }
                $roleDef = Get-DroverDictValue $da @('roleDefinition')
                $rName = [string](Get-DroverDictValue $roleDef @('displayName') (Get-DroverDictValue $da @('displayName') 'Defender Custom Role'))
                $perms = [System.Collections.Generic.List[string]]::new()
                foreach ($rp in (Get-DroverDictList $roleDef @('rolePermissions'))) {
                    foreach ($act in (Get-DroverDictList $rp @('allowedResourceActions'))) {
                        $perms.Add([string]$act)
                        if (([string]$act).IndexOf('sentinel', [StringComparison]::OrdinalIgnoreCase) -ge 0) { $urbacOn = $true }
                    }
                }
                $scopes = @((Get-DroverDictList $da @('directoryScopeIds')) | Where-Object { [string]$_ -ne '/' } | ForEach-Object { [string]$_ })
                $defAssign.Add(@{ PrincipalId = $pid; RoleName = $rName; Permissions = $perms.ToArray(); ScopedDeviceGroups = $scopes; IsAllDevicesScope = ($scopes.Count -eq 0) })
                & $ensureP $pid 'User' $pid
            }
        }
        catch { $warnings.Add("Could not read Defender Unified RBAC assignments: $(($_.Exception.Message -split "`n")[0])") }

        try {
            foreach ($g in @(Invoke-DroverGraphGetPaged -RelativePath '/v1.0/tenantRelationships/delegatedAdminRelationships' -Client $Client -TenantId $TenantId -GraphAccessToken $GraphAccessToken -Cloud $Cloud)) {
                $rIds = [System.Collections.Generic.List[string]]::new()
                $rNames = [System.Collections.Generic.List[string]]::new()
                $access = Get-DroverDictValue $g @('accessDetails')
                foreach ($ur in (Get-DroverDictList $access @('unifiedRoles'))) {
                    $rid = [string](Get-DroverDictValue $ur @('roleDefinitionId') '')
                    if (-not [string]::IsNullOrWhiteSpace($rid)) { $rIds.Add($rid); $rNames.Add((Resolve-DroverEntraRoleName $rid)) }
                }
                $gdapList.Add(@{
                    RelationshipId    = [string](Get-DroverDictValue $g @('id') '')
                    DisplayName       = [string](Get-DroverDictValue $g @('displayName') '')
                    Status            = [string](Get-DroverDictValue $g @('status') 'active')
                    RoleDefinitionIds = $rIds.ToArray()
                    RoleNames         = $rNames.ToArray()
                })
            }
        }
        catch { $warnings.Add("Could not read GDAP relationships: $(($_.Exception.Message -split "`n")[0])") }
    }
    else {
        $warnings.Add('No Defender/Graph tenant configured (-TenantId / -GraphAccessToken): Entra, Defender URBAC, and GDAP planes were not queried.')
    }

    return @{
        WorkspaceName            = $Client.Target.WorkspaceName
        TenantId                 = [string](Get-DroverCoalesce $TenantId '')
        SentinelUrbacEnabled     = $urbacOn
        Principals               = $principals.ToArray()
        AzureAssignments         = $azAssign.ToArray()
        EntraAssignments         = $entraAssign.ToArray()
        DefenderUrbacAssignments = $defAssign.ToArray()
        LighthouseDelegations    = $lhList.ToArray()
        GdapRelationships        = $gdapList.ToArray()
        CollectionWarnings       = $warnings.ToArray()
    }
}

function Invoke-DroverExplainRbac {
    param([hashtable]$Snapshot, [string]$Selector)
    $principal = $null
    foreach ($p in @($Snapshot.Principals)) {
        $pid = [string](Get-DroverDictValue $p @('PrincipalId', 'principalId') '')
        $dn  = [string](Get-DroverDictValue $p @('DisplayName', 'displayName') '')
        $upn = [string](Get-DroverDictValue $p @('UserPrincipalName', 'userPrincipalName') '')
        if ($pid -ieq $Selector -or $dn -ieq $Selector -or ($upn -and $upn -ieq $Selector)) { $principal = $p; break }
    }
    $principalId = if ($principal) { [string](Get-DroverDictValue $principal @('PrincipalId', 'principalId') $Selector) } else { $Selector }
    $displayName = if ($principal) { [string](Get-DroverDictValue $principal @('DisplayName', 'displayName') $Selector) } else { $Selector }
    $pType = if ($principal) { [string](Get-DroverDictValue $principal @('PrincipalType', 'principalType') 'User') } else { 'Unknown' }

    $effIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    [void]$effIds.Add($principalId)
    if ($principal) {
        foreach ($g in (Get-DroverDictList $principal @('MemberOfGroupIds', 'memberOfGroupIds'))) { [void]$effIds.Add([string]$g) }
    }

    $azRoles = @($Snapshot.AzureAssignments | Where-Object { $effIds.Contains([string](Get-DroverDictValue $_ @('PrincipalId', 'principalId') '')) } | ForEach-Object {
        $rn = [string](Get-DroverDictValue $_ @('RoleName', 'roleName') '')
        if ([string]::IsNullOrWhiteSpace($rn)) { Resolve-DroverAzureRoleName ([string](Get-DroverDictValue $_ @('RoleDefinitionId', 'roleDefinitionId') '')) } else { $rn }
    } | Sort-Object -Unique)

    $entraRoles = @($Snapshot.EntraAssignments | Where-Object { $effIds.Contains([string](Get-DroverDictValue $_ @('PrincipalId', 'principalId') '')) } | ForEach-Object {
        $rn = [string](Get-DroverDictValue $_ @('RoleName', 'roleName') '')
        if ([string]::IsNullOrWhiteSpace($rn)) { Resolve-DroverEntraRoleName ([string](Get-DroverDictValue $_ @('RoleDefinitionId', 'roleDefinitionId') '')) } else { $rn }
    } | Sort-Object -Unique)

    $defAssigns = @($Snapshot.DefenderUrbacAssignments | Where-Object { $effIds.Contains([string](Get-DroverDictValue $_ @('PrincipalId', 'principalId') '')) })
    $defRoles = @($defAssigns | ForEach-Object { [string](Get-DroverDictValue $_ @('RoleName', 'roleName') '') } | Where-Object { $_ } | Sort-Object -Unique)
    $defPerms = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($da in $defAssigns) { foreach ($pm in (Get-DroverDictList $da @('Permissions', 'permissions'))) { [void]$defPerms.Add([string]$pm) } }
    $hasScopedOnly = ($defAssigns.Count -gt 0) -and (@($defAssigns | Where-Object { [bool](Get-DroverDictValue $_ @('IsAllDevicesScope', 'isAllDevicesScope') $true) }).Count -eq 0)
    $graphPerms = if ($principal) { @((Get-DroverDictList $principal @('GraphAppPermissions', 'graphAppPermissions')) | ForEach-Object { [string]$_ } | Sort-Object -Unique) } else { @() }

    $isSpn = $pType -in 'ServicePrincipal', 'ManagedIdentity'
    $hasOwner = ($azRoles -contains 'Owner') -or ($azRoles -contains 'Contributor')
    $hasSentContrib = $hasOwner -or ($azRoles -contains 'Microsoft Sentinel Contributor')
    $hasSentResp = $hasSentContrib -or ($azRoles -contains 'Microsoft Sentinel Responder')
    $hasSentRead = $hasSentResp -or ($azRoles -contains 'Microsoft Sentinel Reader') -or ($azRoles -contains 'Reader')
    $hasLaRead = $hasSentRead -or ($azRoles -contains 'Log Analytics Reader') -or ($azRoles -contains 'Log Analytics Contributor')
    $hasLaWrite = $hasOwner -or ($azRoles -contains 'Log Analytics Contributor') -or ($azRoles -contains 'Monitoring Contributor')
    $hasPlaybook = $hasSentContrib -or ($azRoles -contains 'Microsoft Sentinel Playbook Operator') -or ($azRoles -contains 'Logic App Contributor') -or ($azRoles -contains 'Logic App Operator')

    $isGa = $entraRoles -contains 'Global Administrator'
    $isSecAdmin = $isGa -or ($entraRoles -contains 'Security Administrator')
    $isSecOp = $isSecAdmin -or ($entraRoles -contains 'Security Operator')
    $isSecRead = $isSecOp -or ($entraRoles -contains 'Security Reader')

    $hasUrbac = { param([string[]]$Tokens) foreach ($p in $defPerms) { foreach ($t in $Tokens) { if ($p.IndexOf($t, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true } } }; return $false }
    $hasGraph = { param([string[]]$Perms) foreach ($p in $Perms) { if ($graphPerms -contains $p) { return $true } }; return $false }
    $eval = {
        param([string]$Id, [string]$Name, [bool]$Allowed, [bool]$Partial, [string[]]$Granted, [string[]]$Missing, [string]$Fix)
        $st = if ($Allowed) { 'Allowed' } elseif ($Partial) { 'Partial' } else { 'Denied' }
        $exp = if ($Allowed) { "Granted via $($Granted -join ', ')." } elseif ($Partial) { "Partially granted ($($Granted -join ', ')), missing: $($Missing -join '; ')." } else { "Denied: missing $($Missing -join '; ')." }
        [PSCustomObject]@{ CapabilityId = $Id; CapabilityName = $Name; Status = $st; GrantedBy = $Granted; MissingRequirements = $(if ($Allowed) { @() } else { $Missing }); Explanation = $exp; RecommendedFix = $(if ($Allowed) { $null } else { $Fix }) }
    }

    $urbacOn = [bool]$Snapshot.SentinelUrbacEnabled
    $canIncRead = $hasSentRead -or $isSecRead -or (& $hasUrbac @('Incident/Read', 'Incident/Manage', 'Alerts/Read')) -or (& $hasGraph @('SecurityIncident.Read.All', 'SecurityIncident.ReadWrite.All'))
    $canIncWrite = ($hasSentResp -and ($isSecOp -or (& $hasUrbac @('Incident/Manage', 'Alerts/Manage')) -or (-not $urbacOn))) -or (& $hasGraph @('SecurityIncident.ReadWrite.All'))
    $partIncWrite = (-not $canIncWrite) -and $hasSentResp -and $urbacOn
    $canDetWrite = if ($isSpn) { & $hasGraph @('CustomDetection.ReadWrite.All') } else { $isSecAdmin -or (& $hasUrbac @('DetectionTuning/Manage', 'CustomDetection/Manage')) }
    $partDetWrite = (-not $canDetWrite) -and (-not $isSpn) -and $hasSentContrib
    $canHunt = $isSecRead -or (& $hasUrbac @('AdvancedHunting/Read', 'Hunting/Read')) -or (& $hasGraph @('ThreatHunting.Read.All'))
    $canMdvmBase = $isSecRead -or (& $hasUrbac @('VulnerabilityData/Read', 'VulnerabilityManagement'))
    $canExcl = $isSecAdmin -or (& $hasUrbac @('Exclusions/Manage', 'Indicators/Manage', 'AlertTuning/Manage', 'SecuritySettings/Manage'))

    $caps = @(
        (& $eval 'sentinel.incidents.read'  'View Sentinel Incidents & Unified Queue' $canIncRead $false @($(if ($hasSentRead) { 'Azure: Sentinel Reader+' }); $(if ($isSecRead) { 'Entra: Security Reader+' })) @('Azure Microsoft Sentinel Reader or Defender URBAC Security data (Read)') "Assign 'Microsoft Sentinel Reader' + Defender URBAC 'Security data (Read)'.")
        (& $eval 'sentinel.incidents.write' 'Triage, Assign & Close Unified Incidents' $canIncWrite $partIncWrite @($(if ($hasSentResp) { 'Azure: Sentinel Responder+' }); $(if ($isSecOp) { 'Entra: Security Operator+' })) @('Defender URBAC Incidents (Manage) alongside Azure Sentinel Responder') "Grant Defender URBAC 'Incidents (Manage)' and Azure 'Microsoft Sentinel Responder'.")
        (& $eval 'sentinel.rules.write'     'Deploy Sentinel Analytics Rules & Content Hub' $hasSentContrib $false @($(if ($hasSentContrib) { 'Azure: Sentinel Contributor+' })) @('Azure Microsoft Sentinel Contributor on workspace RG') "Assign 'Microsoft Sentinel Contributor' on the workspace resource group.")
        (& $eval 'defender.detections.write' 'Manage Defender XDR Custom Detections (Graph API)' $canDetWrite $partDetWrite @($(if (& $hasGraph @('CustomDetection.ReadWrite.All')) { 'Graph: CustomDetection.ReadWrite.All' }); $(if ($isSecAdmin) { 'Entra: Security Administrator' })) @($(if ($isSpn) { 'Graph Application permission CustomDetection.ReadWrite.All (Azure Sentinel Contributor does NOT grant this)' } else { 'Defender URBAC Detection tuning (Manage) or Entra Security Administrator' })) $(if ($isSpn) { "Grant Microsoft Graph Application permission 'CustomDetection.ReadWrite.All' with admin consent." } else { "Assign Defender URBAC 'Detection tuning (Manage)'." }))
        (& $eval 'sentinel.kql.read'        'Query Sentinel Log Analytics Tables (KQL)' $hasLaRead $false @($(if ($hasLaRead) { 'Azure: Log Analytics / Sentinel Reader+' })) @('Azure Log Analytics Reader or Sentinel Reader') "Assign 'Microsoft Sentinel Reader' or 'Log Analytics Reader'.")
        (& $eval 'defender.hunting.read'    'Run Defender XDR Advanced Hunting' $canHunt $false @($(if ($isSecRead) { 'Entra: Security Reader+' })) @('Defender URBAC Advanced hunting (Read) or Graph ThreatHunting.Read.All') "Grant Defender URBAC 'Advanced hunting (Read)' (or Graph 'ThreatHunting.Read.All').")
        (& $eval 'sentinel.playbooks.run'   'Trigger & Manage Sentinel Playbooks / Logic Apps' $hasPlaybook $false @($(if ($hasPlaybook) { 'Azure: Playbook Operator / Sentinel Contributor' })) @('Azure Microsoft Sentinel Playbook Operator or Logic App Contributor') "Assign 'Microsoft Sentinel Playbook Operator' on the playbook resource group.")
        (& $eval 'defender.mdvm.read'       'View Defender Vulnerability Management (MDVM) Dashboards' ($canMdvmBase -and -not $hasScopedOnly) ($canMdvmBase -and $hasScopedOnly) @($(if ($canMdvmBase) { 'Defender URBAC / Entra MDVM Read' })) @($(if ($hasScopedOnly) { 'Restricted device-group scope can cause blank MDVM dashboards' } else { 'Defender URBAC Vulnerability management (Read)' })) $(if ($hasScopedOnly) { 'Expand Defender URBAC device-group data scope if MDVM dashboards appear blank.' } else { "Assign Defender URBAC 'Vulnerability management (Read)'." }))
        (& $eval 'defender.exclusions.write' 'Manage Defender Exclusions, Indicators & Alert Tuning' $canExcl $false @($(if ($isSecAdmin) { 'Entra: Security Administrator' })) @('Defender URBAC Security settings / Exclusions (Manage)') "Assign scoped Defender URBAC 'Security settings (Manage)'.")
        (& $eval 'sentinel.datalake.write'  'Manage Sentinel Table Plans (Data Lake) & DCRs' $hasLaWrite $false @($(if ($hasLaWrite) { 'Azure: Log Analytics / Monitoring Contributor' })) @('Azure Log Analytics Contributor and Monitoring Contributor') "Assign 'Log Analytics Contributor' and 'Monitoring Contributor'.")
        (& $eval 'sentinel.unified.onboard' 'Onboard / Manage Primary Workspace in Defender Portal' ($isSecAdmin -and $hasOwner) ($isSecAdmin -xor $hasOwner) @($(if ($isSecAdmin) { 'Entra: Security/Global Admin' }); $(if ($hasOwner) { 'Azure: Owner/Contributor' })) @('Requires BOTH Entra Security/Global Admin AND Azure Owner/Contributor') 'Use PIM-elevated Security Administrator + Azure Owner/Contributor for onboarding only.')
    )

    return [PSCustomObject]@{
        PSTypeName           = 'Drover.RbacExplainReport'
        WorkspaceName        = $Snapshot.WorkspaceName
        PrincipalId          = $principalId
        DisplayName          = $displayName
        PrincipalType        = $pType
        SentinelUrbacEnabled = $urbacOn
        AzureRoles           = $azRoles
        EntraRoles           = $entraRoles
        DefenderUrbacRoles   = $defRoles
        GraphAppPermissions  = $graphPerms
        AllowedCount         = @($caps | Where-Object { $_.Status -eq 'Allowed' }).Count
        PartialCount         = @($caps | Where-Object { $_.Status -eq 'Partial' }).Count
        DeniedCount          = @($caps | Where-Object { $_.Status -eq 'Denied' }).Count
        Capabilities         = $caps
        Warnings             = @($Snapshot.CollectionWarnings)
    }
}

function Invoke-DroverUrbacCheck {
    param([hashtable]$Snapshot)
    $findings = [System.Collections.Generic.List[object]]::new()

    foreach ($lh in @($Snapshot.LighthouseDelegations)) {
        $dn = [string](Get-DroverDictValue $lh @('PrincipalDisplayName', 'principalDisplayName') '')
        $rn = [string](Get-DroverDictValue $lh @('RoleName', 'roleName') '')
        $mt = [string](Get-DroverDictValue $lh @('ManagingTenantId', 'managingTenantId') '')
        $findings.Add([PSCustomObject]@{ Severity = 'Error'; Code = 'DR-RBAC-001'; Plane = 'Lighthouse'; Subject = "$dn ($rn)"; Message = "Azure Lighthouse delegation from managing tenant '$mt' grants '$rn'. Activating Sentinel Unified RBAC can break Lighthouse-delegated automation and service principals."; Fix = 'Test URBAC activation in a non-prod workspace first and maintain explicit Entra B2B/GDAP + ARM delegation.' })
    }

    foreach ($sp in @($Snapshot.Principals | Where-Object { [string](Get-DroverDictValue $_ @('PrincipalType', 'principalType') '') -ieq 'ServicePrincipal' })) {
        $spId = [string](Get-DroverDictValue $sp @('PrincipalId', 'principalId') '')
        $spName = [string](Get-DroverDictValue $sp @('DisplayName', 'displayName') $spId)
        $az = @($Snapshot.AzureAssignments | Where-Object { [string](Get-DroverDictValue $_ @('PrincipalId', 'principalId') '') -ieq $spId -and ([string](Get-DroverDictValue $_ @('RoleName', 'roleName') '')).IndexOf('Sentinel', [StringComparison]::OrdinalIgnoreCase) -ge 0 })
        $gp = @((Get-DroverDictList $sp @('GraphAppPermissions', 'graphAppPermissions')) | ForEach-Object { [string]$_ })
        if ($az.Count -gt 0 -and -not ($gp -contains 'CustomDetection.Read.All') -and -not ($gp -contains 'CustomDetection.ReadWrite.All')) {
            $findings.Add([PSCustomObject]@{ Severity = 'Warning'; Code = 'DR-RBAC-002'; Plane = 'ServicePrincipal'; Subject = $spName; Message = 'Service principal holds Azure Sentinel role(s) but no Microsoft Graph CustomDetection.* permission; Defender XDR custom detection calls will return 403.'; Fix = 'Grant CustomDetection.Read.All or CustomDetection.ReadWrite.All only if this SPN manages Defender XDR detections.' })
        }
    }

    foreach ($g in @($Snapshot.GdapRelationships | Where-Object { [string](Get-DroverDictValue $_ @('Status', 'status') 'active') -ieq 'active' })) {
        $rNames = @((Get-DroverDictList $g @('RoleNames', 'roleNames')) | ForEach-Object { [string]$_ })
        $broad = @($rNames | Where-Object { $_ -in 'Global Administrator', 'Security Administrator', 'Directory Readers' } | Sort-Object -Unique)
        if ($broad.Count -gt 0) {
            $findings.Add([PSCustomObject]@{ Severity = 'Warning'; Code = 'DR-RBAC-003'; Plane = 'GDAP'; Subject = [string](Get-DroverDictValue $g @('DisplayName', 'displayName') ''); Message = "Active GDAP relationship grants broad Entra role(s): $($broad -join ', ')."; Fix = 'Replace broad GDAP admin roles with scoped Defender URBAC + minimal GDAP Security Operator/Reader roles.' })
        }
    }

    foreach ($u in @($Snapshot.Principals | Where-Object { [string](Get-DroverDictValue $_ @('PrincipalType', 'principalType') '') -ieq 'User' })) {
        $uid = [string](Get-DroverDictValue $u @('PrincipalId', 'principalId') '')
        $uName = [string](Get-DroverDictValue $u @('DisplayName', 'displayName') $uid)
        $hasSentAz = @($Snapshot.AzureAssignments | Where-Object { [string](Get-DroverDictValue $_ @('PrincipalId', 'principalId') '') -ieq $uid -and ([string](Get-DroverDictValue $_ @('RoleName', 'roleName') '')).IndexOf('Sentinel', [StringComparison]::OrdinalIgnoreCase) -ge 0 }).Count -gt 0
        $hasEntra = @($Snapshot.EntraAssignments | Where-Object { [string](Get-DroverDictValue $_ @('PrincipalId', 'principalId') '') -ieq $uid }).Count -gt 0
        $hasDef = @($Snapshot.DefenderUrbacAssignments | Where-Object { [string](Get-DroverDictValue $_ @('PrincipalId', 'principalId') '') -ieq $uid }).Count -gt 0
        if ($hasSentAz -and -not $hasEntra -and -not $hasDef) {
            $findings.Add([PSCustomObject]@{ Severity = 'Warning'; Code = 'DR-RBAC-004'; Plane = 'DualPlane'; Subject = $uName; Message = 'Has Azure Sentinel RBAC role(s) but no Entra Security role and no Defender URBAC assignment; Defender XDR blades will be blank or 403.'; Fix = 'Assign a matching Defender Unified RBAC role before cutover.' })
        }
    }

    $hasAutoContrib = @($Snapshot.AzureAssignments | Where-Object {
        [string](Get-DroverDictValue $_ @('RoleDefinitionId', 'roleDefinitionId') '') -ieq 'f4c81013-99ee-4d62-a7ee-b3f1f648599a' -or
        [string](Get-DroverDictValue $_ @('RoleName', 'roleName') '') -ieq 'Microsoft Sentinel Automation Contributor'
    }).Count -gt 0
    if (-not $hasAutoContrib -and @($Snapshot.AzureAssignments).Count -gt 0) {
        $findings.Add([PSCustomObject]@{ Severity = 'Warning'; Code = 'DR-RBAC-005'; Plane = 'PlaybookRBAC'; Subject = [string]$Snapshot.WorkspaceName; Message = "No 'Microsoft Sentinel Automation Contributor' assignment observed in scope; automation rules will fail to trigger playbooks."; Fix = "Grant 'Microsoft Sentinel Automation Contributor' to Azure Security Insights on playbook resource groups." })
    }

    foreach ($da in @($Snapshot.DefenderUrbacAssignments)) {
        $allDev = [bool](Get-DroverDictValue $da @('IsAllDevicesScope', 'isAllDevicesScope') $true)
        $scopes = (Get-DroverDictList $da @('ScopedDeviceGroups', 'scopedDeviceGroups'))
        if (-not $allDev -and $scopes.Count -gt 0) {
            $findings.Add([PSCustomObject]@{ Severity = 'Info'; Code = 'DR-RBAC-006'; Plane = 'DefenderURBAC'; Subject = [string](Get-DroverDictValue $da @('RoleName', 'roleName') ''); Message = "URBAC assignment is restricted to $($scopes.Count) device group(s); analysts may see blank MDVM dashboards."; Fix = 'Confirm restricted device-group scope is intentional.' })
        }
    }

    $errCount = @($findings | Where-Object { $_.Severity -eq 'Error' }).Count
    $warnCount = @($findings | Where-Object { $_.Severity -eq 'Warning' }).Count
    return [PSCustomObject]@{
        PSTypeName           = 'Drover.UrbacMigrationReport'
        WorkspaceName        = $Snapshot.WorkspaceName
        GeneratedAt          = [DateTimeOffset]::UtcNow
        SentinelUrbacEnabled = [bool]$Snapshot.SentinelUrbacEnabled
        SafeToActivateUrbac  = ($errCount -eq 0)
        ErrorCount           = $errCount
        WarningCount         = $warnCount
        Findings             = $findings.ToArray()
        Warnings             = @($Snapshot.CollectionWarnings)
    }
}

function Get-DroverRbacPersonaBlueprints {
    return @(
        [PSCustomObject]@{ Id = 'tier1'; Name = 'SOC Tier 1 Analyst (Triage)'; Description = 'Reads unified incident queue, runs KQL & Advanced Hunting, triages incidents without changing rules or exclusions.'; AzureRbacRoles = @('Microsoft Sentinel Responder'); DefenderUrbacPermissions = @('SecurityData/Alerts/Manage', 'SecurityData/Incidents/Manage', 'SecurityOperations/AdvancedHunting/Read'); EntraRoles = @(); GraphPermissions = @(); Notes = 'Zero Entra directory admin roles required.' }
        [PSCustomObject]@{ Id = 'tier2'; Name = 'SOC Tier 2 / Incident Responder'; Description = 'Full incident investigation, manual playbook execution, containment actions, and MDVM visibility.'; AzureRbacRoles = @('Microsoft Sentinel Responder', 'Microsoft Sentinel Playbook Operator'); DefenderUrbacPermissions = @('SecurityData/Incidents/Manage', 'SecurityOperations/AdvancedHunting/Read', 'SecurityOperations/Response/Manage', 'VulnerabilityManagement/VulnerabilityData/Read'); EntraRoles = @(); GraphPermissions = @(); Notes = 'Use PIM for high-impact containment actions.' }
        [PSCustomObject]@{ Id = 'detection-engineer'; Name = 'Detection Engineer (Sentinel + Defender XDR)'; Description = 'Authors and deploys Sentinel analytics rules, watchlists, parsers, and Defender XDR custom detections via GitOps.'; AzureRbacRoles = @('Microsoft Sentinel Contributor', 'Log Analytics Reader'); DefenderUrbacPermissions = @('SecurityOperations/DetectionTuning/Manage', 'SecurityOperations/AdvancedHunting/Read'); EntraRoles = @(); GraphPermissions = @('CustomDetection.ReadWrite.All (via CI SPN)'); Notes = 'Keep production writes behind CI/CD rather than standing portal write access.' }
        [PSCustomObject]@{ Id = 'hunter'; Name = 'Threat Hunter (Read-Only)'; Description = 'Runs Log Analytics, Sentinel Data Lake, and Defender Advanced Hunting queries read-only.'; AzureRbacRoles = @('Microsoft Sentinel Reader', 'Log Analytics Reader'); DefenderUrbacPermissions = @('SecurityOperations/AdvancedHunting/Read', 'SecurityData/Incidents/Read'); EntraRoles = @(); GraphPermissions = @(); Notes = 'Strictly read-only across both planes.' }
        [PSCustomObject]@{ Id = 'mssp-readonly'; Name = 'MSSP Cross-Tenant Read-Only Analyst'; Description = 'Monitors customer Sentinel & Defender XDR queues with least-privilege GDAP + Lighthouse boundaries.'; AzureRbacRoles = @('Microsoft Sentinel Reader (via Azure Lighthouse)'); DefenderUrbacPermissions = @('SecurityData/Incidents/Read', 'SecurityOperations/AdvancedHunting/Read (via MTO / Entra B2B)'); EntraRoles = @('Security Reader (only if URBAC/MTO not yet active)'); GraphPermissions = @(); Notes = 'Avoid GDAP Global Administrator or Directory Readers.' }
        [PSCustomObject]@{ Id = 'ci-spn'; Name = 'Drover CI/CD Deployment Service Principal'; Description = 'Automated GitOps pipeline identity for Sentinel ARM + Defender XDR Graph custom detections.'; AzureRbacRoles = @('Microsoft Sentinel Contributor (on workspace RG)', 'Log Analytics Reader'); DefenderUrbacPermissions = @(); EntraRoles = @(); GraphPermissions = @('CustomDetection.ReadWrite.All (Application, admin consent)'); Notes = 'Use workload identity federation (OIDC) instead of client secrets.' }
    )
}
