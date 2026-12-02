BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'src' 'XDRConverter.psd1') -Force
    $script:SentinelFixtures = Join-Path $PSScriptRoot 'Fixtures' 'Sentinel'
    $script:DetectionSchema = Join-Path $PSScriptRoot '..' 'CustomDetection.schema.json'

    function New-SentinelRule {
        @{
            id = '40b974e2-0065-49f9-a739-5c347d521173'
            name = 'Sentinel conversion test'
            kind = 'Scheduled'
            enabled = $true
            description = 'A source description'
            severity = 'Medium'
            query = 'DeviceProcessEvents | where false'
            queryFrequency = '1h'
            queryPeriod = '4h'
            triggerOperator = 'gt'
            triggerThreshold = 0
            tactics = @('Execution', 'Persistence')
            relevantTechniques = @('T1059.001', 'T1547.001')
            eventGroupingSettings = @{ aggregationKind = 'AlertPerResult' }
            suppressionEnabled = $false
            suppressionDuration = '1h'
            incidentConfiguration = @{ createIncident = $true; groupingConfiguration = @{ enabled = $false; matchingMethod = 'AllEntities'; lookbackDuration = '5h' } }
            entityMappings = @(
                @{ entityType = 'Account'; fieldMappings = @(@{ identifier = 'Name'; columnName = 'AccountName' }, @{ identifier = 'UPNSuffix'; columnName = 'AccountDomain' }) },
                @{ entityType = 'Host'; fieldMappings = @(@{ identifier = 'HostName'; columnName = 'DeviceName' }) }
            )
            customDetails = @{ Process = 'FileName' }
        }
    }
}

AfterAll { Remove-Module XDRConverter -ErrorAction SilentlyContinue }

Describe 'ConvertFrom-SentinelAnalyticsRule' {
    It 'Is exported on normal import' {
        (Get-Command ConvertFrom-SentinelAnalyticsRule).ModuleName | Should -Be 'XDRConverter'
    }

    #region Authentic fixtures from SentinelARConverter 9b9cd1660bc878768ec041d4d38e1a23f5367f40
    It 'Converts <File> through the existing schema and Graph serializer' -ForEach @(
        @{ File = 'Scheduled.yaml'; Count = 1 }
        @{ File = 'Scheduled.json'; Count = 1 }
        @{ File = 'NRT.yaml'; Count = 1 }
        @{ File = 'ScheduledWithAlertDetailsOverride.yaml'; Count = 1 }
        @{ File = 'ScheduledNRTMultiple.json'; Count = 2 }
    ) {
        $yamlRules = @(ConvertFrom-SentinelAnalyticsRule -InputFile (Join-Path $script:SentinelFixtures $File) -WarningAction SilentlyContinue -WarningVariable notices)
        $yamlRules.Count | Should -Be $Count
        @($notices).Count | Should -Be $Count
        foreach ($yaml in $yamlRules) {
            $rule = ConvertFrom-Yaml $yaml
            Test-Json -Json ($rule | ConvertTo-Json -Depth 100) -SchemaFile $script:DetectionSchema | Should -BeTrue
            if ($rule.frequency -eq 'PT0S') {
                $rule.eventGroupingKind | Should -Be 'alertPerEvent'
                $rule.isExcludedFromIncidentCorrelation | Should -BeFalse
                "$notices" | Should -Match 'NRT does not support SingleAlert'
            } else {
                $rule.eventGroupingKind | Should -Be 'singleAlert'
                $rule.isExcludedFromIncidentCorrelation | Should -BeTrue
            }
            $rule.isEnabled | Should -BeFalse
            $path = Join-Path $TestDrive "$($rule.guid).yaml"
            Set-Content -LiteralPath $path -Value $yaml
            $body = ConvertTo-CustomDetectionJson -InputFile $path | ConvertFrom-Json
            $body.queryCondition.queryText | Should -BeExactly $rule.queryText
            $body.id | Should -Be "rule-$($rule.guid)"
            $body.status | Should -Be 'disabled'
        }
    }

    It 'Preserves original fixture KQL and dynamic title and description' {
        $path = Join-Path $script:SentinelFixtures 'ScheduledWithAlertDetailsOverride.yaml'
        $source = Get-Content $path -Raw | ConvertFrom-Yaml
        $rule = ConvertFrom-SentinelAnalyticsRule -InputFile $path -WarningAction SilentlyContinue | ConvertFrom-Yaml
        $rule.queryText | Should -BeExactly $source.query
        $rule.alertTitle | Should -BeExactly $source.alertDetailsOverride.alertDisplayNameFormat
        $rule.alertDescription | Should -BeExactly $source.alertDetailsOverride.alertDescriptionFormat
        $rule.frequency | Should -Be 'PT6H'
        $rule.lookback | Should -Be 'PT6H'
    }
    #endregion

    It 'Preserves enabled state, supported mappings and per-tactic techniques' {
        $source = New-SentinelRule
        $source.requiredDataConnectors = @(@{ connectorId = 'SecurityEvents'; dataTypes = @('SecurityEvent') })
        $body = $source | ConvertFrom-SentinelAnalyticsRule -OutputFormat Json -WarningAction SilentlyContinue -WarningVariable notices | ConvertFrom-Json
        $body.status | Should -Be 'enabled'
        $body.schedule.frequency | Should -Be 'PT1H'
        $body.schedule.lookback | Should -Be 'PT4H'
        $body.detectionAction.alertTemplate.eventGroupingKind | Should -Be 'alertPerEvent'
        $body.detectionAction.incidentConfiguration.isExcludedFromIncidentCorrelation | Should -BeFalse
        $body.detectionAction.alertTemplate.entityMappings.accounts[0].nameColumn | Should -Be 'AccountName'
        $body.detectionAction.alertTemplate.entityMappings.accounts[0].upnSuffixColumn | Should -Be 'AccountDomain'
        $body.detectionAction.alertTemplate.customDetails.Process | Should -Be 'FileName'
        $body.detectionAction.alertTemplate.tactics[0].techniques[0].technique | Should -Be 'T1059'
        $body.detectionAction.alertTemplate.tactics[0].techniques[0].subTechniques | Should -Be @('T1059.001')
        $body.detectionAction.alertTemplate.tactics[1].techniques[0].technique | Should -Be 'T1547'
        "$notices" | Should -Not -Match 'suppression|groupingConfiguration|Output is disabled|requiredDataConnectors'
        $body.PSObject.Properties.Name | Should -Not -Contain 'requiredDataConnectors'
        $source.enabled | Should -BeTrue
        $source.Keys | Should -Not -Contain 'guid'
    }

    It 'Collects all losses into one warning and disables the draft' {
        $source = New-SentinelRule
        $source.triggerThreshold = 5
        $source.suppressionEnabled = $true
        $source.startTimeUtc = '2030-01-01T00:00:00Z'
        $source.incidentConfiguration.createIncident = $false
        $source.incidentConfiguration.groupingConfiguration.enabled = $true
        $source.incidentConfiguration.groupingConfiguration.reopenClosedIncident = $true
        $source.alertDetailsOverride = @{ alertSeverityColumnName = 'Severity'; alertTacticsColumnName = 'Tactic'; alertDynamicProperties = @(@{ alertProperty = 'AlertLink'; value = 'Link' }); futureOverride = 'new' }
        $source.futureBehavior = $true
        $source.entityMappings[0].futureEntityProperty = 'new'
        $source.entityMappings[0].fieldMappings[0].futureFieldProperty = 'new'
        $source.entityMappings += @{ entityType = 'FileHash'; fieldMappings = @(@{ identifier = 'Algorithm'; columnName = 'Algorithm' }, @{ identifier = 'Value'; columnName = 'Hash' }) }
        $source.relevantTechniques += 'T9999'
        $rule = ConvertFrom-SentinelAnalyticsRule -InputObject $source -WarningAction SilentlyContinue -WarningVariable notices | ConvertFrom-Yaml
        $rule.isEnabled | Should -BeFalse
        $rule.queryText | Should -BeExactly $source.query
        @($notices).Count | Should -Be 1
        foreach ($feature in @('triggerOperator/triggerThreshold', 'suppressionEnabled/suppressionDuration', 'startTimeUtc', 'createIncident', 'groupingConfiguration', 'reopenClosedIncident', 'alertSeverityColumnName', 'alertTacticsColumnName', 'alertDynamicProperties', 'futureOverride', 'futureBehavior', 'FileHash', 'T9999')) {
            "$notices" | Should -Match ([regex]::Escape($feature))
        }
        "$notices" | Should -Match '\[UnmappedSource\] futureBehavior:'
        "$notices" | Should -Match '\[UnmappedSource\] alertDetailsOverride.futureOverride:'
        "$notices" | Should -Match '\[UnmappedSource\] entityMappings\[0\].futureEntityProperty:'
        "$notices" | Should -Match '\[UnmappedSource\] entityMappings\[0\].fieldMappings.futureFieldProperty:'
        "$notices" | Should -Match '\[ConverterGap\].*FileHash.*not implemented'
        "$notices" | Should -Match '\[TargetValidation\] techniques/relevantTechniques/subTechniques:'
        Test-Json -Json ($rule | ConvertTo-Json -Depth 100) -SchemaFile $script:DetectionSchema | Should -BeTrue
    }

    It 'Defaults missing source enabled state to disabled and missing event grouping to SingleAlert' {
        $source = New-SentinelRule
        $source.Remove('enabled')
        $source.Remove('eventGroupingSettings')
        $rule = $source | ConvertFrom-SentinelAnalyticsRule -WarningAction SilentlyContinue | ConvertFrom-Yaml
        $rule.isEnabled | Should -BeFalse
        $rule.eventGroupingKind | Should -Be 'singleAlert'
    }

    It 'Converts NRT to zero frequency without lookback and reports eligibility' {
        $source = New-SentinelRule
        $source.kind = 'NRT'
        $body = $source | ConvertFrom-SentinelAnalyticsRule -OutputFormat Json -WarningAction SilentlyContinue -WarningVariable notices | ConvertFrom-Json
        $body.schedule.frequency | Should -Be 'PT0S'
        $body.schedule.PSObject.Properties.Name | Should -Not -Contain 'lookback'
        "$notices" | Should -Match 'continuous-query eligibility'
        "$notices" | Should -Match '\[TargetValidation\] queryFrequency:'
        "$notices" | Should -Match '\[TargetValidation\] queryPeriod:'
        "$notices" | Should -Not -Match '\[ConverterGap\]'
    }

    It 'Keeps repeated entities and name-only accounts while reporting weak and unmapped identifiers' {
        $source = New-SentinelRule
        $source.entityMappings += @(
            @{ entityType = 'Account'; fieldMappings = @(@{ identifier = 'AadUserId'; columnName = 'TargetAccountId' }, @{ identifier = 'AadTenantId'; columnName = 'TenantId' }) },
            @{ entityType = 'Account'; fieldMappings = @(@{ identifier = 'Name'; columnName = 'Incomplete' }) },
            @{ entityType = 'Account'; fieldMappings = @(@{ identifier = 'NTDomain'; columnName = 'DomainWithoutAccount' }) }
        )
        $body = $source | ConvertFrom-SentinelAnalyticsRule -OutputFormat Json -WarningAction SilentlyContinue -WarningVariable notices | ConvertFrom-Json
        @($body.detectionAction.alertTemplate.entityMappings.accounts).Count | Should -Be 3
        $body.detectionAction.alertTemplate.entityMappings.accounts[1].aadUserIdColumn | Should -Be 'TargetAccountId'
        "$notices" | Should -Match '\[ApiUnavailable\] entityMappings\[2\].AadTenantId:'
        "$notices" | Should -Match '\[SourceValidation\] entityMappings\[4\]:'
        $body.detectionAction.alertTemplate.entityMappings.accounts[2].nameColumn | Should -Be 'Incomplete'
        "$notices" | Should -Match 'WeakIdentity'
        $body.status | Should -Be 'disabled'
    }

    It 'Uses a visible best-effort FullName mapping for <Column>' -ForEach @(
        @{ Column = 'UserPrincipalName'; Target = 'upnColumn'; Warning = 'BestEffort' }
        @{ Column = 'InitiatingUserPrincipalName'; Target = 'upnColumn'; Warning = 'BestEffort' }
        @{ Column = 'ActorUPN'; Target = 'upnColumn'; Warning = 'BestEffort' }
        @{ Column = 'Initiator'; Target = 'nameColumn'; Warning = 'AmbiguousMapping' }
        @{ Column = 'UserId'; Target = 'nameColumn'; Warning = 'AmbiguousMapping' }
    ) {
        $source = New-SentinelRule
        $source.entityMappings = @(@{ entityType = 'Account'; fieldMappings = @(@{ identifier = 'FullName'; columnName = $Column }) })
        $body = $source | ConvertFrom-SentinelAnalyticsRule -OutputFormat Json -WarningVariable notices -WarningAction SilentlyContinue | ConvertFrom-Json -AsHashtable
        $body.detectionAction.alertTemplate.entityMappings.accounts[0][$Target] | Should -BeExactly $Column
        $body.detectionAction.alertTemplate.entityMappings.accounts[0].Keys | Should -Not -Contain 'aadUserIdColumn'
        $body.queryCondition.queryText | Should -BeExactly $source.query
        $body.status | Should -Be 'disabled'
        @($notices).Count | Should -Be 1
        "$notices" | Should -Match $Warning
    }

    It 'Recognizes redundant FullName fields on the same account and host' {
        $source = New-SentinelRule
        $source.entityMappings[0].fieldMappings += @{ identifier = 'FullName'; columnName = 'AccountUpn' }
        $source.entityMappings[1].fieldMappings += @{ identifier = 'FullName'; columnName = 'DeviceFqdn' }
        $body = $source | ConvertFrom-SentinelAnalyticsRule -OutputFormat Json -WarningVariable notices -WarningAction SilentlyContinue | ConvertFrom-Json
        $body.status | Should -Be 'enabled'
        "$notices" | Should -Not -Match 'FullName|WeakIdentity|BestEffort|AmbiguousMapping'
        $body.detectionAction.alertTemplate.entityMappings.accounts[0].nameColumn | Should -Be 'AccountName'
        $body.detectionAction.alertTemplate.entityMappings.hosts[0].nameColumn | Should -Be 'DeviceName'
    }

    It 'Retains a legacy host FullName without inventing a Defender device ID' {
        $source = New-SentinelRule
        $source.entityMappings = @(@{ entityType = 'Host'; fieldMappings = @(@{ identifier = 'FullName'; columnName = 'Computer' }, @{ identifier = 'AzureID'; columnName = 'EntraDeviceId' }) })
        $body = $source | ConvertFrom-SentinelAnalyticsRule -OutputFormat Json -WarningVariable notices -WarningAction SilentlyContinue | ConvertFrom-Json -AsHashtable
        $body.detectionAction.alertTemplate.entityMappings.hosts[0].nameColumn | Should -Be 'Computer'
        $body.detectionAction.alertTemplate.entityMappings.hosts[0].Keys | Should -Not -Contain 'deviceIdColumn'
        "$notices" | Should -Match 'FullName'
        "$notices" | Should -Match '\[ApiUnavailable\] entityMappings\[0\].AzureID:'
        $body.status | Should -Be 'disabled'
    }

    It 'Maps mailbox aliases and mail cluster fields but reports unsupported preview identifiers' {
        $source = New-SentinelRule
        $source.entityMappings = @(
            @{ entityType = 'Mailbox'; fieldMappings = @(@{ identifier = 'MailboxPrimaryAddress'; columnName = 'Recipient' }, @{ identifier = 'DisplayName'; columnName = 'DisplayName' }) }
            @{ entityType = 'MailCluster'; fieldMappings = @(@{ identifier = 'Query'; columnName = 'ClusterQuery' }, @{ identifier = 'Source'; columnName = 'ClusterSource' }) }
        )
        $body = $source | ConvertFrom-SentinelAnalyticsRule -OutputFormat Json -WarningVariable notices -WarningAction SilentlyContinue | ConvertFrom-Json
        $body.detectionAction.alertTemplate.entityMappings.mailboxes[0].primaryAddressColumn | Should -Be 'Recipient'
        $body.detectionAction.alertTemplate.entityMappings.mailClusters[0].queryColumn | Should -Be 'ClusterQuery'
        $body.detectionAction.alertTemplate.entityMappings.mailClusters[0].sourceColumn | Should -Be 'ClusterSource'
        "$notices" | Should -Match '\[ApiUnavailable\] entityMappings\[0\].DisplayName:'
        "$notices" | Should -Not -Match 'MailboxPrimaryAddress.*omitted|MailCluster.*not mapped'
    }

    It 'Does not guess a hash algorithm from the Value column name' {
        $source = New-SentinelRule
        $source.entityMappings = @(@{ entityType = 'FileHash'; fieldMappings = @(@{ identifier = 'Algorithm'; columnName = 'Algorithm' }, @{ identifier = 'Value'; columnName = 'LooksLikeSHA256' }) })
        $body = $source | ConvertFrom-SentinelAnalyticsRule -OutputFormat Json -WarningVariable notices -WarningAction SilentlyContinue | ConvertFrom-Json -AsHashtable
        $body.detectionAction.alertTemplate.Keys | Should -Not -Contain 'entityMappings'
        "$notices" | Should -Match 'FileHash.*Algorithm'
        "$notices" | Should -Match 'EntityMappingOverrides'
    }

    It 'Distinguishes the cause of an unmapped <Type>.<Identifier>' -ForEach @(
        @{ Type = 'Process'; Identifier = 'CommandLine'; Category = 'ApiUnavailable' }
        @{ Type = 'Malware'; Identifier = 'Name'; Category = 'ApiUnavailable' }
        @{ Type = 'UnknownEntity'; Identifier = 'Name'; Category = 'UnmappedSource' }
        @{ Type = 'Account'; Identifier = 'UnknownIdentifier'; Category = 'UnmappedSource' }
        @{ Type = 'Account'; Identifier = 'ObjectGuid'; Category = 'AmbiguousMapping' }
        @{ Type = 'SecurityGroup'; Identifier = 'ObjectGuid'; Category = 'AmbiguousMapping' }
        @{ Type = 'RegistryKey'; Identifier = 'Hive'; Category = 'ConverterGap' }
        @{ Type = 'CloudApplication'; Identifier = 'SaasId'; Category = 'ConverterGap' }
    ) {
        $source = New-SentinelRule
        $source.entityMappings += @{ entityType = $Type; fieldMappings = @(@{ identifier = $Identifier; columnName = 'UnmappedColumn' }) }
        $body = $source | ConvertFrom-SentinelAnalyticsRule -OutputFormat Json -WarningVariable notices -WarningAction SilentlyContinue | ConvertFrom-Json
        "$notices" | Should -Match ('\[' + $Category + '\] entityMappings\[2\]')
        if ($Category -ne 'ConverterGap') { "$notices" | Should -Not -Match '\[ConverterGap\]' }
        $body.queryCondition.queryText | Should -BeExactly $source.query
        $body.status | Should -Be 'disabled'
        $body.detectionAction.alertTemplate.entityMappings.accounts[0].nameColumn | Should -Be 'AccountName'
    }

    It 'Applies an explicit <Collection> mapping without merging other source entities' -ForEach @(
        @{ Collection = 'files'; Field = 'sha256Column' }
        @{ Collection = 'processes'; Field = 'sha1Column' }
        @{ Collection = 'amazonResources'; Field = 'amazonResourceIdColumn' }
        @{ Collection = 'googleCloudResources'; Field = 'fullResourceNameColumn' }
        @{ Collection = 'oAuthApplications'; Field = 'oAuthAppIdColumn' }
    ) {
        $source = New-SentinelRule
        $overrides = @{ 1 = @{ $Collection = @(@{ $Field = 'VerifiedColumn' }) } }
        $body = $source | ConvertFrom-SentinelAnalyticsRule -EntityMappingOverrides $overrides -OutputFormat Json -WarningVariable notices -WarningAction SilentlyContinue | ConvertFrom-Json -AsHashtable
        $body.detectionAction.alertTemplate.entityMappings[$Collection][0][$Field] | Should -Be 'VerifiedColumn'
        $body.detectionAction.alertTemplate.entityMappings.accounts[0].nameColumn | Should -Be 'AccountName'
        $body.detectionAction.alertTemplate.entityMappings.Keys | Should -Not -Contain 'hosts'
        $body.queryCondition.queryText | Should -BeExactly $source.query
        $body.status | Should -Be 'disabled'
        @($notices).Count | Should -Be 1
        "$notices" | Should -Match 'MappingOverride'
        "$notices" | Should -Match '\[MappingOverride\] entityMappings\[1\].HostName:.*not retained'
        $source.entityMappings[1].entityType | Should -Be 'Host'
    }

    It 'Rejects invalid overrides before writing output' -ForEach @(
        @{ Override = @{ 2 = @{ files = @(@{ sha256Column = 'Hash' }) } } }
        @{ Override = @{ 'bad' = @{ files = @(@{ sha256Column = 'Hash' }) } } }
        @{ Override = @{ 0 = @{ files = @(@{ madeUpColumn = 'Hash' }) } } }
        @{ Override = @{ 0 = @{ teamsMessages = @(@{ idColumn = 'Message' }) } } }
        @{ Override = @{ 0 = @{ files = @(@{ sha256Column = '' }) } } }
        @{ Override = @{ 0 = @{} } }
    ) {
        $output = Join-Path $TestDrive 'invalid-override.yaml'
        { New-SentinelRule | ConvertFrom-SentinelAnalyticsRule -EntityMappingOverrides $Override -OutputFile $output } | Should -Throw
        Test-Path -LiteralPath $output | Should -BeFalse
    }

    It 'Includes top-level subTechniques through the existing tactic validation' {
        $source = New-SentinelRule
        $source.tactics += 'UnrecognizedTactic'
        $source.subTechniques = @('T1059.001', 'T1059.003', 'T9999.001')
        $body = $source | ConvertFrom-SentinelAnalyticsRule -OutputFormat Json -WarningVariable notices -WarningAction SilentlyContinue | ConvertFrom-Json
        $body.detectionAction.alertTemplate.tactics[0].techniques[0].subTechniques | Should -Be @('T1059.001', 'T1059.003')
        "$notices" | Should -Match '\[TargetValidation\] techniques/relevantTechniques/subTechniques:.*T9999.001.*was omitted'
        "$notices" | Should -Match '\[TargetValidation\] tactics:.*UnrecognizedTactic'
        "$notices" | Should -Not -Match '\[ConverterGap\]'
    }

    It 'Preserves source identity through folder naming and JSON import when descriptions contain GUID references' {
        $source = New-SentinelRule
        $source.description = 'See [source:6bb8e22c-4a5f-4d27-8a26-b60a7952d5af] for context.'
        $folder = Join-Path $TestDrive 'identity'
        $source | ConvertFrom-SentinelAnalyticsRule -OutputFolder $folder -OutputFormat Json -WarningAction SilentlyContinue -WarningVariable notices
        $files = @(Get-ChildItem $folder)
        $files.Count | Should -Be 1
        $files[0].BaseName | Should -Be $source.id
        $body = Get-Content $files[0].FullName -Raw | ConvertFrom-Json
        $body.description | Should -BeExactly $source.description
        $body.detectionAction.alertTemplate.description | Should -Be 'See source:6bb8e22c-4a5f-4d27-8a26-b60a7952d5af for context.'
        $restored = ConvertTo-CustomDetectionYaml -InputFile $files[0].FullName | ConvertFrom-Yaml
        $restored.guid | Should -Be $source.id
        $restored.isEnabled | Should -BeFalse
        "$notices" | Should -Match 'identity tags'
    }

    It 'Uses an explicit fallback when no tactic is supplied' {
        $source = New-SentinelRule
        $source.Remove('tactics')
        $source.Remove('relevantTechniques')
        $rule = $source | ConvertFrom-SentinelAnalyticsRule -WarningAction SilentlyContinue -WarningVariable notices | ConvertFrom-Yaml
        $rule.tactics[0].tactic | Should -Be 'SuspiciousActivity'
        $rule.isEnabled | Should -BeFalse
        "$notices" | Should -Match 'no supported tactic'
    }

    It 'Reports custom detail and dynamic template limits without emitting invalid fields' {
        $source = New-SentinelRule
        $source.customDetails = @{}
        1..21 | ForEach-Object { $source.customDetails["Key$_"] = "Column$_" }
        $source.alertDetailsOverride = @{ alertDisplayNameFormat = '{{A}} {{B}} {{C}} {{D}}' }
        $rule = $source | ConvertFrom-SentinelAnalyticsRule -WarningAction SilentlyContinue -WarningVariable notices | ConvertFrom-Yaml
        $rule.Keys | Should -Not -Contain 'customDetails'
        $rule.alertTitle | Should -Be $source.name
        "$notices" | Should -Match '20 pairs'
        "$notices" | Should -Match 'three query columns'
        $rule.isEnabled | Should -BeFalse
    }

    It 'Preserves query dependencies and reports required manual adaptation' {
        $source = New-SentinelRule
        $source.query = "workspace('other').SecurityEvent | where EventID == %%EVENT%%"
        $source.requiredDataConnectors = @(@{ connectorId = 'SecurityEvents'; dataTypes = @('SecurityEvent') })
        $rule = $source | ConvertFrom-SentinelAnalyticsRule -WarningAction SilentlyContinue -WarningVariable notices | ConvertFrom-Yaml
        $rule.queryText | Should -BeExactly $source.query
        "$notices" | Should -Not -Match 'requiredDataConnectors'
        $rule.Keys | Should -Not -Contain 'requiredDataConnectors'
        "$notices" | Should -Match 'manual adaptation'
        $rule.isEnabled | Should -BeFalse
    }

    It 'Uses the ARM instance GUID, not the template GUID, for both resource type variants' -ForEach @(
        @{ Type = 'Microsoft.SecurityInsights/alertRules' }
        @{ Type = 'Microsoft.OperationalInsights/workspaces/providers/alertRules' }
    ) {
        $properties = New-SentinelRule
        $properties.displayName = $properties.name
        $properties.alertRuleTemplateName = '6bb8e22c-4a5f-4d27-8a26-b60a7952d5af'
        $properties.Remove('id'); $properties.Remove('name'); $properties.Remove('kind')
        $resource = @{ type = $Type; kind = 'Scheduled'; name = '40b974e2-0065-49f9-a739-5c347d521173'; properties = $properties }
        $rule = $resource | ConvertFrom-SentinelAnalyticsRule -WarningAction SilentlyContinue | ConvertFrom-Yaml
        $rule.guid | Should -Be $resource.name
        $rule.isEnabled | Should -BeTrue
    }

    It 'Warns about automation in ARM templates and disables the affected drafts' {
        $template = Get-Content (Join-Path $script:SentinelFixtures 'Scheduled.json') -Raw | ConvertFrom-Json -AsHashtable
        $template.resources += @{ type = 'Microsoft.SecurityInsights/automationRules'; name = 'automation'; properties = @{ actions = @() } }
        $rule = $template | ConvertFrom-SentinelAnalyticsRule -WarningAction SilentlyContinue -WarningVariable notices | ConvertFrom-Yaml
        "$notices" | Should -Match '\[ConversionScope\] resources:.*automationRules'
        @($notices).Count | Should -Be 1
        $rule.isEnabled | Should -BeFalse
    }

    It 'Rejects invalid required input: <Case>' -ForEach @(
        @{ Case = 'kind'; Modify = { param($r) $r.kind = 'Fusion' }; ExpectedError = '*Only Scheduled and NRT*' }
        @{ Case = 'id'; Modify = { param($r) $r.id = 'not-a-guid' }; ExpectedError = '*source GUID*' }
        @{ Case = 'query'; Modify = { param($r) $r.query = '' }; ExpectedError = '*query*' }
        @{ Case = 'enabled'; Modify = { param($r) $r.enabled = 'yes' }; ExpectedError = '*expected true or false*' }
        @{ Case = 'duration'; Modify = { param($r) $r.queryFrequency = 'monthly' }; ExpectedError = '*queryFrequency*' }
        @{ Case = 'lookback'; Modify = { param($r) $r.queryPeriod = '30m' }; ExpectedError = '*lookback at least*' }
        @{ Case = 'unknown aggregation'; Modify = { param($r) $r.eventGroupingSettings.aggregationKind = 'other' }; ExpectedError = '*aggregationKind*' }
        @{ Case = 'nested type'; Modify = { param($r) $r.incidentConfiguration = 'text' }; ExpectedError = '*expected an object*' }
    ) {
        $source = New-SentinelRule
        & $Modify $source
        { $source | ConvertFrom-SentinelAnalyticsRule -WarningAction SilentlyContinue } | Should -Throw $ExpectedError
    }

    It 'Rejects unresolved ARM property expressions before creating output' {
        $template = Get-Content (Join-Path $script:SentinelFixtures 'Scheduled.json') -Raw | ConvertFrom-Json -AsHashtable
        $template.resources[0].properties.query = "[parameters('query')]"
        $path = Join-Path $TestDrive 'unresolved.yaml'
        { $template | ConvertFrom-SentinelAnalyticsRule -OutputFile $path } | Should -Throw '*unresolved ARM expression*'
        Test-Path $path | Should -BeFalse
    }

    It 'Writes multiple rules into a folder with stable GUID filenames' {
        $folder = Join-Path $TestDrive 'batch'
        ConvertFrom-SentinelAnalyticsRule -InputFile (Join-Path $script:SentinelFixtures 'ScheduledNRTMultiple.json') -OutputFolder $folder -OutputFormat Json -WarningAction SilentlyContinue
        $files = @(Get-ChildItem $folder -Filter '*.json')
        $files.Count | Should -Be 2
        foreach ($file in $files) {
            $rule = Get-Content $file.FullName -Raw | ConvertFrom-Json
            $rule.id | Should -Be "rule-$($file.BaseName)"
        }
    }

    It 'Rejects multiple rules for OutputFile, duplicate folder names, and conflicting destinations before writing' {
        $source = New-SentinelRule
        $path = Join-Path $TestDrive 'multiple.yaml'
        $folder = Join-Path $TestDrive 'duplicates'
        { @($source, $source) | ConvertFrom-SentinelAnalyticsRule -OutputFile $path } | Should -Throw '*exactly one rule*'
        { ConvertFrom-SentinelAnalyticsRule -InputObject @($source, $source) -OutputFolder $folder } | Should -Throw '*Duplicate source GUIDs*'
        { $source | ConvertFrom-SentinelAnalyticsRule -OutputFolder $folder -OutputFile $path } | Should -Throw '*not both*'
        Test-Path $path | Should -BeFalse
        Test-Path $folder | Should -BeFalse
    }

    It 'Honors WarningAction Stop before writing any file' {
        $source = New-SentinelRule
        $source.suppressionEnabled = $true
        $path = Join-Path $TestDrive 'stopped.yaml'
        { $source | ConvertFrom-SentinelAnalyticsRule -OutputFile $path -WarningAction Stop } | Should -Throw
        Test-Path $path | Should -BeFalse
    }
}

Describe 'Sentinel conversion through the deployment consumer' {
    BeforeAll {
        if (-not (Get-Command Invoke-MgGraphRequest -ErrorAction SilentlyContinue)) {
            function global:Invoke-MgGraphRequest { param($Method, $Uri, $Body, $Headers, $OutputType) }
        }
        if (-not (Get-Command Get-MgContext -ErrorAction SilentlyContinue)) {
            function global:Get-MgContext {}
        }
    }

    BeforeEach {
        Mock Assert-MgGraphConnection {} -ModuleName XDRConverter
        Mock Get-MgContext { [pscustomobject]@{ TenantId = 'sentinel-test' } } -ModuleName XDRConverter
        Mock Get-CustomDetectionIdByDetectorId { $null } -ModuleName XDRConverter
        Mock Get-CustomDetectionIdByDescriptionTag { $null } -ModuleName XDRConverter
        Mock Get-CustomDetectionByClientId { $null } -ModuleName XDRConverter
        Mock Invoke-MgGraphRequest {
            $script:SentinelRequestBody = $Body
            @{ id = $Body.id }
        } -ModuleName XDRConverter
        InModuleScope XDRConverter { $script:DeletedRuleIds.Clear() }
    }

    It 'Deploys a converted authentic rule through <Format> with explicit grouping and lookback' -ForEach @(
        @{ Format = 'Yaml'; Extension = '.yaml' }
        @{ Format = 'Json'; Extension = '.json' }
    ) {
        $file = Join-Path $TestDrive "converted$Extension"
        ConvertFrom-SentinelAnalyticsRule -InputFile (Join-Path $script:SentinelFixtures 'ScheduledWithAlertDetailsOverride.yaml') -OutputFile $file -OutputFormat $Format -WarningAction SilentlyContinue
        $result = Deploy-CustomDetection -InputFile $file -Confirm:$false
        $result.Action | Should -Be 'Created'
        $script:SentinelRequestBody.status | Should -Be 'disabled'
        $script:SentinelRequestBody.schedule.frequency | Should -Be 'PT6H'
        $script:SentinelRequestBody.schedule.lookback | Should -Be 'PT6H'
        $script:SentinelRequestBody.detectionAction.alertTemplate.eventGroupingKind | Should -Be 'singleAlert'
        $script:SentinelRequestBody.detectionAction.incidentConfiguration.isExcludedFromIncidentCorrelation | Should -BeTrue
        $script:SentinelRequestBody.detectionAction.alertTemplate.title | Should -Be 'WAF Alert - {{MaliciousCommand}}'
        Should -Invoke Invoke-MgGraphRequest -ModuleName XDRConverter -Times 1 -Exactly -ParameterFilter { $Method -eq 'POST' }
    }

    It 'Deploys name-only accounts and explicit hash mappings through <Format>' -ForEach @(
        @{ Format = 'Yaml'; Extension = '.yaml' }
        @{ Format = 'Json'; Extension = '.json' }
    ) {
        $source = New-SentinelRule
        $source.entityMappings = @(
            @{ entityType = 'Account'; fieldMappings = @(@{ identifier = 'Name'; columnName = 'ActorName' }) }
            @{ entityType = 'FileHash'; fieldMappings = @(@{ identifier = 'Algorithm'; columnName = 'Algorithm' }, @{ identifier = 'Value'; columnName = 'Hash' }) }
        )
        $path = Join-Path $TestDrive "expanded$Extension"
        $source | ConvertFrom-SentinelAnalyticsRule -OutputFile $path -OutputFormat $Format -EntityMappingOverrides @{ 1 = @{ files = @(@{ sha256Column = 'Hash' }) } } -WarningVariable notices -WarningAction SilentlyContinue
        $result = Deploy-CustomDetection -InputFile $path -Confirm:$false
        $result.Action | Should -Be 'Created'
        $script:SentinelRequestBody.detectionAction.alertTemplate.entityMappings.accounts[0].nameColumn | Should -Be 'ActorName'
        $script:SentinelRequestBody.detectionAction.alertTemplate.entityMappings.files[0].sha256Column | Should -Be 'Hash'
        $script:SentinelRequestBody.queryCondition.queryText | Should -BeExactly $source.query
        $script:SentinelRequestBody.status | Should -Be 'disabled'
        "$notices" | Should -Match 'WeakIdentity'
        "$notices" | Should -Match 'Algorithm.*not retained'
        Should -Invoke Invoke-MgGraphRequest -ModuleName XDRConverter -Times 1 -Exactly -ParameterFilter { $Method -eq 'POST' }
    }
}
