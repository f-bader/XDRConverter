function ConvertFrom-SentinelEntityMappings {
    <#
    .SYNOPSIS
        Translates Sentinel entity identifiers to the current Graph column mappings.
    #>
    [CmdletBinding()]
    param(
        [Parameter()]
        [AllowNull()]
        [object]$EntityMappings,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.List[string]]$Warnings,

        [Parameter()]
        [System.Collections.IDictionary]$EntityMappingOverrides
    )

    $types = @{
        Account = @{ Collection = 'accounts'; Fields = @{ AadUserId = 'aadUserIdColumn'; Sid = 'sidColumn'; Name = 'nameColumn'; NTDomain = 'ntDomainColumn'; DnsDomain = 'dnsDomainColumn'; UPNSuffix = 'upnSuffixColumn' } }
        Host = @{ Collection = 'hosts'; Fields = @{ HostName = 'nameColumn'; DnsDomain = 'dnsDomainColumn'; NTDomain = 'ntDomainColumn'; NetBiosName = 'netBiosNameColumn' } }
        IP = @{ Collection = 'ips'; Fields = @{ Address = 'addressColumn'; AddressScope = 'scopeColumn' } }
        URL = @{ Collection = 'urls'; Fields = @{ Url = 'addressColumn' } }
        AzureResource = @{ Collection = 'azureResources'; Fields = @{ ResourceId = 'resourceIdColumn' } }
        CloudApplication = @{ Collection = 'cloudApplications'; Fields = @{ AppId = 'appIdColumn'; Name = 'nameColumn' } }
        DNS = @{ Collection = 'dns'; Fields = @{ DomainName = 'domainNameColumn'; DnsServerIp = 'serverIpColumn'; HostIpAddress = 'hostIpAddressColumn' } }
        File = @{ Collection = 'files'; Fields = @{ Name = 'nameColumn' } }
        RegistryKey = @{ Collection = 'registryValues'; Fields = @{ Key = 'keyColumn' } }
        RegistryValue = @{ Collection = 'registryValues'; Fields = @{ Name = 'valueNameColumn'; Key = 'keyColumn' } }
        SecurityGroup = @{ Collection = 'securityGroups'; Fields = @{ DistinguishedName = 'distinguishedNameColumn'; SID = 'sidColumn' } }
        Mailbox = @{ Collection = 'mailboxes'; Fields = @{ PrimaryAddress = 'primaryAddressColumn'; MailboxPrimaryAddress = 'primaryAddressColumn' } }
        MailCluster = @{ Collection = 'mailClusters'; Fields = @{ Query = 'queryColumn'; Source = 'sourceColumn' } }
        MailMessage = @{ Collection = 'mailMessages'; Fields = @{ NetworkMessageId = 'networkMessageIdColumn'; Recipient = 'recipientColumn'; Sender = 'senderColumn'; Subject = 'subjectColumn' } }
    }
    #region Known endpoint limitations
    # These Sentinel identifiers have no native field in the verified Graph mapping
    # contract. Unknown identifiers stay unclassified rather than implying API support.
    $apiUnavailableIdentifiers = @{
        Account = @('AadTenantId', 'PUID', 'IsDomainJoined', 'DisplayName', 'CloudAppAccountId')
        Host = @('AzureID', 'OMSAgentID', 'OSFamily', 'OSVersion', 'IsDomainJoined')
        CloudApplication = @('InstanceName', 'InstanceId')
        File = @('Directory')
        Mailbox = @('DisplayName', 'Upn', 'ExternalDirectoryObjectId', 'RiskLevel')
        MailCluster = @('NetworkMessageIds', 'CountByDeliveryStatus', 'CountByThreatType', 'CountByProtectionStatus', 'Threats', 'MailCount', 'QueryTime', 'IsVolumeAnomaly', 'ClusterSourceIdentifier', 'ClusterSourceType', 'ClusterQueryStartTime', 'ClusterQueryEndTime', 'ClusterGroup')
        MailMessage = @('P1Sender', 'P1SenderDisplayName', 'P1SenderDomain', 'P2SenderDisplayName', 'P2SenderDomain', 'InternetMessageId', 'Threats', 'ReceivedDate', 'BodyFingerprintBin1', 'BodyFingerprintBin2', 'BodyFingerprintBin3', 'BodyFingerprintBin4', 'BodyFingerprintBin5', 'AntispamDirection', 'DeliveryAction', 'DeliveryLocation', 'Language', 'ThreatDetectionMethods')
        RegistryValue = @('Value', 'ValueType')
    }
    #endregion
    $result = [ordered]@{}
    $sources = @($EntityMappings)
    $overrides = @{}
    foreach ($key in $EntityMappingOverrides.Keys) {
        if ("$key" -notmatch '^(0|[1-9]\d*)$' -or [decimal]"$key" -ge $sources.Count -or $null -eq $sources[[int]$key]) {
            throw "EntityMappingOverrides key '$key' must be the zero-based index of an existing source entity."
        }
        $override = ConvertTo-CustomDetectionHashtable $EntityMappingOverrides[$key]
        if (-not $override -or $override.Count -eq 0) { throw "EntityMappingOverrides[$key] must contain an XDR entityMappings object." }
        $overrides[[int]$key] = ConvertTo-CustomDetectionEntityMappings -EntityMappings $override
        if (-not $overrides[[int]$key]) { throw "EntityMappingOverrides[$key] must contain a populated mapping." }
    }
    for ($index = 0; $index -lt $sources.Count; $index++) {
        $entity = $sources[$index]
        if ($null -eq $entity) { continue }
        $path = "entityMappings[$index]"
        $source = ConvertTo-CustomDetectionHashtable $entity
        if (-not $source -or -not $source.entityType -or -not $source.fieldMappings) {
            throw "$path needs entityType and fieldMappings."
        }
        foreach ($key in $source.Keys) {
            if ($key -notin @('entityType', 'fieldMappings') -and $null -ne $source[$key]) {
                $Warnings.Add("[UnmappedSource] ${path}.${key}: this entity property is not recognized by the converter and was omitted. Verify its meaning and whether it needs a target mapping.")
            }
        }
        $fields = [ordered]@{}
        foreach ($field in @($source.fieldMappings)) {
            $fieldMap = ConvertTo-CustomDetectionHashtable $field
            if (-not $fieldMap -or [string]::IsNullOrWhiteSpace($fieldMap.identifier) -or $fieldMap.columnName -isnot [string] -or [string]::IsNullOrWhiteSpace($fieldMap.columnName)) {
                throw "$path has a field mapping without a string identifier and columnName."
            }
            foreach ($key in $fieldMap.Keys) {
                if ($key -notin @('identifier', 'columnName') -and $null -ne $fieldMap[$key]) {
                    $Warnings.Add("[UnmappedSource] ${path}.fieldMappings.${key}: this property is not recognized by the converter and was omitted. Verify its meaning and whether it needs a target mapping.")
                }
            }
            if ($fields.Contains([string]$fieldMap.identifier)) { throw "$path maps identifier '$($fieldMap.identifier)' more than once." }
            $fields[[string]$fieldMap.identifier] = $fieldMap.columnName
        }

        if ($overrides.ContainsKey($index)) {
            $override = $overrides[$index]
            $Warnings.Add("[MappingOverride] ${path} ($($source.entityType)): explicit mapping to '$($override.Keys -join ', ')' replaces this source entity. Verify identifier meaning and query columns before enabling; KQL is unchanged.")
            $overrideColumns = @($override.Values | ForEach-Object { $_ } | ForEach-Object { $_.Values })
            foreach ($identifier in $fields.Keys) {
                if ($fields[$identifier] -cnotin $overrideColumns) {
                    $Warnings.Add("[MappingOverride] ${path}.${identifier}: source column '$($fields[$identifier])' is not retained by the explicit mapping override.")
                }
            }
            foreach ($collection in $override.Keys) {
                if (-not $result.Contains($collection)) { $result[$collection] = [System.Collections.Generic.List[object]]::new() }
                foreach ($item in $override[$collection]) { $result[$collection].Add($item) }
            }
            continue
        }

        $type = $types[[string]$source.entityType]
        if (-not $type) {
            $category = 'UnmappedSource'
            $reason = 'No verified source-to-target mapping is defined for this entity type.'
            if ($source.entityType -eq 'FileHash') {
                $category = 'ConverterGap'
                $reason = 'Automatic Algorithm/Value conversion is not implemented. Graph supports SHA1/SHA256 fields, but the converter does not evaluate the Algorithm column.'
            } elseif ($source.entityType -eq 'Process' -and @($fields.Keys | Where-Object { $_ -notin @('ProcessId', 'CommandLine', 'ElevationToken', 'CreationTimeUtc') }).Count -eq 0) {
                $category = 'ApiUnavailable'
                $reason = 'These Sentinel process identifiers are not supported by the current Microsoft Graph endpoint. Graph process mappings require an image SHA1/SHA256 column.'
            } elseif ($source.entityType -in @('Malware', 'TeamsMessage', 'AIAgent', 'IoTDevice', 'SubmissionMail')) {
                $category = 'ApiUnavailable'
                $reason = 'This entity type has no mapping in the current Microsoft Graph endpoint.'
            }
            $Warnings.Add("[$category] ${path}: entity type '$($source.entityType)' is not mapped. $reason Use EntityMappingOverrides[$index] only after verifying the appropriate identifier and result column.")
            continue
        }
        $mapped = [ordered]@{}
        foreach ($identifier in $fields.Keys) {
            if ($identifier -eq 'FullName' -and $source.entityType -in @('Account', 'Host')) { continue }
            $column = $type.Fields[$identifier]
            if (-not $column) {
                $category = 'UnmappedSource'
                $reason = 'No verified source-to-target mapping is defined for this identifier.'
                if ($identifier -in $apiUnavailableIdentifiers[[string]$source.entityType]) {
                    $category = 'ApiUnavailable'
                    $reason = 'This identifier is not supported by the current Microsoft Graph endpoint.'
                } elseif ($identifier -eq 'ObjectGuid' -and $source.entityType -in @('Account', 'SecurityGroup')) {
                    $category = 'AmbiguousMapping'
                    $reason = 'The source object GUID is not assumed to identify the user or group expected by the target mapping.'
                } elseif ($source.entityType -eq 'RegistryKey' -and $identifier -eq 'Hive') {
                    $category = 'ConverterGap'
                    $reason = 'Combining separate Hive and Key columns into a Graph keyColumn is not implemented; KQL is unchanged.'
                } elseif ($source.entityType -eq 'CloudApplication' -and $identifier -eq 'SaasId') {
                    $category = 'ConverterGap'
                    $reason = 'Translation from SaasId to the Graph appIdColumn is not implemented.'
                }
                $Warnings.Add("[$category] ${path}.${identifier}: $reason Source column '$($fields[$identifier])' was omitted. Review manually or supply EntityMappingOverrides[$index].")
                continue
            }
            if ($mapped.Contains($column)) { throw "$path maps target identifier '$column' more than once." }
            $mapped[$column] = $fields[$identifier]
        }

        #region Legacy FullName and weak account identifiers
        $fullName = $fields['FullName']
        if ($fullName -and $type.Collection -eq 'accounts') {
            $hasStrongIdentifier = $mapped.aadUserIdColumn -or $mapped.sidColumn -or $mapped.upnColumn -or ($mapped.nameColumn -and ($mapped.ntDomainColumn -or $mapped.dnsDomainColumn -or $mapped.upnSuffixColumn))
            if (-not $hasStrongIdentifier) {
                if ($fullName -match '^[a-zA-Z0-9_]*(UserPrincipalName|Upn)$') {
                    $mapped.upnColumn = $fullName
                    $Warnings.Add("[BestEffort] ${path}.FullName: '$fullName' was mapped to upnColumn based on its column name. Verify that every value is a user UPN; values were not inspected.")
                } elseif (-not $mapped.nameColumn) {
                    $mapped.nameColumn = $fullName
                    $Warnings.Add("[AmbiguousMapping] ${path}.FullName: '$fullName' was retained as nameColumn. It may contain qualified names, IDs or application names; no user ID or UPN was inferred.")
                } else {
                    $Warnings.Add("[AmbiguousMapping] ${path}.FullName: '$fullName' was omitted because Name already maps to '$($mapped.nameColumn)'. Verify the account identity manually.")
                }
            }
        } elseif ($fullName -and $type.Collection -eq 'hosts' -and -not $mapped.nameColumn) {
            $mapped.nameColumn = $fullName
            $Warnings.Add("[BestEffort] ${path}.FullName: '$fullName' was mapped to host nameColumn. Verify hostname/FQDN values and device resolution; no Defender device ID was inferred.")
        }
        if ($mapped.Count -eq 0) { continue }

        if ($type.Collection -eq 'accounts' -and -not ($mapped.aadUserIdColumn -or $mapped.sidColumn -or $mapped.upnColumn)) {
            if (-not $mapped.nameColumn) {
                $Warnings.Add("[SourceValidation] ${path}: domain-only account identifiers do not supply a user ID, SID, UPN or name. This entity was omitted.")
                continue
            }
            if (-not ($mapped.ntDomainColumn -or $mapped.dnsDomainColumn -or $mapped.upnSuffixColumn)) {
                $Warnings.Add("[WeakIdentity] ${path}: name-only account '$($mapped.nameColumn)' is retained. It may not uniquely identify an account; review entity resolution and incident correlation.")
            }
        }
        #endregion
        if (-not $result.Contains($type.Collection)) { $result[$type.Collection] = [System.Collections.Generic.List[object]]::new() }
        $result[$type.Collection].Add($mapped)
    }
    foreach ($key in @($result.Keys)) { $result[$key] = $result[$key].ToArray() }
    if ($result.Count -gt 0) { ConvertTo-CustomDetectionEntityMappings -EntityMappings $result }
}
