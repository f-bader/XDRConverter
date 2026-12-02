function ConvertFrom-SentinelAnalyticsRuleObject {
    <#
    .SYNOPSIS
        Maps one Sentinel rule to the existing XDR YAML model and reports conversion losses.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$InputObject,

        [Parameter()]
        [string[]]$SourceWarnings = @(),

        [Parameter()]
        [System.Collections.IDictionary]$EntityMappingOverrides
    )

    $source = ConvertTo-CustomDetectionHashtable $InputObject
    $isArm = $source.Contains('properties')
    $properties = if ($isArm) { ConvertTo-CustomDetectionHashtable $source.properties } else { $source }
    if (-not $properties) { throw 'The Sentinel rule properties must be an object.' }
    if ($source.kind -notin @('Scheduled', 'NRT')) { throw "Unsupported Sentinel rule kind '$($source.kind)'. Only Scheduled and NRT rules can be converted." }
    $warnings = [System.Collections.Generic.List[string]]::new()
    foreach ($warning in $SourceWarnings) { $warnings.Add($warning) }
    $notices = [System.Collections.Generic.List[string]]::new()

    #region Source validation
    function Add-UnmappedPropertyWarning {
        param([object]$Object, [string[]]$Known, [string]$Path)
        $map = ConvertTo-CustomDetectionHashtable $Object
        if ($null -ne $Object -and $null -eq $map) { throw "${Path}: expected an object." }
        if ($null -eq $map) { return }
        foreach ($key in $map.Keys | Sort-Object) {
            if ($key -notin $Known -and $null -ne $map[$key]) {
                $warnings.Add("[UnmappedSource] ${Path}${key}: this source property is not recognized by the converter and was omitted. Verify its meaning and whether it needs a target mapping.")
            }
        }
    }

    function ConvertTo-SentinelDuration {
        param([object]$Value, [string]$Path)
        $duration = "$Value".Trim()
        if ($duration -match '^(\d+)([dhms])$') {
            $duration = if ($Matches[2] -eq 'd') { "P$($Matches[1])D" } else { "PT$($Matches[1])$($Matches[2].ToUpperInvariant())" }
        }
        try { ConvertTo-CustomDetectionFrequency $duration } catch { throw "${Path}: $($_.Exception.Message)" }
    }

    function ConvertTo-SentinelBoolean {
        param([object]$Value, [string]$Path, [bool]$Default)
        if ($null -eq $Value) { return $Default }
        if ($Value -is [bool]) { return $Value }
        if ($Value -is [string] -and $Value -in @('true', 'false')) { return $Value -eq 'true' }
        throw "${Path}: expected true or false."
    }

    function Assert-LiteralArmValue {
        param([object]$Value, [string]$Path)
        if ($Value -is [string]) {
            if ($Value -match '^\[\s*[a-zA-Z]\w*\(') { throw "${Path}: unresolved ARM expression. Supply a resolved rule export; ARM expressions are not evaluated." }
        } elseif ($Value -is [System.Collections.IDictionary] -or $Value -is [PSCustomObject]) {
            $map = ConvertTo-CustomDetectionHashtable $Value
            foreach ($key in $map.Keys) { Assert-LiteralArmValue $map[$key] "${Path}.${key}" }
        } elseif ($Value -is [array]) {
            foreach ($item in $Value) { Assert-LiteralArmValue $item $Path }
        }
    }

    if ($isArm) {
        Assert-LiteralArmValue $properties 'properties'
        Add-UnmappedPropertyWarning -Object $source -Known @('id', 'name', 'kind', 'type', 'apiVersion', 'properties', 'etag', 'systemData', 'location', 'tags', 'dependsOn') -Path 'resource.'
    }
    $known = @('id', 'name', 'kind', 'displayName', 'description', 'severity', 'enabled', 'query', 'queryFrequency', 'queryPeriod',
        'triggerOperator', 'triggerThreshold', 'suppressionEnabled', 'suppressionDuration', 'startTimeUtc', 'tactics', 'techniques',
        'relevantTechniques', 'subTechniques', 'entityMappings', 'customDetails', 'alertDetailsOverride', 'eventGroupingSettings', 'incidentConfiguration',
        'requiredDataConnectors', 'alertRuleTemplateName', 'templateVersion', 'version', 'status', 'metadata', 'tags', 'author', 'OriginalUri')
    Add-UnmappedPropertyWarning -Object $properties -Known $known -Path ''
    $name = if ($isArm) { $properties.displayName } else { $properties.name }
    foreach ($field in @{ name = $name; query = $properties.query; severity = $properties.severity }.GetEnumerator()) {
        if ($field.Value -isnot [string] -or [string]::IsNullOrWhiteSpace($field.Value)) { throw "The Sentinel rule needs a non-empty string '$($field.Key)'." }
    }
    $severity = @('Informational', 'Low', 'Medium', 'High') | Where-Object { $_ -eq $properties.severity } | Select-Object -First 1
    if (-not $severity) { throw "Unsupported Sentinel severity '$($properties.severity)'." }
    if ($null -ne $properties.description -and $properties.description -isnot [string]) { throw 'description must be a string.' }

    $guidPattern = '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'
    $identities = [System.Collections.Generic.List[string]]::new()
    $identityValues = if ($isArm) { @($source.name, $source.id) } else { @($source.id) }
    foreach ($value in $identityValues) {
        if ("$value" -match "(?:^|/)($guidPattern)$" -or "$value" -match "^\[concat\(.*/($guidPattern)'\)\]$") {
            $identities.Add(([guid]$Matches[1]).ToString())
        }
    }
    $ids = @($identities | Select-Object -Unique)
    if ($ids.Count -ne 1) { throw "Rule '$name' needs one unambiguous source GUID in id or ARM resource name. A template ID is not a rule instance ID." }
    #endregion

    $rule = [ordered]@{
        guid = $ids[0]
        ruleName = $name
        description = [string]$properties.description
        isEnabled = ConvertTo-SentinelBoolean -Value $properties.enabled -Path 'enabled' -Default $false
        frequency = 'PT0S'
        alertTitle = $name
        alertSeverity = $severity
        alertDescription = [string]$properties.description
    }

    #region Schedule and detection conditions
    if ($source.kind -eq 'Scheduled') {
        $rule.frequency = ConvertTo-SentinelDuration $properties.queryFrequency 'queryFrequency'
        $rule.lookback = ConvertTo-SentinelDuration $properties.queryPeriod 'queryPeriod'
        $frequency = [System.Xml.XmlConvert]::ToTimeSpan($rule.frequency)
        $lookback = [System.Xml.XmlConvert]::ToTimeSpan($rule.lookback)
        if ($frequency -lt [timespan]::FromMinutes(5) -or $frequency -gt [timespan]::FromDays(14) -or $lookback -lt $frequency -or $lookback -gt [timespan]::FromDays(30)) {
            throw 'Scheduled rules need a frequency from 5 minutes to 14 days and a lookback at least that frequency, up to 30 days.'
        }
        $notices.Add('[TargetValidation] queryFrequency/queryPeriod: durations were preserved. Verify that the target data source permits this schedule and lookback; ingestion-time evaluation and deduplication can differ from Sentinel.')
    } else {
        foreach ($key in @('queryFrequency', 'queryPeriod')) {
            if ($null -ne $properties[$key]) { $warnings.Add("[TargetValidation] ${key}: NRT uses PT0S without a lookback; the supplied setting does not apply to the target schedule and was omitted.") }
        }
        $notices.Add('[TargetValidation] kind: Sentinel NRT does not establish CUD continuous-query eligibility. Verify the table and operators in the target environment.')
    }
    $operator = if ($null -ne $properties.triggerOperator) { [string]$properties.triggerOperator } else { 'gt' }
    $threshold = if ($null -ne $properties.triggerThreshold) { $properties.triggerThreshold } else { 0 }
    if ($operator -notin @('gt', 'GreaterThan', 'lt', 'LessThan', 'eq', 'Equal', 'ne', 'NotEqual')) { throw "Unknown triggerOperator '$operator'." }
    if ("$threshold" -notmatch '^\d+$') { throw 'triggerThreshold must be a nonnegative integer.' }
    if ($operator -notin @('gt', 'GreaterThan') -or [decimal]$threshold -ne 0) {
        $warnings.Add("[ApiUnavailable] triggerOperator/triggerThreshold: '$operator $threshold' has no native Graph CUD trigger setting. Adapt the KQL manually; it was left unchanged.")
    }
    if (ConvertTo-SentinelBoolean -Value $properties.suppressionEnabled -Path 'suppressionEnabled' -Default $false) {
        $warnings.Add("[ApiUnavailable] suppressionEnabled/suppressionDuration: rule suppression '$($properties.suppressionDuration)' is not supported by the current Microsoft Graph endpoint. Recreate the desired behavior manually.")
    }
    if (Test-CustomDetectionValue $properties.startTimeUtc) {
        $warnings.Add('[ApiUnavailable] startTimeUtc: delayed activation is not mapped. Schedule activation separately.')
    }
    #endregion

    #region Alert and incident settings
    $details = ConvertTo-CustomDetectionHashtable $properties.alertDetailsOverride
    Add-UnmappedPropertyWarning -Object $properties.alertDetailsOverride -Known @('alertDisplayNameFormat', 'alertDescriptionFormat', 'alertSeverityColumnName', 'alertTacticsColumnName', 'alertDynamicProperties') -Path 'alertDetailsOverride.'
    foreach ($pair in @(@('alertDisplayNameFormat', 'alertTitle'), @('alertDescriptionFormat', 'alertDescription'))) {
        if ($details -and (Test-CustomDetectionValue $details[$pair[0]])) {
            $format = $details[$pair[0]]
            if ($format -isnot [string]) { throw "alertDetailsOverride.$($pair[0]) must be a string." }
            $columns = @([regex]::Matches($format, '\{\{([^{}]+)\}\}') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)
            if ($columns.Count -gt 3) {
                $warnings.Add("[ApiUnavailable] alertDetailsOverride.$($pair[0]): more than three query columns are referenced. The static text is used; reduce the template manually.")
            } else { $rule[$pair[1]] = $format }
        }
    }
    foreach ($key in @('alertSeverityColumnName', 'alertTacticsColumnName', 'alertDynamicProperties')) {
        if ($details -and (Test-CustomDetectionValue $details[$key])) {
            $warnings.Add("[ApiUnavailable] alertDetailsOverride.${key}: this dynamic override is not supported by the current Microsoft Graph endpoint. Static rule settings are used; review the alert metadata manually.")
        }
    }
    $identityTagPattern = "\[((?:[^:\]]*:)?$guidPattern)\]"
    if ($rule.alertDescription -match $identityTagPattern) {
        $rule.alertDescription = [regex]::Replace($rule.alertDescription, $identityTagPattern, '$1')
        $warnings.Add('[BehaviorChange] alertDescription: brackets were removed from GUID references because XDRConverter interprets them as identity tags. Reference text is retained; review the alert description before enabling.')
    }
    $grouping = ConvertTo-CustomDetectionHashtable $properties.eventGroupingSettings
    Add-UnmappedPropertyWarning -Object $properties.eventGroupingSettings -Known @('aggregationKind') -Path 'eventGroupingSettings.'
    $aggregation = if ($grouping -and $grouping.aggregationKind) { $grouping.aggregationKind } else { 'SingleAlert' }
    switch ($aggregation) {
        'AlertPerResult' { $rule.eventGroupingKind = 'alertPerEvent'; $rule.isExcludedFromIncidentCorrelation = $false }
        'SingleAlert' {
            if ($source.kind -eq 'NRT') {
                $rule.eventGroupingKind = 'alertPerEvent'
                $rule.isExcludedFromIncidentCorrelation = $false
                $warnings.Add('[UnsupportedCapability] eventGroupingSettings.aggregationKind: CUD NRT does not support SingleAlert. The disabled draft uses alertPerEvent; choose scheduled execution or review per-event alerting before enabling.')
            } else {
                $rule.eventGroupingKind = 'singleAlert'
                $rule.isExcludedFromIncidentCorrelation = $true
                $warnings.Add('[BehaviorChange] eventGroupingSettings.aggregationKind: SingleAlert requires isExcludedFromIncidentCorrelation=true in CUD. Alerts create standalone incidents; review incident handling before enabling.')
            }
        }
        default { throw "Unsupported eventGroupingSettings.aggregationKind '$aggregation'." }
    }
    $incident = ConvertTo-CustomDetectionHashtable $properties.incidentConfiguration
    Add-UnmappedPropertyWarning -Object $properties.incidentConfiguration -Known @('createIncident', 'groupingConfiguration') -Path 'incidentConfiguration.'
    if ($incident) {
        if (-not (ConvertTo-SentinelBoolean -Value $incident.createIncident -Path 'incidentConfiguration.createIncident' -Default $true)) {
            $warnings.Add('[ApiUnavailable] incidentConfiguration.createIncident: false cannot be preserved. Exclusion from correlation still creates incidents; configure incident handling manually.')
        }
        $incidentGrouping = ConvertTo-CustomDetectionHashtable $incident.groupingConfiguration
        Add-UnmappedPropertyWarning -Object $incident.groupingConfiguration -Known @('enabled', 'reopenClosedIncident', 'lookbackDuration', 'matchingMethod', 'groupByEntities', 'groupByAlertDetails', 'groupByCustomDetails') -Path 'incidentConfiguration.groupingConfiguration.'
        if ($incidentGrouping -and (ConvertTo-SentinelBoolean -Value $incidentGrouping.enabled -Path 'incidentConfiguration.groupingConfiguration.enabled' -Default $false)) {
            $warnings.Add('[ApiUnavailable] incidentConfiguration.groupingConfiguration: enabled grouping (lookbackDuration, matchingMethod, groupByEntities, groupByAlertDetails, groupByCustomDetails) is not supported by the current Microsoft Graph endpoint. Configure supported grouping manually in the portal.')
            if (ConvertTo-SentinelBoolean -Value $incidentGrouping.reopenClosedIncident -Path 'incidentConfiguration.groupingConfiguration.reopenClosedIncident' -Default $false) {
                $warnings.Add('[UnsupportedCapability] incidentConfiguration.groupingConfiguration.reopenClosedIncident: CUD does not reopen matching closed incidents; review the incident workflow.')
            }
        }
    }
    #endregion

    #region Tactics, entities and custom details
    $techniqueMap = Get-CustomDetectionMitreTechniqueMap
    $tactics = [System.Collections.Generic.List[object]]::new()
    $assigned = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $techniques = @(@($properties.techniques) + @($properties.relevantTechniques) + @($properties.subTechniques) | Where-Object { $null -ne $_ } | Select-Object -Unique)
    foreach ($technique in $techniques) {
        if ($technique -isnot [string] -or $technique -notmatch '^T\d{4}(\.\d{3})?$') { throw "Invalid MITRE technique '$technique'. Expected a technique ID such as T1059.001." }
    }
    foreach ($tactic in @($properties.tactics) | Select-Object -Unique) {
        if ($null -eq $tactic) { continue }
        $canonical = @($techniqueMap.Keys) + @('SuspiciousActivity', 'Malware') | Where-Object { $_ -eq "$tactic" } | Select-Object -First 1
        if (-not $canonical) { $warnings.Add("[TargetValidation] tactics: '$tactic' is not recognized by the bundled XDR mapping and was omitted. Verify the source tactic and whether the bundled mapping needs updating."); continue }
        $entry = [ordered]@{ tactic = $canonical }
        $matching = @($techniques | Where-Object { $_ -in $techniqueMap[$canonical] -and "$($_.Split('.')[0])" -in $techniqueMap[$canonical] })
        if ($matching.Count -gt 0) {
            $entry.techniques = $matching
            foreach ($technique in $matching) { [void]$assigned.Add($technique) }
        }
        $tactics.Add($entry)
    }
    foreach ($technique in $techniques) {
        if (-not $assigned.Contains("$technique")) { $warnings.Add("[TargetValidation] techniques/relevantTechniques/subTechniques: '$technique' could not be matched to any source tactic using the bundled XDR mapping and was omitted. Verify the source tactic/technique combination and whether the bundled mapping needs updating.") }
    }
    if ($tactics.Count -eq 0) {
        $tactics.Add(@{ tactic = 'SuspiciousActivity' })
        $warnings.Add('[BehaviorChange] tactics: no supported tactic was supplied. SuspiciousActivity is used because the XDR format requires a tactic; review this classification.')
    }
    $rule.tactics = $tactics.ToArray()
    $entities = ConvertFrom-SentinelEntityMappings -EntityMappings $properties.entityMappings -Warnings $warnings -EntityMappingOverrides $EntityMappingOverrides
    if ($entities) { $rule.entityMappings = $entities }
    if ($null -ne $properties.customDetails) {
        $customDetails = ConvertTo-CustomDetectionHashtable $properties.customDetails
        if ($null -eq $customDetails) { throw 'customDetails must be a name-to-column mapping.' }
        if ($customDetails.Count -gt 20) {
            $warnings.Add('[ApiUnavailable] customDetails: more than 20 pairs exceed the CUD limit. Custom details were omitted; choose up to 20 pairs manually.')
        } elseif ($customDetails.Count -gt 0) {
            foreach ($key in $customDetails.Keys) {
                if ([string]::IsNullOrWhiteSpace($key) -or $customDetails[$key] -isnot [string] -or [string]::IsNullOrWhiteSpace($customDetails[$key])) { throw 'customDetails needs non-empty names and string column names.' }
            }
            $rule.customDetails = $customDetails
        }
    }
    #endregion

    $rule.queryText = $properties.query
    if ($rule.queryText -match '%%[^%]+%%|\b(workspace|resource|_GetWatchlist)\s*\(') {
        $warnings.Add('[TargetValidation] query: workspace/resource/watchlist references or unresolved query parameters need manual adaptation. The KQL was preserved unchanged.')
    }
    Write-Verbose "Rule '$name': KQL was preserved without execution or schema validation. Verify target tables, result identifiers, permissions and workspace scoping before enabling."
    if ($warnings.Count -gt 0) { $rule.isEnabled = $false }
    $allWarnings = @($warnings.ToArray()) + @($notices.ToArray())
    [pscustomobject]@{ Rule = $rule; Warnings = $allWarnings; DisabledForReview = $warnings.Count -gt 0 }
}
