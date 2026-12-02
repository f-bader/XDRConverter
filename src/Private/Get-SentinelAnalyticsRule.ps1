function Get-SentinelAnalyticsRule {
    <#
    .SYNOPSIS
        Extracts Sentinel rule objects without evaluating ARM expressions.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$InputObject
    )

    if ($InputObject -is [array]) {
        foreach ($item in $InputObject) {
            Get-SentinelAnalyticsRule -InputObject $item
        }
        return
    }

    $source = ConvertTo-CustomDetectionHashtable $InputObject
    if (-not $source) { throw 'Expected a Sentinel YAML rule, ARM rule resource, or ARM template.' }
    if ($source.Contains('resources') -and -not $source.Contains('kind')) {
        $warnings = @($source.resources | Where-Object { $_.type -match '(?i)/(automationRules|alertRules/actions)$' } | ForEach-Object {
            "[ConversionScope] resources: '$($_.type)' automation is outside analytics-rule conversion. Migrate the associated playbook or automation rule separately."
        } | Select-Object -Unique)
        $found = $false
        foreach ($resource in @($source.resources)) {
            $type = [string](Get-CustomDetectionValue $resource 'type')
            if ($type -in @('Microsoft.SecurityInsights/alertRules', 'Microsoft.OperationalInsights/workspaces/providers/alertRules')) {
                $found = $true
                [pscustomobject]@{ Source = $resource; Warnings = $warnings }
            } else {
                Write-Verbose "ARM resource '$type' is not an analytics rule and is not converted."
            }
        }
        if (-not $found) { throw 'The ARM template contains no supported analytics rule resources.' }
    } else {
        if ($source.Contains('type') -and $source.type -notin @('Microsoft.SecurityInsights/alertRules', 'Microsoft.OperationalInsights/workspaces/providers/alertRules')) {
            throw "Unsupported ARM resource type '$($source.type)'. Expected an analytics rule."
        }
        [pscustomobject]@{ Source = $source; Warnings = @() }
    }
}
