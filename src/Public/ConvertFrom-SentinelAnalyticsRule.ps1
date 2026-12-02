function ConvertFrom-SentinelAnalyticsRule {
    <#
    .SYNOPSIS
        Converts Sentinel Scheduled and NRT analytics rules to XDR custom detections.

    .DESCRIPTION
        Accepts Sentinel rule YAML, ARM JSON resources and ARM templates. Produces
        the existing XDRConverter YAML format or Graph JSON, without connecting to a
        tenant. KQL is preserved, not rewritten or executed. One warning per rule
        lists unsupported capabilities, current API gaps and converter limitations.
        Behavior-changing conversions are disabled drafts. Otherwise the source
        enabled flag is preserved; a missing flag defaults to disabled.
        Review query eligibility, data availability, scoping and warnings before
        enabling a converted rule. Conversion does not establish detection parity.

    .PARAMETER InputFile
        Sentinel .yaml, .yml or .json file. ARM expressions are not evaluated.

    .PARAMETER InputObject
        Parsed Sentinel YAML rule, ARM resource, template or array. Accepts pipeline input.

    .PARAMETER OutputFormat
        Yaml (default) or Json. Each rule is emitted as a separate string without a destination.

    .PARAMETER OutputFile
        Destination for exactly one rule. Cannot be combined with OutputFolder.

    .PARAMETER OutputFolder
        Write each rule to <source-guid>.yaml or <source-guid>.json. Duplicate GUIDs
        are rejected before writing. A missing folder is created.

    .PARAMETER EntityMappingOverrides
        Dictionary keyed by the zero-based source entityMappings index. Each value
        is an XDR entityMappings object replacing that source entity, for example
        @{ 0 = @{ files = @(@{ sha256Column = 'VerifiedHash' }) } }. Use only after
        verifying the column's meaning. Overrides emit review warnings, preserve
        KQL and produce disabled drafts. They apply to each rule in a batch.

    .EXAMPLE
        ConvertFrom-SentinelAnalyticsRule -InputFile './sentinel.yaml' -OutputFile './detection.yaml' -WarningVariable conversionWarnings

    .EXAMPLE
        ConvertFrom-SentinelAnalyticsRule -InputFile './export.json' -OutputFolder './detections' -OutputFormat Json

    .EXAMPLE
        Get-Content './sentinel.yaml' -Raw | ConvertFrom-Yaml | ConvertFrom-SentinelAnalyticsRule

    .NOTES
        Use -WarningAction Stop to stop before output when any rule needs review.
    #>
    [CmdletBinding(DefaultParameterSetName = 'File')]
    [OutputType([string])]
    param(
        [Parameter(Mandatory, ParameterSetName = 'File')]
        [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
        [string]$InputFile,

        [Parameter(Mandatory, ParameterSetName = 'Object', ValueFromPipeline)]
        [ValidateNotNull()]
        [object]$InputObject,

        [Parameter()]
        [ValidateSet('Yaml', 'Json')]
        [string]$OutputFormat = 'Yaml',

        [Parameter()]
        [string]$OutputFile,

        [Parameter()]
        [string]$OutputFolder,

        [Parameter()]
        [System.Collections.IDictionary]$EntityMappingOverrides
    )

    begin {
        if ($OutputFile -and $OutputFolder) { throw 'Use OutputFile or OutputFolder, not both.' }
        $converted = [System.Collections.Generic.List[object]]::new()
    }
    process {
        $source = if ($PSCmdlet.ParameterSetName -eq 'File') {
            $content = Get-Content -LiteralPath $InputFile -Raw
            switch ([System.IO.Path]::GetExtension($InputFile).ToLowerInvariant()) {
                '.json' { ConvertFrom-Json -InputObject $content -AsHashtable }
                { $_ -in @('.yaml', '.yml') } { ConvertFrom-Yaml -Yaml $content }
                default { throw 'InputFile must have a .yaml, .yml or .json extension.' }
            }
        } else { $InputObject }
        foreach ($sourceRule in @(Get-SentinelAnalyticsRule -InputObject $source)) {
            $result = ConvertFrom-SentinelAnalyticsRuleObject -InputObject $sourceRule.Source -SourceWarnings $sourceRule.Warnings -EntityMappingOverrides $EntityMappingOverrides
            $body = ConvertFrom-CustomDetectionYamlToJson -YamlObject $result.Rule
            $serialized = if ($OutputFormat -eq 'Json') { ConvertTo-Json -InputObject $body -Depth 100 } else { ConvertTo-Yaml -Data $result.Rule }
            $converted.Add([pscustomobject]@{ Result = $result; Body = $body; Content = $serialized })
        }
    }
    end {
        if ($OutputFile -and $converted.Count -ne 1) { throw 'OutputFile requires exactly one rule. Use OutputFolder for multiple rules.' }
        if ($OutputFolder) {
            $duplicates = @($converted | Group-Object { $_.Result.Rule.guid } | Where-Object Count -GT 1)
            if ($duplicates.Count -gt 0) { throw "Duplicate source GUIDs would overwrite output files: $($duplicates.Name -join ', ')." }
        }
        foreach ($item in $converted) {
            $result = $item.Result
            if ($result.Warnings.Count -gt 0) {
                $suffix = if ($result.DisabledForReview) { 'Output is disabled because conversion needs review. Verify mappings and behavior before enabling.' } else { 'Validate query execution and target eligibility before deployment.' }
                Write-Warning ("Rule '$($result.Rule.ruleName)' [$($result.Rule.guid)] requires review:`n- " + ($result.Warnings -join "`n- ") + "`n$suffix")
            }
        }
        foreach ($item in $converted) {
            $destination = $OutputFile
            if ($OutputFolder) {
                $extension = if ($OutputFormat -eq 'Json') { '.json' } else { '.yaml' }
                $destination = Resolve-CustomDetectionOutputFile -Rule @{ id = $item.Body.id } -Extension $extension -OutputFolder $OutputFolder
            }
            Write-CustomDetectionOutput -Content $item.Content -OutputFile $destination
        }
    }
}
