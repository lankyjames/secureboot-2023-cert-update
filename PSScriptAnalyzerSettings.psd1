@{
    # Report errors and warnings; informational findings are not gated.
    Severity     = @('Error', 'Warning')
    IncludeDefaultRules = $true
    ExcludeRules = @()
    Rules        = @{
        PSUseCompatibleSyntax = @{
            Enable         = $true
            TargetVersions = @('5.1', '7.4')
        }
    }
}
