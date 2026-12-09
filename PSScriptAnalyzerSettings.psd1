# FakerFinder is an interactive console tool: Write-Host output is its interface.
# Optional probes fail soft by design, hence the empty catch blocks.
@{
    ExcludeRules = @(
        'PSAvoidUsingWriteHost'
        'PSAvoidUsingEmptyCatchBlock'
    )
}
