# Read metadata from a local MSI. OpenDatabase(..., 0) is read-only.
[CmdletBinding(DefaultParameterSetName='Stage')]
param(
    [Parameter(Mandatory)][string]$Installer,
    [Parameter(Mandatory, ParameterSetName='Stage')][string]$Payload,
    [Parameter(Mandatory, ParameterSetName='Portable')][string]$Sizes,
    [Parameter(Mandatory)][string]$Version
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$engine = New-Object -ComObject WindowsInstaller.Installer
$db = $engine.OpenDatabase((Get-Item -LiteralPath $Installer).FullName, 0)
$summary = $db.SummaryInformation(0)
if ($summary.Property(7) -notmatch '^x64;') { throw 'MSI is not x64' }
$view = $db.OpenView('SELECT `Property`, `Value` FROM `Property`')
$view.Execute()
$props = @{}
while ($null -ne ($row = $view.Fetch())) { $props[$row.StringData(1)] = $row.StringData(2) }
$view.Close()
if ($props.ProductVersion -cne $Version -or
    $props.UpgradeCode -ne '{D24C65B3-B540-442C-8E1B-4AFAFC19FF8A}' -or
    $props.ALLUSERS -ne '1') { throw 'Unexpected MSI version, upgrade family or scope' }
$view = $db.OpenView('SELECT `FileName`, `FileSize` FROM `File`')
$view.Execute()
$expected = @{}
$names = @('yokaze.exe','yokaze-service.exe','yokaze-cli.exe','wintun.dll','WINTUN-LICENSE.txt','THIRD_PARTY.md')
if ($PSCmdlet.ParameterSetName -eq 'Stage') {
    Get-ChildItem -LiteralPath $Payload -File | ForEach-Object { $expected.Add($_.Name, $_.Length) }
} else {
    foreach ($pair in $Sizes.Split(';')) {
        $parts = $pair.Split(':')
        if ($parts.Length -ne 2 -or $parts[0] -cnotin $names -or $parts[1] -cnotmatch '^[1-9][0-9]{0,8}$') {
            throw 'Invalid expected portable size'
        }
        $expected.Add($parts[0], [long]$parts[1])
    }
}
if ($expected.Count -ne $names.Count -or @($names | Where-Object { -not $expected.ContainsKey($_) }).Count -ne 0) {
    throw 'Unexpected expected file set'
}
while ($null -ne ($row = $view.Fetch())) {
    $name = ($row.StringData(1) -split '\|')[-1]
    if ($name -cnotin $names -or -not $expected.ContainsKey($name) -or $row.IntegerData(2) -ne $expected[$name]) {
        throw 'File table differs from portable package'
    }
    $expected.Remove($name)
}
$view.Close()
if ($expected.Count -ne 0) { throw 'Missing MSI entries' }
Write-Host 'MSI metadata and file sizes match; installation was not tested.'
