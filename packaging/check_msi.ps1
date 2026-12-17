# Inspect a locally built MSI without starting Windows Installer transactions.
param(
    [Parameter(Mandatory)][string]$Installer,
    [Parameter(Mandatory)][string]$Payload,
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
while ($row = $view.Fetch()) { $props[$row.StringData(1)] = $row.StringData(2) }
$view.Close()
if ($props.ProductVersion -cne $Version -or
    $props.UpgradeCode -ne '{D24C65B3-B540-442C-8E1B-4AFAFC19FF8A}' -or
    $props.ALLUSERS -ne '1') { throw 'Unexpected MSI version, upgrade family or scope' }
$view = $db.OpenView('SELECT `FileName`, `FileSize` FROM `File`')
$view.Execute()
$expected = @{}
Get-ChildItem -LiteralPath $Payload -File | ForEach-Object { $expected.Add($_.Name, $_.Length) }
while ($row = $view.Fetch()) {
    $name = ($row.StringData(1) -split '\|')[-1]
    if (-not $expected.ContainsKey($name) -or $row.IntegerData(2) -ne $expected[$name]) {
        throw 'File table differs from portable package'
    }
    $expected.Remove($name)
}
$view.Close()
if ($expected.Count -ne 0) { throw 'Missing MSI entries' }
Write-Host 'MSI metadata and file sizes match; installation was not tested.'
