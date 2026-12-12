& "$env:SystemRoot\System32\sc.exe" config AppIDSvc start= auto | Out-Null
if ($LASTEXITCODE) { throw "AppIDSvc configuration failed ($LASTEXITCODE)" }
Start-Service AppIDSvc
$ns = 'root\cimv2\mdm\dmmap'
$parent = './Vendor/MSFT/AppLocker/ApplicationLaunchRestrictions'
$group = 'MDM_AppLocker_ApplicationLaunchRestrictions01_01'
if (!(Get-CimClass -Namespace $ns -ClassName $group -ErrorAction SilentlyContinue) -or
    !(Get-CimClass -Namespace $ns -ClassName MDM_AppLocker_ApplicationLaunchRestrictions01_EXE03 -ErrorAction SilentlyContinue)) {
    Set-AppLockerPolicy -XmlPolicy $env:NAL_XML
    return
}
if (!(Get-CimInstance -Namespace $ns -ClassName $group | Where-Object InstanceID -eq 'NAL')) {
    New-CimInstance -Namespace $ns -ClassName $group -Property @{ParentID=$parent;InstanceID='NAL'}
}
[xml]$doc = [IO.File]::ReadAllText($env:NAL_XML)
foreach ($rules in $doc.AppLockerPolicy.RuleCollection) {
    $type = @{Exe='EXE';Dll='DLL';Msi='MSI';Script='Script';Appx='StoreApps'}[[string]$rules.Type]
    if (!$type) { throw 'Unknown AppLocker collection' }
    $class = "MDM_AppLocker_ApplicationLaunchRestrictions01_${type}03"
    $node = Get-CimInstance -Namespace $ns -ClassName $class | Where-Object ParentID -eq "$parent/NAL"
    if ($node) { Set-CimInstance -InputObject $node -Property @{Policy=$rules.OuterXml} }
    else { New-CimInstance -Namespace $ns -ClassName $class -Property @{ParentID="$parent/NAL";InstanceID=$type;Policy=$rules.OuterXml} }
}
