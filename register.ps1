param(
 [Parameter(Mandatory)][string]$Server,
 [Parameter(Mandatory)][string]$Container,
 [Parameter(Mandatory)][string]$Measurement,
 [Parameter(Mandatory)][string[]]$Hostnames,
 [Parameter(Mandatory)][string]$Login,
 [string[]]$Fields=@("customerId"),
 [string]$Database="AIObserver"
)
$ErrorActionPreference="Stop"
if($Container -cnotmatch '^GTM-[A-Z0-9]{4,20}$' -or $Measurement -cnotmatch '^G-[A-Z0-9]{4,25}$' -or $Login.Length -gt 100 -or $Fields.Count -gt 20){throw "Check IDs, fields and login"}
foreach($name in $Hostnames){if([Uri]::CheckHostName($name) -ne "Dns"){throw "Use bare DNS names"}}
$secret=Read-Host "New dashboard password (12 to 256 characters)" -AsSecureString
if($secret.Length -lt 12 -or $secret.Length -gt 256){throw "Invalid length"}
$cred=New-Object System.Management.Automation.PSCredential($Login,$secret)
$k=[Security.Cryptography.Rfc2898DeriveBytes]::new($cred.GetNetworkCredential().Password,16,600000,[Security.Cryptography.HashAlgorithmName]::SHA256)
$b=[Data.SqlClient.SqlConnectionStringBuilder]::new()
$b['Data Source']=$Server
$b['Initial Catalog']=$Database
$b['Integrated Security']=$true
$b['Encrypt']=!$Server.StartsWith('(localdb)',[StringComparison]::OrdinalIgnoreCase)
$c=[Data.SqlClient.SqlConnection]::new($b.ConnectionString)
try{
 $c.Open()
 $q=$c.CreateCommand()
 $q.CommandText=@"
 SET XACT_ABORT ON;
 BEGIN TRANSACTION;
 IF NOT EXISTS(SELECT 1 FROM dbo.ObserverRegistration WITH(UPDLOCK,HOLDLOCK) WHERE ContainerID=@id)
 INSERT dbo.ObserverRegistration(ContainerID,MeasurementID,HostnamesJSON,IdentityKeysJSON,Status) VALUES(@id,@m,@h,@f,'Authorized');
 INSERT dbo.ObserverLogin(Login,ContainerID,Salt,Verifier,IsAuthorized) VALUES(@l,@id,@s,@v,1);
 COMMIT;
"@
 $argsMap=@{id=$Container;m=$Measurement;h=(ConvertTo-Json -Compress -InputObject $Hostnames);f=(ConvertTo-Json -Compress -InputObject $Fields);l=$Login;s=$k.Salt;v=$k.GetBytes(32)}
 foreach($key in $argsMap.Keys){[void]$q.Parameters.AddWithValue("@$key",$argsMap[$key])}
 [void]$q.ExecuteNonQuery()
}finally{$c.Dispose();$k.Dispose();$secret.Dispose()}
