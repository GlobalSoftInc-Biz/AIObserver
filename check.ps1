$ErrorActionPreference='Stop'
Set-Location $PSScriptRoot
Get-ChildItem site/*.js | ForEach-Object {node --check $_.FullName; if($LASTEXITCODE){throw $_}}
(Get-Content tag.html | Select-Object -Skip 1 | Select-Object -SkipLast 1) | node --check
if($LASTEXITCODE){throw "Tag syntax"}
$compiler="$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
foreach($handler in Get-ChildItem site/*.ashx){
 $tmp=[IO.Path]::GetTempFileName()
 try{
 Get-Content $handler.FullName -Encoding utf8 | Select-Object -Skip 1 | Set-Content $tmp -Encoding utf8
 & $compiler /nologo /target:library /out:"$tmp.dll" /r:System.Web.dll /r:System.Web.Services.dll /r:System.Web.Extensions.dll /r:System.Configuration.dll .\site\App_Code\ObserverAuth.cs $tmp
 if($LASTEXITCODE){throw $handler.Name}
 }finally{Remove-Item -LiteralPath $tmp,"$tmp.dll" -ErrorAction SilentlyContinue}
}

