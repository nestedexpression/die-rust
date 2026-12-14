param([string]$ResourceCompiler)
$ErrorActionPreference='Stop'
if(!$ResourceCompiler){
    $command=Get-Command rc.exe -ErrorAction SilentlyContinue
    if($command){$ResourceCompiler=$command.Source}
    else{
        $kit=Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Windows Kits\10\bin'
        $ResourceCompiler=Get-ChildItem -LiteralPath $kit -Directory | Sort-Object Name -Descending |
            ForEach-Object {Join-Path $_.FullName 'x64\rc.exe'} |
            Where-Object {Test-Path -LiteralPath $_ -PathType Leaf} | Select-Object -First 1
    }
}
if(!$ResourceCompiler){throw 'Windows SDK resource compiler not found.'}
Push-Location $PSScriptRoot
try {
    foreach($kind in @('gui','cli','update')){
        & $ResourceCompiler /nologo /fo "$kind.res" "$kind.rc"
        if($LASTEXITCODE){throw "Resource compilation failed: $kind"}
    }
} finally {Pop-Location}