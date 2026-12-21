@echo off
setlocal
cd /d "%~dp0" || exit /b 1
cargo.exe build --release --locked --features gui --bin binaryfacet-gui || exit /b 1
cargo.exe build --release --locked --bin binaryfacet --bin binaryfacet-update || exit /b 1
copy /y "target\release\binaryfacet-gui.exe" "BinaryFacet.exe" >nul || exit /b 1
copy /y "target\release\binaryfacet.exe" "binaryfacet-cli.exe" >nul || exit /b 1
copy /y "target\release\binaryfacet-update.exe" "binaryfacet-update.exe" >nul || exit /b 1
echo Built BinaryFacet.exe, binaryfacet-cli.exe and binaryfacet-update.exe.
exit /b 0
