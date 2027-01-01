@echo off
setlocal
pushd "%~dp0"
where py >nul 2>&1
if errorlevel 1 (
  python -m cybrew gui
) else (
  py -3 -m cybrew gui
)
if errorlevel 1 pause
popd
