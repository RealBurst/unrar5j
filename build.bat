@echo off
rem ==========================================================================
rem  unrar5j - build script (Windows, JDK 8)
rem
rem  Usage   : build.bat [version]
rem  Example : build.bat 2.2.0
rem  Result  : dist\unrar5j-<version>.jar          (runnable library)
rem            dist\unrar5j-<version>-sources.jar  (sources)
rem
rem  Uses %JAVA_HOME%\bin if JAVA_HOME is set, otherwise javac/jar from PATH.
rem ==========================================================================
setlocal EnableDelayedExpansion

set VERSION=%~1
if "%VERSION%"=="" set VERSION=dev

set JBIN=
if not "%JAVA_HOME%"=="" set JBIN=%JAVA_HOME%\bin\

cd /d "%~dp0"

echo Building unrar5j %VERSION% ...

rem --- Clean -----------------------------------------------------------------
if exist build rmdir /s /q build
mkdir build\classes
mkdir build\classes\META-INF
if not exist dist mkdir dist

rem --- List sources ------------------------------------------------------------
rem Relative paths with "/" and quotes: works when the project folder contains
rem spaces, and javac 8 does not read "\" as an escape character.
rem The local test class src\be\stef\Test.java is excluded.
set "ROOT=%CD%\"
(for /r src %%F in (*.java) do (
  set "P=%%F"
  set "P=!P:%ROOT%=!"
  set "P=!P:\=/!"
  if /i not "!P!"=="src/be/stef/Test.java" echo "!P!"
)) > build\sources.txt

rem --- Compile ---------------------------------------------------------------
echo Compiling ...
"%JBIN%javac" -nowarn -encoding UTF-8 -source 1.8 -target 1.8 -d build\classes @build\sources.txt
if errorlevel 1 goto :error

rem --- License files inside the jar (required by the BSD notice) -------------
for %%L in (LICENSE NOTICE) do (
  if not exist "%%L" (
    echo ERROR: file %%L not found at the project root: !CD!
    goto :error
  )
  copy /y "%%L" "build\classes\META-INF\%%L" >nul
  if errorlevel 1 (
    echo ERROR: cannot copy %%L
    goto :error
  )
)

rem --- Manifest --------------------------------------------------------------
(
  echo Manifest-Version: 1.0
  echo Main-Class: be.stef.rar.Unrar5j
  echo Implementation-Title: unrar5j
  echo Implementation-Version: %VERSION%
) > build\MANIFEST.MF

echo Creating jars ...
rem --- Jars ------------------------------------------------------------------
if exist dist\unrar5j-%VERSION%.jar del /q dist\unrar5j-%VERSION%.jar
"%JBIN%jar" cfm dist\unrar5j-%VERSION%.jar build\MANIFEST.MF -C build\classes .
if errorlevel 1 goto :error

if exist dist\unrar5j-%VERSION%-sources.jar del /q dist\unrar5j-%VERSION%-sources.jar
"%JBIN%jar" cf dist\unrar5j-%VERSION%-sources.jar -C src be -C . LICENSE -C . NOTICE
if errorlevel 1 goto :error

echo.
echo OK : dist\unrar5j-%VERSION%.jar
echo      dist\unrar5j-%VERSION%-sources.jar
echo Test: java -jar dist\unrar5j-%VERSION%.jar
endlocal
exit /b 0

:error
echo.
echo *** BUILD FAILED ***
endlocal
exit /b 1
