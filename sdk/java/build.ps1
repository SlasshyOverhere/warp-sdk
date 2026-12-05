$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Push-Location $root
try {
    Remove-Item -Recurse -Force out -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force out | Out-Null
    javac -encoding UTF-8 -d out src/main/java/io/warpsdk/*.java src/test/java/io/warpsdk/SelfTest.java
    java -cp out io.warpsdk.SelfTest
} finally {
    Pop-Location
}
