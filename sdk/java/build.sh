#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")"
rm -rf out
mkdir -p out
javac -encoding UTF-8 -d out src/main/java/io/warpsdk/*.java src/test/java/io/warpsdk/SelfTest.java
java -cp out io.warpsdk.SelfTest
