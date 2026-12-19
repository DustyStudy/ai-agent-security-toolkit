#!/usr/bin/env bash
# Compile the SDK and run its tests with a bare JDK 21+ (no Maven or Gradle needed).
set -euo pipefail
cd "$(dirname "$0")"
rm -rf build
P=src/main/java/io/github/dustystudy/agentsec/pdp
T=src/test/java/io/github/dustystudy/agentsec/pdp
javac -Xlint:all -Werror --release 21 -d build/main "$P/Json.java" "$P/PdpClient.java" "$P/Credentials.java"
javac -Xlint:all -Werror --release 21 -cp build/main -d build/test "$T/PdpTest.java"
java -cp build/main:build/test io.github.dustystudy.agentsec.pdp.PdpTest ../testdata/vectors.json
jar --create --file build/agentsec-pdp.jar -C build/main .
