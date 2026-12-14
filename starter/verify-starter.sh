#!/usr/bin/env bash
# 依赖 Git Bash（cygpath 把 POSIX 路径转成 Windows 供 JVM classpath 使用）。
# 路径解析：
#   REPO_ROOT  仓库根目录，默认由脚本自身位置推导
#   M2_REPO    本地 Maven 仓库，默认 $HOME/.m2/repository
#   JDK        取 JAVA_BIN，否则取 $JAVA_HOME/bin；两者都未设置时报错退出
set -euo pipefail
ROOT="${REPO_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"
M="${M2_REPO:-$HOME/.m2/repository}"
if [ -n "${JAVA_BIN:-}" ]; then JDK="$JAVA_BIN"
elif [ -n "${JAVA_HOME:-}" ]; then JDK="$(cygpath -u "${JAVA_HOME%/}")/bin"
else
  echo "错误：未设置 JAVA_HOME 或 JAVA_BIN，无法定位 javac/java。请设置二者之一后重试。" >&2
  exit 1
fi
ST="$ROOT/starter"
BV="$ST/.build-verify"
CORE="$ROOT/java/target/classes"
rm -rf "$BV"; mkdir -p "$BV/classes" "$BV/testclasses"

win() { cygpath -w "$1"; }

MAINJARS=(
  "com/fasterxml/jackson/core/jackson-databind/2.22.4/jackson-databind-2.22.4.jar"
  "com/fasterxml/jackson/core/jackson-core/2.22.4/jackson-core-2.22.4.jar"
  "com/fasterxml/jackson/core/jackson-annotations/2.22/jackson-annotations-2.22.jar"
  "org/springframework/spring-core/6.2.19/spring-core-6.2.19.jar"
  "org/springframework/spring-jcl/6.2.19/spring-jcl-6.2.19.jar"
  "org/springframework/spring-beans/6.2.19/spring-beans-6.2.19.jar"
  "org/springframework/spring-context/6.2.19/spring-context-6.2.19.jar"
  "org/springframework/spring-aop/6.2.19/spring-aop-6.2.19.jar"
  "org/springframework/spring-expression/6.2.19/spring-expression-6.2.19.jar"
  "org/springframework/spring-web/6.2.19/spring-web-6.2.19.jar"
  "org/springframework/spring-webmvc/6.2.19/spring-webmvc-6.2.19.jar"
  "org/springframework/boot/spring-boot/3.5.16/spring-boot-3.5.16.jar"
  "org/springframework/boot/spring-boot-autoconfigure/3.5.16/spring-boot-autoconfigure-3.5.16.jar"
  "jakarta/servlet/jakarta.servlet-api/6.0.0/jakarta.servlet-api-6.0.0.jar"
)
CP="$(win "$CORE")"
for j in "${MAINJARS[@]}"; do CP="$CP;$(win "$M/$j")"; done

echo "=== compile main ==="
"$JDK/javac" -encoding UTF-8 -d "$(win "$BV/classes")" -cp "$CP" \
  $(find "$ST/src/main/java" -name '*.java')
echo "MAIN_COMPILE_OK"

TESTJARS=(
  "org/springframework/spring-test/6.2.19/spring-test-6.2.19.jar"
  "org/springframework/boot/spring-boot-test/3.5.16/spring-boot-test-3.5.16.jar"
  "org/springframework/boot/spring-boot-test-autoconfigure/3.5.16/spring-boot-test-autoconfigure-3.5.16.jar"
  "org/junit/jupiter/junit-jupiter-api/5.12.2/junit-jupiter-api-5.12.2.jar"
  "org/junit/jupiter/junit-jupiter-engine/5.12.2/junit-jupiter-engine-5.12.2.jar"
  "org/junit/platform/junit-platform-launcher/1.12.2/junit-platform-launcher-1.12.2.jar"
  "org/junit/platform/junit-platform-engine/1.12.2/junit-platform-engine-1.12.2.jar"
  "org/junit/platform/junit-platform-commons/1.12.2/junit-platform-commons-1.12.2.jar"
  "org/opentest4j/opentest4j/1.3.0/opentest4j-1.3.0.jar"
  "org/apiguardian/apiguardian-api/1.1.2/apiguardian-api-1.1.2.jar"
  "org/assertj/assertj-core/3.27.7/assertj-core-3.27.7.jar"
)
TCP="$CP;$(win "$BV/classes")"
for j in "${TESTJARS[@]}"; do TCP="$TCP;$(win "$M/$j")"; done

echo "=== compile test ==="
"$JDK/javac" -encoding UTF-8 -d "$(win "$BV/testclasses")" -cp "$TCP" \
  "$ST/src/test/java/io/azxle/requestcrypto/starter/CryptoAutoConfigurationTest.java"
echo "TEST_COMPILE_OK"

cat > "$BV/Run.java" <<'EOF'
import org.junit.platform.launcher.*;
import org.junit.platform.launcher.core.*;
import org.junit.platform.launcher.listeners.*;
import static org.junit.platform.engine.discovery.DiscoverySelectors.selectClass;
public class Run {
  public static void main(String[] a) {
    LauncherDiscoveryRequest req = LauncherDiscoveryRequestBuilder.request()
        .selectors(selectClass(a[0])).build();
    Launcher launcher = LauncherFactory.create();
    SummaryGeneratingListener l = new SummaryGeneratingListener();
    launcher.execute(req, l);
    var s = l.getSummary();
    System.out.println("TESTS_FOUND="+s.getTestsFoundCount());
    System.out.println("TESTS_SUCCEEDED="+s.getTestsSucceededCount());
    System.out.println("TESTS_FAILED="+s.getTotalFailureCount());
    s.getFailures().forEach(f -> System.out.println("FAIL: "+f.getTestIdentifier().getDisplayName()+" -> "+f.getException()));
    System.exit(s.getTotalFailureCount()>0?1:0);
  }
}
EOF
"$JDK/javac" -encoding UTF-8 -d "$(win "$BV/testclasses")" -cp "$TCP" "$BV/Run.java"

echo "=== run smoke test ==="
RCP="$(win "$BV/testclasses");$TCP"
set +e
"$JDK/java" -cp "$RCP" Run io.azxle.requestcrypto.starter.CryptoAutoConfigurationTest
RC=$?
set -e
echo "RUN_EXIT=$RC"
exit $RC
