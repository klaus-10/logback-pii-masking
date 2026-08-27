package io.github.klaus10.logmask;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Reaching an appender that only exists under a Spring profile.
 *
 * <p>This is the case that makes production log masking untestable by default, and the
 * reason the probe exists: the appender production uses is the one a plain-Joran test
 * cannot see.
 */
@DisplayName("probing a Spring Boot logback config")
class SpringBootConfigProbeTest {

    @Test
    @DisplayName("plain loading cannot see an appender nested in a springProfile")
    void plainLoadingMissesTheProductionAppender() {
        // Not a limitation of the probe - it is what logback does with an element it has
        // no rule for. Asserted so the workaround below is visibly necessary.
        assertThatThrownBy(() ->
                LogbackConfigProbe.forConfig("/test-logback-spring.xml", "MASKED_JSON"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("No appender named 'MASKED_JSON'");
    }

    @Test
    @DisplayName("stripping the Spring-only elements reaches it")
    void springAwareLoadingFindsIt() {
        LogbackConfigProbe probe =
                LogbackConfigProbe.forSpringBootConfig("/test-logback-spring.xml", "MASKED_JSON");

        assertThat(probe.encode("mail to someone@example.com"))
                .doesNotContain("someone@example.com")
                .contains(MaskingPatterns.EMAIL_MASK);
    }

    @Test
    @DisplayName("stripping touches only the two Spring elements")
    void leavesTheRestOfTheFileIntact() {
        String xml = """
                <configuration>
                  <springProperty name="env" source="a.b" defaultValue="local"/>
                  <springProfile name="prod">
                    <appender name="X" class="C"><encoder><pattern>%m</pattern></encoder></appender>
                  </springProfile>
                </configuration>
                """;

        String stripped = LogbackConfigProbe.withoutSpringElements(xml);

        assertThat(stripped).doesNotContain("springProperty").doesNotContain("springProfile");
        // The encoder is the subject of any masking test, so it must survive verbatim.
        assertThat(stripped).contains("<appender name=\"X\" class=\"C\">");
        assertThat(stripped).contains("<pattern>%m</pattern>");
    }

    @Test
    @DisplayName("a missing appender says which overload to reach for")
    void explainsHowToReachANestedAppender() {
        assertThatThrownBy(() ->
                LogbackConfigProbe.forConfig("/test-logback.xml", "NO_SUCH_APPENDER"))
                .hasMessageContaining("forSpringBootConfig");
    }
}
