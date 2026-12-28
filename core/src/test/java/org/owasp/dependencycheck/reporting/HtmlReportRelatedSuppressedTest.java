/*
 * This file is part of dependency-check-core.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.owasp.dependencycheck.reporting;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.owasp.dependencycheck.BaseTest;
import org.owasp.dependencycheck.data.nvdcve.DatabaseProperties;
import org.owasp.dependencycheck.dependency.Dependency;
import org.owasp.dependencycheck.dependency.Vulnerability;
import org.owasp.dependencycheck.dependency.naming.GenericIdentifier;
import org.owasp.dependencycheck.dependency.Confidence;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

class HtmlReportRelatedSuppressedTest extends BaseTest {

    @Test
    void testHtmlReportIncludesSuppressedItemsFromRelatedDependencies(@TempDir Path tempDir) throws Exception {
        Dependency primary = new Dependency(true);
        primary.setFileName("spring-core-5.3.20.jar");
        primary.setFilePath("/app/lib/spring-core-5.3.20.jar");
        primary.setDisplayFileName("spring-core-5.3.20.jar");

        Dependency related = new Dependency(true);
        related.setFileName("spring-web-5.3.20.jar");
        related.setFilePath("/app/lib/spring-web-5.3.20.jar");
        related.setDisplayFileName("spring-web-5.3.20.jar");

        Vulnerability suppressedVuln = new Vulnerability("CVE-2016-1000027");
        suppressedVuln.setSource(Vulnerability.Source.NVD);
        suppressedVuln.setDescription("Spring HTTP invoker deserialization");
        related.addSuppressedVulnerability(suppressedVuln);
        related.addSuppressedIdentifier(new GenericIdentifier("cpe:2.3:a:vmware:spring_framework:5.3.20:*:*:*:*:*:*:*", Confidence.HIGHEST));

        primary.addRelatedDependency(related);

        File htmlOut = tempDir.resolve("dependency-check-report.html").toFile();
        ReportGenerator rg = new ReportGenerator(
                "suppressions-test",
                Collections.singletonList(primary),
                Collections.emptyList(),
                mock(DatabaseProperties.class),
                getSettings(),
                null
        );
        rg.write(htmlOut.getAbsolutePath(), ReportGenerator.Format.HTML);

        String html = Files.readString(htmlOut.toPath(), StandardCharsets.UTF_8);
        assertTrue(html.contains("<i>Vulnerabilities Suppressed</i>:&nbsp;1"),
                "Expected suppressed vulnerability count from related dependency to be included in summary");
        assertTrue(html.contains("id=\"header-suppressed\""),
                "Expected Suppressed Vulnerabilities section to be rendered");
        assertTrue(html.contains("spring-web-5.3.20.jar"),
                "Expected related dependency display name in Suppressed Vulnerabilities section");
        assertTrue(html.contains("CVE-2016-1000027"),
                "Expected suppressed vulnerability from related dependency in Suppressed Vulnerabilities section");

        File jenkinsOut = tempDir.resolve("dependency-check-jenkins.html").toFile();
        rg.write(jenkinsOut.getAbsolutePath(), ReportGenerator.Format.JENKINS);
        String jenkins = Files.readString(jenkinsOut.toPath(), StandardCharsets.UTF_8);
        assertTrue(jenkins.contains("<i>Vulnerabilities Suppressed</i>:&nbsp;1"),
                "Expected suppressed vulnerability count from related dependency in Jenkins report");

        File junitOut = tempDir.resolve("dependency-check-junit.xml").toFile();
        rg.write(junitOut.getAbsolutePath(), ReportGenerator.Format.JUNIT);
        String junit = Files.readString(junitOut.toPath(), StandardCharsets.UTF_8);
        assertTrue(junit.contains("skipped=\"1\" tests=\"1\""),
                "Expected suppressed vulnerability from related dependency in JUnit testsuite counts");
        assertTrue(junit.contains("classname=\"CVE-2016-1000027\""),
                "Expected suppressed vulnerability testcase from related dependency in JUnit report");
        assertTrue(junit.contains("location: /app/lib/spring-web-5.3.20.jar"),
                "Expected related dependency file path in JUnit suppressed testcase");
    }

    @Test
    void testJunitAggregateTestsCountMatchesRelatedSuppressedCount(@TempDir Path tempDir) throws Exception {
        Dependency primary = new Dependency(true);
        primary.setFileName("spring-core-5.3.20.jar");
        primary.setFilePath("/app/lib/spring-core-5.3.20.jar");
        primary.setDisplayFileName("spring-core-5.3.20.jar");

        Dependency related = new Dependency(true);
        related.setFileName("spring-web-5.3.20.jar");
        related.setFilePath("/app/lib/spring-web-5.3.20.jar");
        related.setDisplayFileName("spring-web-5.3.20.jar");

        Vulnerability vuln1 = new Vulnerability("CVE-2016-1000027");
        vuln1.setSource(Vulnerability.Source.NVD);
        vuln1.setDescription("Spring HTTP invoker deserialization");
        related.addSuppressedVulnerability(vuln1);

        Vulnerability vuln2 = new Vulnerability("CVE-2022-22965");
        vuln2.setSource(Vulnerability.Source.NVD);
        vuln2.setDescription("Spring4Shell");
        related.addSuppressedVulnerability(vuln2);

        primary.addRelatedDependency(related);

        File junitOut = tempDir.resolve("dependency-check-junit-agg.xml").toFile();
        ReportGenerator rg = new ReportGenerator(
                "suppressions-agg-test",
                Collections.singletonList(primary),
                Collections.emptyList(),
                mock(DatabaseProperties.class),
                getSettings(),
                null
        );
        rg.write(junitOut.getAbsolutePath(), ReportGenerator.Format.JUNIT);

        String junit = Files.readString(junitOut.toPath(), StandardCharsets.UTF_8);
        assertTrue(junit.contains("<testsuites failures=\"0\" name=\"dependency-check\" tests=\"2\">"),
                "Expected root testsuites tests count to match suite suppressed testcase count");
        assertTrue(junit.contains("skipped=\"2\" tests=\"2\""),
                "Expected testsuite skipped and tests counts to equal 2");
    }
}
