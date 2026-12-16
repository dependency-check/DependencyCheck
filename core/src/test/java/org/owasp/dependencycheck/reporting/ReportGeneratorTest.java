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
 *
 * Copyright (c) 2026 OWASP dependency-check contributors. All Rights Reserved.
 */
package org.owasp.dependencycheck.reporting;

import org.apache.velocity.exception.MathException;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.owasp.dependencycheck.BaseTest;
import org.owasp.dependencycheck.dependency.Dependency;
import org.owasp.dependencycheck.dependency.Vulnerability;
import org.owasp.dependencycheck.exception.ReportException;
import org.owasp.dependencycheck.utils.CvssUtil;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ReportGeneratorTest extends BaseTest {

    @ParameterizedTest
    @ValueSource(strings = {"1 / $dependencies.size()", "$missing * 2"})
    void rejectsInvalidTemplateArithmetic(String expression, @TempDir Path tempDir) throws IOException {
        final Path template = tempDir.resolve("report.vsl");
        Files.writeString(template, "#set($result = " + expression + ")$result");
        final ReportGenerator generator = new ReportGenerator("Test", new ArrayList<>(), List.of(), null, getSettings(), null);

        final ReportException error = assertThrows(ReportException.class,
                () -> generator.write(tempDir.resolve("report.txt").toString(), template.toString()));
        assertInstanceOf(MathException.class, error.getCause());
    }

    @ParameterizedTest
    @CsvSource(nullValues = "null", value = {
        "HTML, null, -10, UNKNOWN",
        "JENKINS, null, -10, UNKNOWN",
        "HTML, 0.0, 0.0, LOW",
        "JENKINS, 0.0, 0.0, LOW",
        "HTML, 5.0, 50.0, MEDIUM",
        "JENKINS, 5.0, 50.0, MEDIUM"
    })
    void rendersSeveritySortValue(ReportGenerator.Format format, Double score, String expectedSortValue,
                                  String severity, @TempDir Path tempDir) throws IOException, ReportException {
        final Vulnerability vulnerability = new Vulnerability("GHSA-aaaa-bbbb-cccc");
        vulnerability.setSource(Vulnerability.Source.BUNDLEAUDIT);
        vulnerability.setCvssV2(CvssUtil.vectorToCvssV2("/AV:N/AC:L/Au:N/C:P/I:P/A:P", score));
        final Dependency dependency = new Dependency();
        dependency.setFileName("example.jar");
        dependency.setFilePath("example.jar");
        dependency.addVulnerability(vulnerability);

        final ReportGenerator generator = new ReportGenerator("Test", new ArrayList<>(List.of(dependency)),
                List.of(), null, getSettings(), null);
        final Path report = tempDir.resolve("report.html");
        generator.write(report.toString(), format);
        final String cell = "<td data-sort-value=\"" + expectedSortValue + "\">" + severity + "</td>";
        assertTrue(Files.readString(report).contains(cell), "Missing severity cell " + cell);
    }
}
