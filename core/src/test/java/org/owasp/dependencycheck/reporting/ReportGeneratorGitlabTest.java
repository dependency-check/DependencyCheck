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

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.jeremylong.openvulnerability.client.nvd.CvssV2;
import io.github.jeremylong.openvulnerability.client.nvd.CvssV2Data;
import io.github.jeremylong.openvulnerability.client.nvd.CvssV3;
import io.github.jeremylong.openvulnerability.client.nvd.CvssV3Data;
import io.github.jeremylong.openvulnerability.client.nvd.CvssV4;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.owasp.dependencycheck.BaseTest;
import org.owasp.dependencycheck.dependency.Dependency;
import org.owasp.dependencycheck.dependency.Vulnerability;
import org.owasp.dependencycheck.utils.CvssUtil;

import java.io.File;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Checks how CVSS data is written to the GitLab dependency scanning report.
 */
class ReportGeneratorGitlabTest extends BaseTest {

    private static final String V2_VECTOR = "AV:N/AC:L/Au:N/C:P/I:P/A:P";
    private static final String V3_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
    private static final String V4_VECTOR = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N";

    /**
     * Rejects duplicate keys, which parsers otherwise silently resolve.
     */
    private static final ObjectMapper MAPPER = new ObjectMapper()
            .enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION);

    @TempDir
    Path tempDir;

    private Vulnerability vulnerability;

    @BeforeEach
    void createVulnerability() {
        vulnerability = new Vulnerability("CVE-2099-0001");
        vulnerability.setSource(Vulnerability.Source.NVD);
        vulnerability.setDescription("A \"quoted\" description");
    }

    @Test
    void testDeclaredSchemaVersion() throws Exception {
        report(vulnerability);

        final JsonNode json = MAPPER.readTree(tempDir.resolve("gitlab.json").toFile());
        assertEquals("15.0.7", json.get("version").asText());
        assertTrue(json.get("schema").asText().contains("/v15.0.7/"));
    }

    @Test
    void testCvssV3AndV2VectorsAreReportedWithV3First() throws Exception {
        vulnerability.setCvssV2(cvssV2());
        vulnerability.setCvssV3(CvssUtil.vectorToCvssV3(V3_VECTOR, 9.8));

        final JsonNode reported = report(vulnerability);

        assertVectors(reported, V3_VECTOR, V2_VECTOR);
        assertEquals("A \"quoted\" description\n\ncvssV3: CRITICAL, score: 9.8 (" + V3_VECTOR + ")",
                reported.get("description").asText());
    }

    @Test
    void testOnlyCvssV2() throws Exception {
        vulnerability.setCvssV2(cvssV2());

        final JsonNode reported = report(vulnerability);

        assertVectors(reported, V2_VECTOR);
        assertTrue(reported.get("description").asText().endsWith("\n\ncvssV2: HIGH, score: 7.5 (" + V2_VECTOR + ")"));
    }

    /**
     * The declared schema version has no CVSS v4 vectors; GitLab rejects the
     * whole report if it contains one.
     */
    @Test
    void testCvssV4IsOnlyReportedInTheDescription() throws Exception {
        vulnerability.setCvssV3(CvssUtil.vectorToCvssV3(V3_VECTOR, 9.8));
        vulnerability.setCvssV4(CvssUtil.vectorToCvssV4("test", CvssV4.Type.PRIMARY, 8.7, V4_VECTOR));

        final JsonNode reported = report(vulnerability);

        assertVectors(reported, V3_VECTOR);
        assertTrue(reported.get("description").asText().endsWith("\n\ncvssV4: HIGH, score: 8.7 (" + V4_VECTOR + ")"));
    }

    /**
     * A vector that does not match the schema also makes GitLab reject the
     * whole report.
     */
    @Test
    void testVectorIsNormalized() throws Exception {
        vulnerability.setCvssV3(CvssUtil.vectorToCvssV3(V3_VECTOR + "/", 9.8));

        assertVectors(report(vulnerability), V3_VECTOR);
    }

    @Test
    void testScoreWithoutVector() throws Exception {
        vulnerability.setDescription(null);
        vulnerability.setCvssV3(new CvssV3("test", CvssV3.Type.SECONDARY,
                new CvssV3Data(CvssV3Data.Version._3_1, null, 6.1, CvssV3Data.SeverityType.MEDIUM)));

        final JsonNode reported = report(vulnerability);

        assertFalse(reported.has("cvss_vectors"));
        assertEquals("cvssV3: MEDIUM, score: 6.1", reported.path("description").asText());
    }

    /**
     * The model derives a vector without values, such as "AV:/AC:", from missing
     * CVSS v2 metrics.
     */
    @Test
    void testCvssV2ScoreWithoutMetrics() throws Exception {
        vulnerability.setDescription(null);
        final CvssV2Data data = new CvssV2Data(CvssV2Data.Version._2_0, null, null, null, null, null, null, 5.0, "MEDIUM",
                null, null, null, null, null, null, null, null, null, null);
        vulnerability.setCvssV2(new CvssV2("test", CvssV2.Type.SECONDARY, data, "MEDIUM", null, null, null, null, null, null, null));

        final JsonNode reported = report(vulnerability);

        assertFalse(reported.has("cvss_vectors"));
        assertEquals("cvssV2: MEDIUM, score: 5.0", reported.path("description").asText());
    }

    /**
     * The second vulnerability must not inherit the CVSS data of the first one.
     */
    @Test
    void testVulnerabilityWithoutCvss() throws Exception {
        vulnerability.setCvssV2(cvssV2());
        vulnerability.setCvssV3(CvssUtil.vectorToCvssV3(V3_VECTOR, 9.8));
        final Vulnerability unscored = new Vulnerability("CVE-2099-0002");
        unscored.setSource(Vulnerability.Source.NVD);
        unscored.setDescription("No CVSS");
        unscored.setUnscoredSeverity("high");

        final JsonNode reported = report(vulnerability, unscored);

        assertEquals("CVE-2099-0002", reported.get("id").asText());
        assertFalse(reported.has("cvss_vectors"));
        assertEquals("No CVSS", reported.get("description").asText());
        assertEquals("High", reported.get("severity").asText());
    }

    /**
     * The severity must neither be missing nor inherited from the first
     * vulnerability.
     */
    @Test
    void testVulnerabilityWithoutAnySeverity() throws Exception {
        vulnerability.setCvssV3(CvssUtil.vectorToCvssV3(V3_VECTOR, 9.8));
        final Vulnerability unknown = new Vulnerability("CVE-2099-0002");
        unknown.setSource(Vulnerability.Source.NVD);

        final JsonNode reported = report(vulnerability, unknown);

        assertEquals("CVE-2099-0002", reported.get("id").asText());
        assertEquals("Unknown", reported.get("severity").asText());
    }

    /**
     * OSS Index may provide a CVSS v2 vector that lacks base metrics.
     */
    @Test
    void testIncompleteCvssV2Vector() throws Exception {
        final CvssV2Data data = new CvssV2Data(CvssV2Data.Version._2_0, CvssV2Data.AccessVectorType.NETWORK,
                CvssV2Data.AccessComplexityType.LOW, CvssV2Data.AuthenticationType.NONE, CvssV2Data.CiaType.PARTIAL,
                CvssV2Data.CiaType.PARTIAL, null, 6.4, "MEDIUM", null, null, null, null, null, null, null, null, null, null);
        vulnerability.setCvssV2(new CvssV2("test", CvssV2.Type.PRIMARY, data, "MEDIUM", null, null, null, null, null, null, null));

        assertFalse(report(vulnerability).has("cvss_vectors"));
    }

    private static CvssV2 cvssV2() {
        final CvssV2Data data = new CvssV2Data(CvssV2Data.Version._2_0, CvssV2Data.AccessVectorType.NETWORK,
                CvssV2Data.AccessComplexityType.LOW, CvssV2Data.AuthenticationType.NONE, CvssV2Data.CiaType.PARTIAL,
                CvssV2Data.CiaType.PARTIAL, CvssV2Data.CiaType.PARTIAL, 7.5, "HIGH",
                null, null, null, null, null, null, null, null, null, null);
        return new CvssV2("test", CvssV2.Type.PRIMARY, data, "HIGH", null, null, null, null, null, null, null);
    }

    private static void assertVectors(JsonNode reported, String... vectors) {
        final List<String> actual = new ArrayList<>();
        for (JsonNode item : reported.path("cvss_vectors")) {
            assertEquals("NVD", item.get("vendor").asText());
            actual.add(item.get("vector").asText());
        }
        assertEquals(List.of(vectors), actual);
    }

    /**
     * Writes a GitLab report.
     *
     * @param vulnerabilities the vulnerabilities, ordered by name
     * @return the last vulnerability in the report
     */
    private JsonNode report(Vulnerability... vulnerabilities) throws Exception {
        final File file = tempDir.resolve("example.jar").toFile();
        final Dependency dependency = new Dependency(file, true);
        dependency.setSha1sum("da39a3ee5e6b4b0d3255bfef95601890afd80709");
        dependency.setName("example");
        dependency.setVersion("1.0.0");
        dependency.addVulnerabilities(List.of(vulnerabilities));
        final List<Dependency> dependencies = new ArrayList<>(List.of(dependency));
        final File output = tempDir.resolve("gitlab.json").toFile();

        new ReportGenerator("GitLab", dependencies, new ArrayList<>(), null, getSettings(), null)
                .write(output.getPath(), ReportGenerator.Format.GITLAB);

        final JsonNode reported = MAPPER.readTree(output).get("vulnerabilities");
        assertEquals(vulnerabilities.length, reported.size());
        return reported.get(vulnerabilities.length - 1);
    }
}
