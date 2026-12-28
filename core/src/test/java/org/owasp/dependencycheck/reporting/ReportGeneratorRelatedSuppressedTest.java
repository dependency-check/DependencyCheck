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

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.jeremylong.openvulnerability.client.nvd.CvssV3;
import io.github.jeremylong.openvulnerability.client.nvd.CvssV3Data;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.owasp.dependencycheck.BaseTest;
import org.owasp.dependencycheck.dependency.Confidence;
import org.owasp.dependencycheck.dependency.Dependency;
import org.owasp.dependencycheck.dependency.Vulnerability;
import org.owasp.dependencycheck.dependency.naming.GenericIdentifier;
import org.w3c.dom.Document;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.stream.StreamSource;
import javax.xml.validation.SchemaFactory;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathFactory;
import java.io.File;
import java.io.InputStream;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/**
 * Suppressions recorded on a bundled (related) dependency must be reported in
 * the XML and JSON reports under that related dependency.
 */
class ReportGeneratorRelatedSuppressedTest extends BaseTest {

    private static final String CPE = "cpe:2.3:a:vmware:spring_framework:5.3.20:*:*:*:*:*:*:*";

    @TempDir
    Path tempDir;

    @Test
    void testJsonReportIncludesRelatedSuppressions() throws Exception {
        final File report = tempDir.resolve("report.json").toFile();
        createGenerator().write(report.getAbsolutePath(), ReportGenerator.Format.JSON);

        final JsonNode dependency = new ObjectMapper().readTree(report).at("/dependencies/0");
        final JsonNode suppressed = dependency.at("/relatedDependencies/0");
        assertEquals(2, suppressed.path("suppressedVulnerabilities").size());
        assertEquals("CVE-2016-1000027", suppressed.at("/suppressedVulnerabilities/0/name").asText());
        assertEquals("CVE-2022-22965", suppressed.at("/suppressedVulnerabilities/1/name").asText());
        assertEquals(CPE, suppressed.at("/suppressedVulnerabilityIds/0/id").asText());

        final JsonNode clean = dependency.at("/relatedDependencies/1");
        assertFalse(clean.has("suppressedVulnerabilities"));
        assertFalse(clean.has("suppressedVulnerabilityIds"));
        assertFalse(dependency.has("suppressedVulnerabilities"));
    }

    @Test
    void testXmlReportIncludesRelatedSuppressions() throws Exception {
        final File report = tempDir.resolve("report.xml").toFile();
        createGenerator().write(report.getAbsolutePath(), ReportGenerator.Format.XML);

        try (InputStream xsd = ReportGenerator.class.getClassLoader().getResourceAsStream("schema/dependency-check.4.2.xsd")) {
            SchemaFactory.newInstance(XMLConstants.W3C_XML_SCHEMA_NS_URI)
                    .newSchema(new StreamSource(xsd))
                    .newValidator()
                    .validate(new StreamSource(report));
        }

        final Document document = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(report);
        final XPath xpath = XPathFactory.newInstance().newXPath();
        final String related = "/analysis/dependencies/dependency/relatedDependencies/relatedDependency";
        final String suppressed = related + "[1]/vulnerabilities/suppressedVulnerability";
        assertEquals("2", xpath.evaluate("count(" + suppressed + ")", document));
        assertEquals("CVE-2016-1000027", xpath.evaluate(suppressed + "[1]/name", document));
        assertEquals("CVE-2022-22965", xpath.evaluate(suppressed + "[2]/name", document));
        assertEquals(CPE, xpath.evaluate(related + "[1]/identifiers/suppressedIdentifier/id", document));
        assertEquals("0", xpath.evaluate("count(" + related + "[2]/vulnerabilities)", document));
        assertEquals("0", xpath.evaluate("count(" + related + "[2]/identifiers)", document));
        assertEquals("0", xpath.evaluate("count(/analysis/dependencies/dependency/vulnerabilities)", document));
    }

    /**
     * Templates rendered by one generator share a macro namespace, so writing
     * several formats must not let one template's macros leak into another.
     */
    @Test
    void testXmlAndJsonReportsFromSameGenerator() throws Exception {
        final ReportGenerator generator = createGenerator();
        final File xml = tempDir.resolve("report.xml").toFile();
        generator.write(xml.getAbsolutePath(), ReportGenerator.Format.XML);
        final File json = tempDir.resolve("report.json").toFile();
        generator.write(json.getAbsolutePath(), ReportGenerator.Format.JSON);

        final JsonNode suppressed = new ObjectMapper().readTree(json)
                .at("/dependencies/0/relatedDependencies/0/suppressedVulnerabilities");
        assertEquals("CVE-2016-1000027", suppressed.at("/0/name").asText());
    }

    private ReportGenerator createGenerator() {
        final Dependency primary = createDependency("spring-core-5.3.20.jar");

        final Dependency suppressed = createDependency("spring-web-5.3.20.jar");
        suppressed.addSuppressedVulnerability(createVulnerability("CVE-2016-1000027"));
        suppressed.addSuppressedVulnerability(createVulnerability("CVE-2022-22965"));
        suppressed.addSuppressedIdentifier(new GenericIdentifier(CPE, Confidence.HIGHEST));
        primary.addRelatedDependency(suppressed);
        primary.addRelatedDependency(createDependency("spring-webmvc-5.3.20.jar"));

        return new ReportGenerator("Related suppressions", new ArrayList<>(List.of(primary)), new ArrayList<>(), null,
                getSettings(), null);
    }

    private static Dependency createDependency(String fileName) {
        final Dependency dependency = new Dependency(true);
        dependency.setFileName(fileName);
        dependency.setFilePath("/app/lib/" + fileName);
        dependency.setDisplayFileName(fileName);
        return dependency;
    }

    private static Vulnerability createVulnerability(String name) {
        final Vulnerability vulnerability = new Vulnerability(name);
        vulnerability.setSource(Vulnerability.Source.NVD);
        vulnerability.setDescription("A suppressed vulnerability");
        vulnerability.setCvssV3(new CvssV3("test", CvssV3.Type.PRIMARY,
                new CvssV3Data(CvssV3Data.Version._3_1, null, 9.8, CvssV3Data.SeverityType.CRITICAL)));
        return vulnerability;
    }
}
