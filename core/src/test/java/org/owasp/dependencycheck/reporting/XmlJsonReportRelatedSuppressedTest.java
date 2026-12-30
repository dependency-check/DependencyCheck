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

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.owasp.dependencycheck.BaseTest;
import org.owasp.dependencycheck.data.nvdcve.DatabaseProperties;
import org.owasp.dependencycheck.dependency.Confidence;
import org.owasp.dependencycheck.dependency.Dependency;
import org.owasp.dependencycheck.dependency.Vulnerability;
import org.owasp.dependencycheck.dependency.naming.GenericIdentifier;

import javax.xml.XMLConstants;
import javax.xml.transform.stream.StreamSource;
import javax.xml.validation.Schema;
import javax.xml.validation.SchemaFactory;
import javax.xml.validation.Validator;
import java.io.File;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

class XmlJsonReportRelatedSuppressedTest extends BaseTest {

    private Dependency buildBundledDependencyWithRelatedSuppressed() {
        Dependency primary = new Dependency(true);
        primary.setFileName("spring-core-5.3.20.jar");
        primary.setFilePath("/app/lib/spring-core-5.3.20.jar");
        primary.setDisplayFileName("spring-core-5.3.20.jar");

        Dependency related = new Dependency(true);
        related.setFileName("spring-web-5.3.20.jar");
        related.setFilePath("/app/lib/spring-web-5.3.20.jar");
        related.setDisplayFileName("spring-web-5.3.20.jar");
        related.addSoftwareIdentifier(new GenericIdentifier("pkg:maven/org.springframework/spring-web@5.3.20", Confidence.HIGHEST));

        Vulnerability suppressedVuln = new Vulnerability("CVE-2016-1000027");
        suppressedVuln.setSource(Vulnerability.Source.NVD);
        suppressedVuln.setDescription("Spring HTTP invoker deserialization");
        suppressedVuln.setNotes("Suppressed on bundled spring-web");
        related.addSuppressedVulnerability(suppressedVuln);
        related.addSuppressedIdentifier(new GenericIdentifier("cpe:2.3:a:vmware:spring_framework:5.3.20:*:*:*:*:*:*:*", Confidence.HIGHEST));

        primary.addRelatedDependency(related);
        return primary;
    }

    @Test
    void testJsonReportIncludesRelatedSuppressedVulnerabilitiesAndIdentifiers(@TempDir Path tempDir) throws Exception {
        Dependency primary = buildBundledDependencyWithRelatedSuppressed();
        File jsonOut = tempDir.resolve("dependency-check-report.json").toFile();
        ReportGenerator rg = new ReportGenerator(
                "related-suppressed-json-test",
                Collections.singletonList(primary),
                Collections.emptyList(),
                mock(DatabaseProperties.class),
                getSettings(),
                null
        );
        rg.write(jsonOut.getAbsolutePath(), ReportGenerator.Format.JSON);

        String jsonText = Files.readString(jsonOut.toPath(), StandardCharsets.UTF_8);
        JSONObject root = new JSONObject(jsonText);
        JSONArray deps = root.getJSONArray("dependencies");
        assertEquals(1, deps.length());

        JSONArray relatedDeps = deps.getJSONObject(0).getJSONArray("relatedDependencies");
        assertEquals(1, relatedDeps.length());

        JSONObject related = relatedDeps.getJSONObject(0);
        assertEquals("spring-web-5.3.20.jar", related.getString("fileName"));

        JSONArray suppressedIds = related.getJSONArray("suppressedVulnerabilityIds");
        assertEquals(1, suppressedIds.length());
        assertEquals("cpe:2.3:a:vmware:spring_framework:5.3.20:*:*:*:*:*:*:*", suppressedIds.getJSONObject(0).getString("id"));

        JSONArray suppressedVulns = related.getJSONArray("suppressedVulnerabilities");
        assertEquals(1, suppressedVulns.length());
        JSONObject vuln = suppressedVulns.getJSONObject(0);
        assertEquals("CVE-2016-1000027", vuln.getString("name"));
        assertEquals("NVD", vuln.getString("source"));
        assertEquals("Suppressed on bundled spring-web", vuln.getString("notes"));
    }

    @Test
    void testXmlReportIncludesRelatedSuppressedAndValidatesAgainstSchema42(@TempDir Path tempDir) throws Exception {
        Dependency primary = buildBundledDependencyWithRelatedSuppressed();
        File xmlOut = tempDir.resolve("dependency-check-report.xml").toFile();
        ReportGenerator rg = new ReportGenerator(
                "related-suppressed-xml-test",
                Collections.singletonList(primary),
                Collections.emptyList(),
                mock(DatabaseProperties.class),
                getSettings(),
                null
        );
        rg.write(xmlOut.getAbsolutePath(), ReportGenerator.Format.XML);

        String xmlText = Files.readString(xmlOut.toPath(), StandardCharsets.UTF_8);
        assertTrue(xmlText.contains("dependency-check.4.2.xsd"), "Expected XML report to reference schema 4.2");
        assertTrue(xmlText.contains("<suppressedIdentifier"), "Expected suppressedIdentifier under relatedDependency");
        assertTrue(xmlText.contains("cpe:2.3:a:vmware:spring_framework:5.3.20:*:*:*:*:*:*:*"), "Expected related suppressed identifier value");
        assertTrue(xmlText.contains("<suppressedVulnerability source=\"NVD\">"), "Expected suppressedVulnerability under relatedDependency");
        assertTrue(xmlText.contains("<name>CVE-2016-1000027</name>"), "Expected related suppressed CVE name");
        assertTrue(xmlText.contains("<notes>Suppressed on bundled spring-web</notes>"), "Expected related suppressed CVE notes");

        // Validate generated XML against dependency-check.4.2.xsd
        try (InputStream xsdStream = ReportGenerator.class.getClassLoader().getResourceAsStream("schema/dependency-check.4.2.xsd")) {
            assertNotNull(xsdStream, "schema/dependency-check.4.2.xsd must exist on classpath");
            SchemaFactory schemaFactory = SchemaFactory.newInstance(XMLConstants.W3C_XML_SCHEMA_NS_URI);
            Schema schema = schemaFactory.newSchema(new StreamSource(xsdStream));
            Validator validator = schema.newValidator();
            validator.validate(new StreamSource(xmlOut));
        }
    }
}
