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
 * Copyright (c) 2026 Akhil CH. All Rights Reserved.
 */
package org.owasp.dependencycheck.analyzer;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.owasp.dependencycheck.Engine;
import org.owasp.dependencycheck.data.nvd.ecosystem.Ecosystem;
import org.owasp.dependencycheck.data.nvdcve.CveDB;
import org.owasp.dependencycheck.dependency.Confidence;
import org.owasp.dependencycheck.dependency.Dependency;
import org.owasp.dependencycheck.dependency.Vulnerability;
import org.owasp.dependencycheck.dependency.VulnerableSoftware;
import org.owasp.dependencycheck.dependency.VulnerableSoftwareBuilder;
import org.owasp.dependencycheck.dependency.naming.CpeIdentifier;
import org.owasp.dependencycheck.dependency.naming.PurlIdentifier;
import org.owasp.dependencycheck.xml.suppression.PropertyType;
import org.owasp.dependencycheck.xml.suppression.SuppressionRule;
import us.springett.parsers.cpe.Cpe;
import us.springett.parsers.cpe.CpeBuilder;
import us.springett.parsers.cpe.exceptions.CpeValidationException;
import us.springett.parsers.cpe.values.Part;

import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.when;

/**
 * Pins down how the analyzer filters the CVEs of a matched CPE by the target
 * software of their vulnerable software entries, and when a dependency is known
 * to be a final version.
 */
@ExtendWith(MockitoExtension.class)
class NvdCveAnalyzerTest {

    @Mock
    private Engine engine;

    @Mock
    private CveDB cveDB;


    @BeforeEach
    void setUp() {
        lenient().when(engine.getDatabase()).thenReturn(cveDB);
    }

    @Nested
    class EcosystemFiltering {

        /**
         * A CVE with a single vulnerable software entry, for a dependency with the
         * given ecosystem (empty for none).
         */
        @ParameterizedTest
        @CsvSource({
                "nodejs, *, true",
                "nodejs, -, true",
                "nodejs, node.js, true",
                "nodejs, nodejs, true",
                "nodejs, node_js, true",
                "nodejs, node-js, true",
                "nodejs, npm, true",
                "nodejs, java, false",
                "nodejs, python, false",
                "nodejs, jquery, false",
                "java, *, true",
                "java, -, true",
                "java, java, true",
                "java, android, true",
                "java, node.js, true",
                "java, python, true",
                "java, rust, true",
                "java, go, true",
                "python, java, true",
                "dotnet, wordpress, true",
                "js, python, true",
                "native, python, true",
                ", python, true"
        })
        void testCveWithOneEntry(String ecosystem, String targetSw, boolean kept) throws Exception {
            final Dependency dependency = analyze(ecosystem, vulnerability("CVE-0000-0001", targetSw));
            assertEquals(kept ? List.of("CVE-0000-0001") : List.of(), names(dependency));
        }

        @Test
        void testNodeDependencyKeepsOnlyTheMatchingEntries() throws Exception {
            final Dependency dependency = analyze(Ecosystem.NODEJS,
                    vulnerability("CVE-0000-0001", "node.js", "python"),
                    vulnerability("CVE-0000-0002", "*", "java"),
                    vulnerability("CVE-0000-0003", "java", "python"));
            assertEquals(List.of("CVE-0000-0001", "CVE-0000-0002"), names(dependency));
            assertEquals(List.of("node.js"), targets(dependency, "CVE-0000-0001"));
            assertEquals(List.of("*"), targets(dependency, "CVE-0000-0002"));
        }

        @Test
        void testOtherDependenciesKeepEveryEntry() throws Exception {
            final Dependency dependency = analyze(Ecosystem.JAVA,
                    vulnerability("CVE-0000-0001", "java", "python"),
                    vulnerability("CVE-0000-0002", "python", "rust"));
            assertEquals(List.of("CVE-0000-0001", "CVE-0000-0002"), names(dependency));
            assertEquals(List.of("java", "python"), targets(dependency, "CVE-0000-0001"));
            assertEquals(List.of("python", "rust"), targets(dependency, "CVE-0000-0002"));
        }

        @Test
        void filteringAppliesIndependentlyByDependencyEcosystem() throws Exception {
            List<Vulnerability> vulnerabilities = new ArrayList<>(List.of(
                    vulnerability("CVE-0000-0001", "node.js", "python"),
                    vulnerability("CVE-0000-0002", "node.js"),
                    vulnerability("CVE-0000-0003", "python")
            ));
            assertEquals(List.of("CVE-0000-0001", "CVE-0000-0002"), names(analyze(Ecosystem.NODEJS, vulnerabilities)));
            assertEquals(List.of("CVE-0000-0001", "CVE-0000-0002", "CVE-0000-0003"), names(analyze(Ecosystem.PYTHON, vulnerabilities)));
        }
    }

    @Nested
    class FinalVersions {

        /**
         * Package type, version of the package, version and update of the CPE.
         */
        @ParameterizedTest
        @CsvSource({
                "maven, 11.0.0, 11.0.0, *, true",
                "maven, 1.4, 1.4, *, true",
                "maven, 4.1.70.Final, 4.1.70, *, true",
                "maven, 3.10-FINAL, 3.10, *, true",
                "maven, 2.0.2.GA, 2.0.2, *, true",
                "npm, 4.17.21, 4.17.21, *, true",
                "golang, v1.9.0, 1.9.0, *, true",
                // a pre-release, or not sure
                "maven, 11.0.0-M24, 11.0.0, *, false",
                "maven, 1.3.0-alpha10, 1.3.0, *, false",
                "maven, 1.0.0-SNAPSHOT, 1.0.0, *, false",
                "maven, 1.0.0-preview, 1.0.0, *, false",
                "maven, 4.3.4.RELEASE, 4.3.4, *, false",
                "maven, 31.1-jre, 31.1, *, false",
                "maven, 2.12.0.SP1, 2.12.0, *, false",
                "maven, 20231013, 20231013, *, false",
                "npm, 1.0.0-beta.1, 1.0.0, *, false",
                "pypi, 1.0.0rc1, 1.0.0, *, false",
                "golang, v2.0.0+incompatible, 2.0.0, *, false",
                "deb, 9.6-p1, 9.6, *, false",
                // no version, or only the file version of a DLL
                "maven, , 1.0.0, *, false",
                "generic, 5.0.0.0, 5.0.0.0, *, false",
                // the CPE is for another version, or already has an update value
                "maven, 2.0.0, 1.0.0, *, false",
                "maven, 1.0.0, 1.0.0, m1, false",
                "maven, 1.0.0, 1.0.0, -, false"
        })
        void testIsFinalVersion(String type, String version, String cpeVersion, String update, boolean expected) throws Exception {
            final Dependency dependency = dependency(type, version);
            assertEquals(expected, NvdCveAnalyzer.isFinalVersion(dependency, cpe(cpeVersion, update)));
        }

        @Test
        void testEveryPackageMustHaveAFinalVersion() throws Exception {
            final Dependency dependency = dependency("maven", "1.0.0");
            assertTrue(NvdCveAnalyzer.isFinalVersion(dependency, cpe("1.0.0", "*")));
            dependency.addSoftwareIdentifier(new PurlIdentifier("maven", "group", "other", "1.0.0-M1", Confidence.HIGHEST));
            assertFalse(NvdCveAnalyzer.isFinalVersion(dependency, cpe("1.0.0", "*")));
        }

        @Test
        void testWithoutPackageDataTheVersionIsNotFinal() throws Exception {
            assertFalse(NvdCveAnalyzer.isFinalVersion(new Dependency(true), cpe("1.0.0", "*")));
        }

        /**
         * The CPE in the report stays the same, so suppression rules still match.
         */
        @Test
        void testFinalVersionDoesNotChangeTheCpe() throws Exception {
            final Cpe cpe = cpe("1.0.0", "*");
            when(cveDB.getVulnerabilities(cpe, true)).thenReturn(List.of(vulnerability("CVE-0000-0001", "*")));
            final Dependency dependency = dependency("maven", "1.0.0");
            dependency.addVulnerableSoftwareIdentifier(new CpeIdentifier(cpe, Confidence.HIGHEST));
            new NvdCveAnalyzer().analyzeDependency(dependency, engine);
            assertEquals(List.of("CVE-0000-0001"), names(dependency));
            assertEquals("cpe:2.3:a:vendor:product:1.0.0:*:*:*:*:*:*:*",
                    dependency.getVulnerableSoftwareIdentifiers().iterator().next().getValue());

            final SuppressionRule rule = new SuppressionRule();
            rule.addCpe(PropertyType.regex("cpe:/a:vendor:product:1\\.0\\.0"));
            rule.process(dependency);
            assertEquals(0, dependency.getVulnerableSoftwareIdentifiersCount());
        }

        /**
         * The findings of a suppressed CPE are looked up in the same way.
         */
        @Test
        void testFinalVersionWithSuppressedCpe() throws Exception {
            final Cpe cpe = cpe("1.0.0", "*");
            lenient().when(cveDB.getVulnerabilities(cpe, false))
                    .thenReturn(List.of(vulnerability("CVE-0000-0001", "*"), vulnerability("CVE-0000-0002", "*")));
            lenient().when(cveDB.getVulnerabilities(cpe, true)).thenReturn(List.of(vulnerability("CVE-0000-0001", "*")));
            final Dependency dependency = dependency("maven", "1.0.0");
            dependency.addSuppressedIdentifier(new CpeIdentifier(cpe, Confidence.HIGHEST));
            new NvdCveAnalyzer().analyzeDependency(dependency, engine);
            assertEquals(List.of(), names(dependency));
            assertEquals(List.of("CVE-0000-0001"), dependency.getSuppressedVulnerabilities().stream()
                    .map(Vulnerability::getName).collect(Collectors.toList()));
        }

        private Dependency dependency(String type, String version) throws Exception {
            final Dependency dependency = new Dependency(true);
            dependency.addSoftwareIdentifier(new PurlIdentifier(type, "group", "product", version, Confidence.HIGHEST));
            return dependency;
        }

        private Cpe cpe(String version, String update) throws Exception {
            return new CpeBuilder().part(Part.APPLICATION).vendor("vendor").product("product").version(version).update(update).build();
        }
    }

    private Dependency analyze(String ecosystem, Vulnerability... vulnerabilities) throws Exception {
        return analyze(ecosystem, new ArrayList<>(List.of(vulnerabilities)));
    }

    private Dependency analyze(String ecosystem, List<Vulnerability> vulnerabilities) throws Exception {
        final CpeIdentifier identifier = new CpeIdentifier("vendor", "product", "1.0", Confidence.HIGHEST);
        when(cveDB.getVulnerabilities(identifier.getCpe(), false)).thenReturn(vulnerabilities);
        final Dependency dependency = new Dependency(true);
        dependency.setEcosystem(ecosystem);
        dependency.addVulnerableSoftwareIdentifier(identifier);
        new NvdCveAnalyzer().analyzeDependency(dependency, engine);
        return dependency;
    }

    private static Vulnerability vulnerability(String name, String... targetSws) throws CpeValidationException {
        final Vulnerability vulnerability = new Vulnerability();
        vulnerability.setName(name);
        for (String targetSw : targetSws) {
            vulnerability.addVulnerableSoftware(new VulnerableSoftwareBuilder().part(Part.APPLICATION)
                    .vendor("vendor").product("product").targetSw(targetSw).vulnerable(true).build());
        }
        return vulnerability;
    }

    private static List<String> names(Dependency dependency) {
        return dependency.getVulnerabilities(true).stream().map(Vulnerability::getName).collect(Collectors.toList());
    }

    private static List<String> targets(Dependency dependency, String name) {
        return dependency.getVulnerabilities().stream().filter(v -> name.equals(v.getName())).findFirst()
                .orElseThrow().getVulnerableSoftware(true).stream()
                .map(VulnerableSoftware::getTargetSw).collect(Collectors.toList());
    }
}
