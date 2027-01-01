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
import us.springett.parsers.cpe.exceptions.CpeValidationException;
import us.springett.parsers.cpe.values.Part;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;

/**
 * Verifies ecosystem filtering via {@link NvdCveAnalyzer} and
 * {@link CveDB#getVulnerabilities(us.springett.parsers.cpe.Cpe, java.util.function.Predicate)}.
 */
@ExtendWith(MockitoExtension.class)
class NvdCveAnalyzerTest {

    @Mock
    private Engine engine;

    @Mock
    private CveDB cveDB;

    @BeforeEach
    void setUp() {
        when(engine.getDatabase()).thenReturn(cveDB);
    }

    @Nested
    class EcosystemFiltering {

        @ParameterizedTest
        @CsvSource({
                "nodejs, *, true",
                "nodejs, -, true",
                "nodejs, node.js, true",
                "nodejs, nodejs, true",
                "nodejs, node_js, true",
                "nodejs, node-js, true",
                "nodejs, npm, true",
                "nodejs, fastify, true",
                "nodejs, javascript, true",
                "nodejs, windows, true",
                "nodejs, java, false",
                "nodejs, python, false",
                "nodejs, jquery, false",
                "java, *, true",
                "java, -, true",
                "java, java, true",
                "java, Java, true",
                "java, android, true",
                "java, maven, true",
                "java, linux, true",
                "java, windows, true",
                "java, node.js, false",
                "java, javascript, false",
                "java, python, false",
                "java, rust, false",
                "java, go, false",
                "python, python, true",
                "python, pypi, true",
                "python, java, false",
                "python, ruby, false",
                "python, php, false",
                "dotnet, .net, true",
                "dotnet, c#, true",
                "dotnet, wordpress, false",
                "dotnet, c++, false",
                "golang, go, true",
                "golang, golang, true",
                "golang, java, false",
                "rust, rust, true",
                "rust, python, false",
                "ios, swift, true",
                "ios, c++, true",
                "ios, go, false",
                "js, jquery, true",
                "js, node.js, true",
                "js, javascript, true",
                "js, python, false",
                "native, c++, true",
                "native, python, false",
                ", python, true"
        })
        void testCveWithOneEntry(String ecosystem, String targetSw, boolean kept) throws Exception {
            final Dependency dependency = analyze(ecosystem, vulnerability("CVE-0000-0001", targetSw));
            assertEquals(kept ? List.of("CVE-0000-0001") : List.of(), names(dependency));
        }

        @Test
        void testNodeDependencyKeepsOnlyMatchingEntries() throws Exception {
            final Dependency dependency = analyze(Ecosystem.NODEJS,
                    vulnerability("CVE-0000-0001", "node.js", "python"),
                    vulnerability("CVE-0000-0002", "*", "java"),
                    vulnerability("CVE-0000-0003", "java", "python"));
            assertEquals(List.of("CVE-0000-0001", "CVE-0000-0002"), names(dependency));
            assertEquals(List.of("node.js"), targets(dependency, "CVE-0000-0001"));
            assertEquals(List.of("*"), targets(dependency, "CVE-0000-0002"));
        }

        @Test
        void testJavaDependencyKeepsOnlyMatchingEntries() throws Exception {
            final Dependency dependency = analyze(Ecosystem.JAVA,
                    vulnerability("CVE-2019-7617", "python"),
                    vulnerability("CVE-2020-36448", "rust"),
                    vulnerability("CVE-2026-33186", "go"),
                    vulnerability("CVE-0000-0001", "java", "python"),
                    vulnerability("CVE-0000-0002", "*", "rust"));
            assertEquals(List.of("CVE-0000-0001", "CVE-0000-0002"), names(dependency));
            assertEquals(List.of("java"), targets(dependency, "CVE-0000-0001"));
            assertEquals(List.of("*"), targets(dependency, "CVE-0000-0002"));
        }

        @Test
        void filteringAppliesIndependentlyByDependencyEcosystem() throws Exception {
            final List<Vulnerability> vulnerabilities = new ArrayList<>(List.of(
                    vulnerability("CVE-0000-0001", "node.js", "python"),
                    vulnerability("CVE-0000-0002", "node.js"),
                    vulnerability("CVE-0000-0003", "python")
            ));
            final Dependency nodeDep = analyze(Ecosystem.NODEJS, vulnerabilities);
            final Dependency pythonDep = analyze(Ecosystem.PYTHON, vulnerabilities);
            assertEquals(List.of("CVE-0000-0001", "CVE-0000-0002"), names(nodeDep));
            assertEquals(List.of("CVE-0000-0001", "CVE-0000-0003"), names(pythonDep));
            assertEquals(List.of("node.js"), targets(nodeDep, "CVE-0000-0001"));
            assertEquals(List.of("python"), targets(pythonDep, "CVE-0000-0001"));
        }

        @Test
        void dropsVulnerabilityWhenOnlyNonMatchingLanguageVersionRangeMatched() throws Exception {
            final VulnerableSoftware nodeRange = new VulnerableSoftwareBuilder()
                    .part(Part.APPLICATION).vendor("microsoft").product("msal")
                    .targetSw("node.js").versionEndExcluding("2.0.0").vulnerable(true).build();
            final VulnerableSoftware javaRange = new VulnerableSoftwareBuilder()
                    .part(Part.APPLICATION).vendor("microsoft").product("msal")
                    .targetSw("java").versionEndExcluding("1.15.0").vulnerable(true).build();
            final Vulnerability cve = new Vulnerability("CVE-2024-35255");
            cve.addVulnerableSoftware(nodeRange);
            cve.addVulnerableSoftware(javaRange);
            cve.setMatchedVulnerableSoftware(nodeRange);

            final Dependency safeJava = analyze(
                    Ecosystem.JAVA, new CpeIdentifier("microsoft", "msal", "1.23.1", Confidence.HIGHEST), List.of(cve));
            assertEquals(List.of(), names(safeJava));

            final Dependency vulnJava = analyze(
                    Ecosystem.JAVA, new CpeIdentifier("microsoft", "msal", "1.14.0", Confidence.HIGHEST), List.of(cve));
            assertEquals(List.of("CVE-2024-35255"), names(vulnJava));
            final Vulnerability reported = vulnJava.getVulnerabilities().iterator().next();
            assertNotNull(reported.getMatchedVulnerableSoftware());
            assertEquals("java", reported.getMatchedVulnerableSoftware().getTargetSw());
            // Verify cached original Vulnerability was not mutated
            assertEquals(nodeRange, cve.getMatchedVulnerableSoftware());
        }

        @Test
        void dropsVulnerabilityWhenOnlyUnrelatedProductWildcardSurvives() throws Exception {
            final VulnerableSoftware grpcGo = new VulnerableSoftwareBuilder()
                    .part(Part.APPLICATION).vendor("grpc").product("grpc")
                    .targetSw("go").versionEndExcluding("1.79.3").vulnerable(true).build();
            final VulnerableSoftware unrelatedProduct = new VulnerableSoftwareBuilder()
                    .part(Part.APPLICATION).vendor("other").product("other_tool")
                    .targetSw("*").vulnerable(true).build();
            final Vulnerability cve = new Vulnerability("CVE-2026-33186");
            cve.addVulnerableSoftware(grpcGo);
            cve.addVulnerableSoftware(unrelatedProduct);
            cve.setMatchedVulnerableSoftware(grpcGo);

            final Dependency javaGrpc = analyze(
                    Ecosystem.JAVA, new CpeIdentifier("grpc", "grpc", "1.71.0", Confidence.HIGHEST), List.of(cve));
            assertEquals(List.of(), names(javaGrpc));
        }

        @Test
        void recomputedMatchIsDeterministicRegardlessOfInsertionOrder() throws Exception {
            final VulnerableSoftware pythonVs = new VulnerableSoftwareBuilder()
                    .part(Part.APPLICATION).vendor("vendor").product("product")
                    .targetSw("python").vulnerable(true).build();
            final VulnerableSoftware javaVs = new VulnerableSoftwareBuilder()
                    .part(Part.APPLICATION).vendor("vendor").product("product")
                    .targetSw("java").versionEndExcluding("2.0.0").vulnerable(true).build();
            final VulnerableSoftware wildcardVs = new VulnerableSoftwareBuilder()
                    .part(Part.APPLICATION).vendor("vendor").product("product")
                    .targetSw("*").versionEndExcluding("3.0.0").vulnerable(true).build();

            final CpeIdentifier id = new CpeIdentifier("vendor", "product", "1.0.0", Confidence.HIGHEST);

            final Vulnerability orderA = new Vulnerability("CVE-2026-0001");
            orderA.addVulnerableSoftware(pythonVs);
            orderA.addVulnerableSoftware(javaVs);
            orderA.addVulnerableSoftware(wildcardVs);
            orderA.setMatchedVulnerableSoftware(pythonVs);

            final Vulnerability orderB = new Vulnerability("CVE-2026-0001");
            final Set<VulnerableSoftware> reversed = new LinkedHashSet<>(List.of(wildcardVs, javaVs, pythonVs));
            reversed.forEach(orderB::addVulnerableSoftware);
            orderB.setMatchedVulnerableSoftware(pythonVs);

            final Dependency depA = analyze(Ecosystem.JAVA, id, List.of(orderA));
            final Dependency depB = analyze(Ecosystem.JAVA, id, List.of(orderB));
            assertEquals(
                    depA.getVulnerabilities().iterator().next().getMatchedVulnerableSoftware(),
                    depB.getVulnerabilities().iterator().next().getMatchedVulnerableSoftware());
        }

        @Test
        void filtersSuppressedIdentifiersByEcosystemAsWell() throws Exception {
            final CpeIdentifier identifier = new CpeIdentifier("jmespath", "jmespath", "1.0.1", Confidence.HIGHEST);
            final Vulnerability rubyCve = new Vulnerability("CVE-2022-32511");
            final VulnerableSoftware rubyVs = new VulnerableSoftwareBuilder()
                    .part(Part.APPLICATION).vendor("jmespath").product("jmespath")
                    .targetSw("ruby").vulnerable(true).build();
            rubyCve.addVulnerableSoftware(rubyVs);
            rubyCve.setMatchedVulnerableSoftware(rubyVs);

            when(cveDB.getVulnerabilities(identifier.getCpe())).thenReturn(List.of(rubyCve));
            when(cveDB.getVulnerabilities(eq(identifier.getCpe()), any())).thenCallRealMethod();
            final Dependency dependency = new Dependency(true);
            dependency.setEcosystem(Ecosystem.PYTHON);
            dependency.addSuppressedIdentifier(identifier);

            new NvdCveAnalyzer().analyzeDependency(dependency, engine);
            assertEquals(List.of(), new ArrayList<>(dependency.getSuppressedVulnerabilities()));
        }
    }

    private Dependency analyze(String ecosystem, Vulnerability... vulnerabilities) throws Exception {
        return analyze(ecosystem, new ArrayList<>(List.of(vulnerabilities)));
    }

    private Dependency analyze(String ecosystem, List<Vulnerability> vulnerabilities) throws Exception {
        return analyze(ecosystem, new CpeIdentifier("vendor", "product", "1.0", Confidence.HIGHEST), vulnerabilities);
    }

    private Dependency analyze(String ecosystem, CpeIdentifier identifier, List<Vulnerability> vulnerabilities) throws Exception {
        when(cveDB.getVulnerabilities(identifier.getCpe())).thenReturn(vulnerabilities);
        when(cveDB.getVulnerabilities(eq(identifier.getCpe()), any())).thenCallRealMethod();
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
