/*
 * Copyright 2026 OWASP.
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
package org.owasp.dependencycheck.analyzer;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.owasp.dependencycheck.BaseTest;
import org.owasp.dependencycheck.dependency.Confidence;
import org.owasp.dependencycheck.dependency.Dependency;
import org.owasp.dependencycheck.dependency.EvidenceType;
import org.owasp.dependencycheck.dependency.naming.CpeIdentifier;
import org.owasp.dependencycheck.dependency.naming.PurlIdentifier;
import org.owasp.dependencycheck.utils.Settings;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CpeAliasAnalyzerTest extends BaseTest {

    @Test
    void testRegisteredAfterFalsePositiveFiltering() {
        CpeAliasAnalyzer analyzer = new CpeAliasAnalyzer();
        assertEquals(AnalysisPhase.PRE_FINDING_ANALYSIS, analyzer.getAnalysisPhase());
        assertEquals(Settings.KEYS.ANALYZER_CPE_ENABLED, analyzer.getAnalyzerEnabledSettingKey());
        assertTrue(new AnalyzerService(Thread.currentThread().getContextClassLoader(), getSettings())
                .getAnalyzers(AnalysisPhase.PRE_FINDING_ANALYSIS).stream()
                .anyMatch(a -> a instanceof CpeAliasAnalyzer));
    }

    @ParameterizedTest
    @CsvSource({
        "bcprov-jdk18on-1.83.jar, 1.83",
        "bcpg-jdk18on-1.78.jar, 1.78",
        "bcprov-ext-jdk15on-1.70.jar, 1.70",
        "bcpkix-jdk15to18-1.83.jar, 1.83"
    })
    void testKeepsExistingLegacyCpe(String fileName, String version) throws Exception {
        Dependency dependency = dependency(fileName);
        CpeIdentifier legacy = new CpeIdentifier("bouncycastle", "bouncy_castle_for_java", version, Confidence.HIGHEST);
        dependency.addVulnerableSoftwareIdentifier(legacy);

        new CpeAliasAnalyzer().analyzeDependency(dependency, null);

        assertTrue(dependency.getVulnerableSoftwareIdentifiers().contains(legacy));
        assertTrue(dependency.getVulnerableSoftwareIdentifiers().contains(
                new CpeIdentifier("bouncycastle", "bc-java", version, Confidence.HIGHEST)));
        assertEquals(2, dependency.getVulnerableSoftwareIdentifiers().size());
    }

    @Test
    void testAddsBothCpesFromMavenIdentityWithoutNvdMatch() throws Exception {
        Dependency dependency = dependency("bcprov-jdk18on-1.83.jar");
        dependency.addSoftwareIdentifier(new PurlIdentifier(
                "maven", "org.bouncycastle", "bcprov-jdk18on", "1.83", Confidence.HIGHEST));

        new CpeAliasAnalyzer().analyzeDependency(dependency, null);

        assertTrue(dependency.getVulnerableSoftwareIdentifiers().contains(
                new CpeIdentifier("bouncycastle", "bouncy_castle_for_java", "1.83", Confidence.HIGHEST)));
        assertTrue(dependency.getVulnerableSoftwareIdentifiers().contains(
                new CpeIdentifier("bouncycastle", "bc-java", "1.83", Confidence.HIGHEST)));
        assertEquals(2, dependency.getVulnerableSoftwareIdentifiers().size());
    }

    @Test
    void testAddsBothCpesForJarWithoutMavenIdentity() throws Exception {
        Dependency dependency = dependency("bcprov-jdk18on-1.83.jar");
        dependency.addEvidence(EvidenceType.VENDOR, "jar", "package name", "bouncycastle", Confidence.HIGHEST);

        new CpeAliasAnalyzer().analyzeDependency(dependency, null);

        assertTrue(dependency.getVulnerableSoftwareIdentifiers().contains(
                new CpeIdentifier("bouncycastle", "bouncy_castle_for_java", "1.83", Confidence.HIGH)));
        assertTrue(dependency.getVulnerableSoftwareIdentifiers().contains(
                new CpeIdentifier("bouncycastle", "bc-java", "1.83", Confidence.HIGH)));
        assertEquals(2, dependency.getVulnerableSoftwareIdentifiers().size());
    }

    @ParameterizedTest
    @CsvSource({
        "org.other, bcprov-jdk18on",
        "org.bouncycastle, bcprov-lts8on",
        "org.bouncycastle, bc-fips",
        "org.bouncycastle, unrelated"
    })
    void testDoesNotAddCpesForOtherPackages(String namespace, String name) throws Exception {
        Dependency dependency = dependency("unrelated.jar");
        dependency.addSoftwareIdentifier(new PurlIdentifier("maven", namespace, name, "1.83", Confidence.HIGHEST));

        new CpeAliasAnalyzer().analyzeDependency(dependency, null);

        assertEquals(0, dependency.getVulnerableSoftwareIdentifiers().size());
    }

    @ParameterizedTest
    @CsvSource({
        "bcprov-lts8on-2.73.11.jar, bouncy_castle_for_java",
        "bc-fips-2.1.2.jar, bouncy_castle_for_java",
        "bcprov-jdk18on-1.83.jar, fips_java_api",
        "other-jdk18on-1.83.jar, bouncy_castle_for_java"
    })
    void testDoesNotAliasOtherProductLines(String fileName, String product) throws Exception {
        Dependency dependency = dependency(fileName);
        dependency.addVulnerableSoftwareIdentifier(new CpeIdentifier("bouncycastle", product, "1.83", Confidence.HIGHEST));

        new CpeAliasAnalyzer().analyzeDependency(dependency, null);

        assertEquals(1, dependency.getVulnerableSoftwareIdentifiers().size());
    }

    @Test
    void testDoesNotAddCpesBasedOnFileNameAlone() throws Exception {
        Dependency dependency = dependency("bcprov-jdk18on-1.83.jar");

        new CpeAliasAnalyzer().analyzeDependency(dependency, null);

        assertEquals(0, dependency.getVulnerableSoftwareIdentifiers().size());
    }

    private static Dependency dependency(String fileName) {
        Dependency dependency = new Dependency();
        dependency.setFileName(fileName);
        dependency.setFilePath(fileName);
        return dependency;
    }
}
