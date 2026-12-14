/*
 * Copyright 2014 OWASP.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.owasp.dependencycheck.analyzer;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.owasp.dependencycheck.BaseDBTestCase;
import org.owasp.dependencycheck.BaseTest;
import org.owasp.dependencycheck.Engine;
import org.owasp.dependencycheck.dependency.Confidence;
import org.owasp.dependencycheck.dependency.Dependency;
import org.owasp.dependencycheck.dependency.Evidence;
import org.owasp.dependencycheck.dependency.EvidenceType;
import org.owasp.dependencycheck.utils.Settings;

import java.io.File;
import java.util.List;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 *
 * @author Jeremy Long
 */
class HintAnalyzerTest extends BaseDBTestCase {

    /**
     * Test of getName method, of class HintAnalyzer.
     */
    @Test
    void testGetName() {
        HintAnalyzer instance = new HintAnalyzer();
        String expResult = "Hint Analyzer";
        String result = instance.getName();
        assertEquals(expResult, result);
    }

    /**
     * Test of getAnalysisPhase method, of class HintAnalyzer.
     */
    @Test
    void testGetAnalysisPhase() {
        HintAnalyzer instance = new HintAnalyzer();
        AnalysisPhase expResult = AnalysisPhase.POST_INFORMATION_COLLECTION2;
        AnalysisPhase result = instance.getAnalysisPhase();
        assertEquals(expResult, result);
    }

    /**
     * Test of analyze method, of class HintAnalyzer.
     */
    @Test
    void testAnalyze() throws Exception {
        File guice = BaseTest.getResourceAsFile(this, "maven-lib/guice-3.0.jar");
        //Dependency guice = new EngineDependency(fileg);
        File spring = BaseTest.getResourceAsFile(this, "spring-core-3.0.0.RELEASE.jar");
        //Dependency spring = new Dependency(files);
        getSettings().setBoolean(Settings.KEYS.AUTO_UPDATE, false);
        getSettings().setBoolean(Settings.KEYS.ANALYZER_NEXUS_ENABLED, false);
        getSettings().setBoolean(Settings.KEYS.ANALYZER_CENTRAL_ENABLED, false);
        try (Engine engine = new Engine(getSettings())) {
            engine.scan(guice);
            engine.scan(spring);
            engine.analyzeDependencies();
            Dependency gdep = null;
            Dependency sdep = null;
            for (Dependency d : engine.getDependencies()) {
                if (d.getActualFile().equals(guice)) {
                    gdep = d;
                } else if (d.getActualFile().equals(spring)) {
                    sdep = d;
                }
            }
            final Evidence springTest1 = new Evidence("hint analyzer", "product", "springsource_spring_framework", Confidence.HIGHEST, true);
            final Evidence springTest2 = new Evidence("hint analyzer", "vendor", "SpringSource", Confidence.HIGHEST, true);
            final Evidence springTest3 = new Evidence("hint analyzer", "vendor", "vmware", Confidence.HIGHEST, true);
            final Evidence springTest4 = new Evidence("hint analyzer", "product", "springsource_spring_framework", Confidence.HIGHEST, true);
            final Evidence springTest5 = new Evidence("hint analyzer", "vendor", "vmware", Confidence.HIGHEST, true);

            assertFalse(gdep.contains(EvidenceType.PRODUCT, springTest1));
            assertFalse(gdep.contains(EvidenceType.VENDOR, springTest2));
            assertFalse(gdep.contains(EvidenceType.VENDOR, springTest3));
            assertFalse(gdep.contains(EvidenceType.PRODUCT, springTest4));
            assertFalse(gdep.contains(EvidenceType.VENDOR, springTest5));

            assertTrue(sdep.contains(EvidenceType.PRODUCT, springTest1));
            assertTrue(sdep.contains(EvidenceType.VENDOR, springTest2));
            assertTrue(sdep.contains(EvidenceType.VENDOR, springTest3));
            //assertTrue(evidence.contains(springTest4));
            //assertTrue(evidence.contains(springTest5));
        }
    }

    /**
     * Test of analyze method, of class HintAnalyzer.
     */
    @Test
    void testAnalyze_1() throws Exception {
        File path = BaseTest.getResourceAsFile(this, "hints_12.xml");
        getSettings().setString(Settings.KEYS.HINTS_FILE, path.getPath());
        HintAnalyzer instance = new HintAnalyzer();
        instance.initialize(getSettings());
        instance.prepare(null);
        Dependency d = new Dependency();
        d.addEvidence(EvidenceType.VERSION, "version source", "given version name", "1.2.3", Confidence.HIGH);
        d.addEvidence(EvidenceType.VERSION, "hint analyzer", "remove version name", "value", Confidence.HIGH);
        d.addEvidence(EvidenceType.VENDOR, "hint analyzer", "remove vendor name", "vendor", Confidence.HIGH);
        d.addEvidence(EvidenceType.PRODUCT, "hint analyzer", "remove product name", "product", Confidence.HIGH);
        d.addEvidence(EvidenceType.VERSION, "hint analyzer", "other version name", "value", Confidence.HIGH);
        d.addEvidence(EvidenceType.VENDOR, "hint analyzer", "other vendor name", "vendor", Confidence.HIGH);
        d.addEvidence(EvidenceType.PRODUCT, "hint analyzer", "other product name", "product", Confidence.HIGH);

        assertEquals(2, d.getEvidence(EvidenceType.VENDOR).size(), "vendor evidence mismatch");
        assertEquals(2, d.getEvidence(EvidenceType.PRODUCT).size(), "product evidence mismatch");
        assertEquals(3, d.getEvidence(EvidenceType.VERSION).size(), "version evidence mismatch");
        instance.analyze(d, null);
        assertEquals(1, d.getEvidence(EvidenceType.VENDOR).size(), "vendor evidence mismatch");
        assertEquals(1, d.getEvidence(EvidenceType.PRODUCT).size(), "product evidence mismatch");
        assertEquals(2, d.getEvidence(EvidenceType.VERSION).size(), "version evidence mismatch");
    }

    @ParameterizedTest
    @CsvSource({
        "bcprov-jdk18on, HIGHEST",
        "bcpg-jdk18on, HIGHEST",
        "bcprov-ext-jdk15on, HIGHEST",
        "bcpkix-jdk15to18, HIGHEST"
    })
    void testBcJavaHintKeepsLegacyProduct(String artifactId, Confidence confidence) throws Exception {
        getSettings().removeProperty(Settings.KEYS.HINTS_FILE);
        HintAnalyzer instance = new HintAnalyzer();
        instance.initialize(getSettings());
        instance.prepare(null);
        Dependency dependency = new Dependency();
        dependency.addEvidence(EvidenceType.PRODUCT, "pom", "artifactid", artifactId, confidence);

        instance.analyze(dependency, null);

        assertTrue(dependency.getEvidence(EvidenceType.PRODUCT).stream()
                .anyMatch(e -> "hint analyzer".equals(e.getSource())
                        && "bouncy_castle_for_java".equals(e.getValue()) && e.getConfidence() == Confidence.HIGHEST));
        assertTrue(dependency.getEvidence(EvidenceType.PRODUCT).stream()
                .anyMatch(e -> "hint analyzer".equals(e.getSource())
                        && "bc-java".equals(e.getValue()) && e.getConfidence() == Confidence.HIGHEST));
    }

    @ParameterizedTest
    @CsvSource({
        "bcprov-lts8on, pom, bouncy_castle_for_java_lts",
        "bcprov-lts8on, file, bouncy_castle_for_java_lts",
        "bcpkix-lts8on, file, bouncy_castle_for_java_lts",
        "bc-fips, pom, fips_java_api",
        "bc-fips, file, fips_java_api",
        "bcutil-fips, file, fips_java_api"
    })
    void testBcLtsAndFipsHints(String artifactId, String source, String expectedProduct) throws Exception {
        getSettings().removeProperty(Settings.KEYS.HINTS_FILE);
        HintAnalyzer instance = new HintAnalyzer();
        instance.initialize(getSettings());
        instance.prepare(null);
        Dependency dependency = new Dependency();
        dependency.addEvidence(EvidenceType.PRODUCT, source,
                "pom".equals(source) ? "artifactid" : "name", artifactId, Confidence.HIGH);

        instance.analyze(dependency, null);

        assertTrue(dependency.getEvidence(EvidenceType.PRODUCT).stream()
                .anyMatch(e -> "hint analyzer".equals(e.getSource())
                        && expectedProduct.equals(e.getValue()) && e.getConfidence() == Confidence.HIGH));
        assertFalse(dependency.getEvidence(EvidenceType.PRODUCT).stream()
                .anyMatch(e -> "hint analyzer".equals(e.getSource()) && "bc-java".equals(e.getValue())));
    }

    @ParameterizedTest
    @CsvSource({
        "bcprov-lts8on, pom",
        "bc-fips, pom",
        "other-jdk18on, pom",
        "bcprov-jdk18on, file"
    })
    void testBcJavaHintExcludesOtherArtifacts(String artifactId, String source) throws Exception {
        getSettings().removeProperty(Settings.KEYS.HINTS_FILE);
        HintAnalyzer instance = new HintAnalyzer();
        instance.initialize(getSettings());
        instance.prepare(null);
        Dependency dependency = new Dependency();
        dependency.addEvidence(EvidenceType.PRODUCT, source, "artifactid", artifactId, Confidence.HIGHEST);

        instance.analyze(dependency, null);

        assertFalse(dependency.getEvidence(EvidenceType.PRODUCT).stream()
                .anyMatch(e -> "hint analyzer".equals(e.getSource()) && "bc-java".equals(e.getValue())));
    }

    @ParameterizedTest
    @CsvSource({
        "bcc-lts8on, file",
        "other-lts8on, file",
        "other-fips, file",
        "bcprov-jdk18on, file"
    })
    void testBcLtsAndFipsHintsExcludeOtherFileNames(String fileName, String source) throws Exception {
        getSettings().removeProperty(Settings.KEYS.HINTS_FILE);
        HintAnalyzer instance = new HintAnalyzer();
        instance.initialize(getSettings());
        instance.prepare(null);
        Dependency dependency = new Dependency();
        dependency.addEvidence(EvidenceType.PRODUCT, source, "name", fileName, Confidence.HIGH);

        instance.analyze(dependency, null);

        assertFalse(dependency.getEvidence(EvidenceType.PRODUCT).stream()
                .anyMatch(e -> "hint analyzer".equals(e.getSource())
                        && ("bouncy_castle_for_java_lts".equals(e.getValue())
                        || "fips_java_api".equals(e.getValue()))));
    }

    @Nested
    class CoreHintsLoading {
        @Test
        void testLoadCorePackagedHints() throws Exception {
            getSettings().removeProperty(Settings.KEYS.HINTS_FILE);
            HintAnalyzer instance = new HintAnalyzer();
            instance.initialize(getSettings());
            instance.prepare(null);

            assertThat(List.of(instance.getHintRules()), not(empty()));
            assertThat(List.of(instance.getVendorDuplicatingHintRules()), not(empty()));
        }
    }
}
