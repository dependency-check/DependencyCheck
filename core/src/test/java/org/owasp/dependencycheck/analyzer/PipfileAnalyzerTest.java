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
 * Copyright (c) 2020 The OWASP Foundation. All Rights Reserved.
 */
package org.owasp.dependencycheck.analyzer;

import org.apache.commons.lang3.ArrayUtils;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.owasp.dependencycheck.BaseDBTestCase;
import org.owasp.dependencycheck.BaseTest;
import org.owasp.dependencycheck.Engine;
import org.owasp.dependencycheck.analyzer.exception.AnalysisException;
import org.owasp.dependencycheck.dependency.Dependency;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Set;
import java.util.stream.Collectors;

import static org.hamcrest.CoreMatchers.equalTo;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Unit tests for PipAnalyzerTest.
 */
class PipfileAnalyzerTest extends BaseDBTestCase {

    /**
     * The analyzer to test.
     */
    private PipfileAnalyzer analyzer;

    /**
     * Correctly setup the analyzer for testing.
     *
     * @throws Exception thrown if there is a problem
     */
    @BeforeEach
    @Override
    public void setUp() throws Exception {
        super.setUp();
        analyzer = new PipfileAnalyzer();
        analyzer.initialize(getSettings());
        analyzer.setFilesMatched(true);
        analyzer.prepare(null);
    }

    /**
     * Cleanup the analyzer's temp files, etc.
     *
     * @throws Exception thrown if there is a problem
     */
    @AfterEach
    @Override
    public void tearDown() throws Exception {
        analyzer.close();
        super.tearDown();
    }

    /**
     * Test of getName method, of class PipAnalyzer.
     */
    @Test
    void testGetName() {
        assertEquals("Pipfile Analyzer", analyzer.getName());
    }

    /**
     * Test of supportsExtension method, of class PipAnalyzer.
     */
    @Test
    void testSupportsFiles() {
        assertTrue(analyzer.accept(new File("Pipfile")));
        assertFalse(analyzer.accept(new File("Pipfile.lock")));
    }

    /**
     * Test of inspect method, of class PipfileAnalyzer.
     *
     * @throws AnalysisException is thrown when an exception occurs.
     */
    @Test
    void testAnalyzePackageJson() throws Exception {
        try (Engine engine = new Engine(getSettings())) {
            final Dependency result = new Dependency(BaseTest.getResourceAsFile(this, "Pipfile"));
            engine.addDependency(result);
            analyzer.analyze(result, engine);
            assertFalse(ArrayUtils.contains(engine.getDependencies(), result));
            assertEquals(41, engine.getDependencies().length);
            boolean foundUrllib3 = false;
            boolean foundCryptography = false;
            for (Dependency d : engine.getDependencies()) {
                if ("urllib3".equals(d.getName())) {
                    foundUrllib3 = true;
                    assertEquals("1.25.9", d.getVersion());
                    assertThat(d.getDisplayFileName(), equalTo("urllib3:1.25.9"));
                    assertEquals(PythonDistributionAnalyzer.DEPENDENCY_ECOSYSTEM, d.getEcosystem());
                }
                if ("cryptography".equals(d.getName())) {
                    foundCryptography = true;
                    assertEquals("1.8.2", d.getVersion());
                    assertThat(d.getDisplayFileName(), equalTo("cryptography:1.8.2"));
                    assertEquals(PythonDistributionAnalyzer.DEPENDENCY_ECOSYSTEM, d.getEcosystem());
                }
            }
            assertTrue(foundUrllib3, "Expeced to find urllib3");
            assertTrue(foundCryptography, "Expeced to find cryptography");
        }
    }

    @Test
    void testAnalyzeTomlPackageDeclarations(@TempDir Path tempDir) throws Exception {
        final Path pipfile = tempDir.resolve("Pipfile");
        Files.writeString(pipfile, "[packages]\nrequests = {version = \"==2.25.0\", extras = [\"socks\"]}\n"
                + "[dev-packages]\nflask = '==2.0.1'\n"
                + "[docs]\n\"zope.interface\" = '==6.0'\n"
                + "[scripts]\ntask = \"==1.0\"\n");
        try (Engine engine = new Engine(getSettings())) {
            analyzer.analyze(new Dependency(pipfile.toFile()), engine);
            final Set<String> purls = Arrays.stream(engine.getDependencies())
                    .flatMap(d -> d.getSoftwareIdentifiers().stream())
                    .map(id -> id.getValue())
                    .collect(Collectors.toSet());
            assertEquals(Set.of("pkg:pypi/requests@2.25.0", "pkg:pypi/flask@2.0.1", "pkg:pypi/zope.interface@6.0"), purls);
        }
    }
}
