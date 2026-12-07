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
import org.owasp.dependencycheck.BaseDBTestCase;
import org.owasp.dependencycheck.BaseTest;
import org.owasp.dependencycheck.Engine;
import org.owasp.dependencycheck.analyzer.exception.AnalysisException;
import org.owasp.dependencycheck.dependency.Dependency;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;

import org.junit.jupiter.api.io.TempDir;

import static org.hamcrest.CoreMatchers.equalTo;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Unit tests for PipAnalyzerTest.
 */
class PipAnalyzerTest extends BaseDBTestCase {

    /**
     * The analyzer to test.
     */
    private PipAnalyzer analyzer;

    /**
     * Correctly setup the analyzer for testing.
     *
     * @throws Exception thrown if there is a problem
     */
    @BeforeEach
    @Override
    public void setUp() throws Exception {
        super.setUp();
        analyzer = new PipAnalyzer();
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
        assertEquals("pip Analyzer", analyzer.getName());
    }

    /**
     * Test of supportsExtension method, of class PipAnalyzer.
     */
    @Test
    void testSupportsFiles() {
        assertTrue(analyzer.accept(new File("requirements.txt")));
        assertFalse(analyzer.accept(new File("requirements2.txt")));
        assertFalse(analyzer.accept(new File("requirements.py")));
        assertFalse(analyzer.accept(new File("requirements")));
    }

    /**
     * Test of inspect method, of class PipAnalyzer.
     *
     * @throws AnalysisException is thrown when an exception occurs.
     */
    @Test
    void testAnalyzePackageJson() throws Exception {
        try (Engine engine = new Engine(getSettings())) {
            final Dependency result = new Dependency(BaseTest.getResourceAsFile(this, "requirements.txt"));
            engine.addDependency(result);
            analyzer.analyze(result, engine);
            assertFalse(ArrayUtils.contains(engine.getDependencies(), result));
            assertEquals(24, engine.getDependencies().length);
            boolean foundPyYAML = false;
            boolean foundCryptography = false;
            for (Dependency d : engine.getDependencies()) {
                if ("PyYAML".equals(d.getName())) {
                    foundPyYAML = true;
                    assertEquals("3.12", d.getVersion());
                    assertThat(d.getDisplayFileName(), equalTo("PyYAML:3.12"));
                    assertEquals(PythonDistributionAnalyzer.DEPENDENCY_ECOSYSTEM, d.getEcosystem());
                }
                if ("cryptography".equals(d.getName())) {
                    foundCryptography = true;
                    assertEquals("1.8.2", d.getVersion());
                    assertThat(d.getDisplayFileName(), equalTo("cryptography:1.8.2"));
                    assertEquals(PythonDistributionAnalyzer.DEPENDENCY_ECOSYSTEM, d.getEcosystem());
                }
            }
            assertTrue(foundPyYAML, "Expected to find PyYAML");
            assertTrue(foundCryptography, "Expected to find cryptography");
        }
    }

    /**
     * Verifies parsing of PEP 440 pre-release/post/dev/local/epoch versions,
     * PEP 508 environment markers, and inline comments in requirements.txt.
     *
     * @param tempDir temporary test directory
     * @throws Exception thrown when analysis fails
     */
    @Test
    void testAnalyzePreReleaseMarkersAndInlineComments(@TempDir Path tempDir) throws Exception {
        final Path requirements = tempDir.resolve("requirements.txt");
        Files.writeString(requirements,
                "\uFEFFdjango==4.2rc1\n"
                + "   # indented comment\n"
                + "numpy==2.0.0a1\n"
                + "scipy==1.14.0b2\n"
                + "postpkg==1.0.post1\n"
                + "devpkg==0.9.dev0\n"
                + "torch==2.1.0+cu118\n"
                + "epochpkg==1!2.3.4\n"
                + "wildcardpkg==1.2.*\n"
                + "urllib3==1.26.5; python_version >= \"3.8\"\n"
                + "colorama==0.4.6 ; sys_platform == \"win32\" # windows only\n"
                + "requests==2.25.0 # pinned\n"
                + "flask==2.3.2#nospace\n"
                + "six ; python_version < \"3.12\"\n"
                + "pytz # unpinned comment\n",
                StandardCharsets.UTF_8);

        final Map<String, Dependency> byName = analyzeRequirements(requirements);
        assertEquals(14, byName.size());
        assertParsedDependency(byName, "django", "4.2rc1");
        assertParsedDependency(byName, "numpy", "2.0.0a1");
        assertParsedDependency(byName, "scipy", "1.14.0b2");
        assertParsedDependency(byName, "postpkg", "1.0.post1");
        assertParsedDependency(byName, "devpkg", "0.9.dev0");
        assertParsedDependency(byName, "torch", "2.1.0+cu118");
        assertParsedDependency(byName, "epochpkg", "1!2.3.4");
        assertParsedDependency(byName, "wildcardpkg", "1.2.*");
        assertParsedDependency(byName, "urllib3", "1.26.5");
        assertParsedDependency(byName, "colorama", "0.4.6");
        assertParsedDependency(byName, "requests", "2.25.0");
        assertParsedDependency(byName, "flask", "2.3.2");
        assertParsedDependency(byName, "six", null);
        assertParsedDependency(byName, "pytz", null);
        assertPurlIdentifier(byName, "django", "pkg:pypi/django@4.2rc1");
        assertPurlIdentifier(byName, "urllib3", "pkg:pypi/urllib3@1.26.5");
        assertPurlIdentifier(byName, "requests", "pkg:pypi/requests@2.25.0");
        assertPurlIdentifier(byName, "six", "pkg:pypi/six");
    }

    /**
     * Verifies that PEP 440's optional leading v/V version prefix is accepted.
     *
     * @param tempDir temporary test directory
     * @throws Exception thrown when analysis fails
     */
    @Test
    void testAnalyzeLeadingVVersionPrefixes(@TempDir Path tempDir) throws Exception {
        final Path requirements = tempDir.resolve("requirements.txt");
        Files.writeString(requirements,
                "django==v4.2rc1\n"
                + "numpy==V2.0.0\n",
                StandardCharsets.UTF_8);

        final Map<String, Dependency> byName = analyzeRequirements(requirements);
        assertEquals(2, byName.size());
        assertParsedDependency(byName, "django", "v4.2rc1");
        assertParsedDependency(byName, "numpy", "V2.0.0");
    }

    /**
     * Verifies parsing of extras, whitespace, multiple specifiers, URL refs,
     * pip options, and backslash line continuations in requirements.txt.
     *
     * @param tempDir temporary test directory
     * @throws Exception thrown when analysis fails
     */
    @Test
    void testAnalyzeExtrasConstraintsContinuationsAndOptions(@TempDir Path tempDir) throws Exception {
        final Path requirements = tempDir.resolve("requirements.txt");
        Files.writeString(requirements,
                "-r base.txt\n"
                + "--index-url https://pypi.org/simple\n"
                + "requests[security,socks] == 2.28.2 \\\n"
                + "    ; python_version >= \"3.8\" \\\n"
                + "    --hash=sha256:abcdef0123456789\n"
                + "jinja2>=3.1.0,<4.0\n"
                + "markupsafe!=2.1.0,>=2.0.0\n"
                + "werkzeug (>=2.3.0, <3.0)\n"
                + "legacy===1.0-custom\n"
                + "upperonly<5.0\n"
                + "custompkg @ https://example.com/custompkg-1.0.0.whl#sha256=deadbeef\n",
                StandardCharsets.UTF_8);

        final Map<String, Dependency> byName = analyzeRequirements(requirements);
        assertEquals(7, byName.size());
        assertParsedDependency(byName, "requests", "2.28.2");
        assertParsedDependency(byName, "jinja2", "3.1.0");
        assertParsedDependency(byName, "markupsafe", "2.0.0");
        assertParsedDependency(byName, "werkzeug", "2.3.0");
        assertParsedDependency(byName, "legacy", "1.0-custom");
        assertParsedDependency(byName, "upperonly", null);
        assertParsedDependency(byName, "custompkg", null);
        assertPurlIdentifier(byName, "requests", "pkg:pypi/requests@2.28.2");
    }

    /**
     * Verifies that a backslash continuation does not insert whitespace within a version.
     *
     * @param tempDir temporary test directory
     * @throws Exception thrown when analysis fails
     */
    @Test
    void testAnalyzeVersionContinuedWithoutWhitespace(@TempDir Path tempDir) throws Exception {
        final Path requirements = tempDir.resolve("requirements.txt");
        Files.writeString(requirements,
                "requests==2.\\\n"
                + "25.0\n",
                StandardCharsets.UTF_8);

        final Map<String, Dependency> byName = analyzeRequirements(requirements);
        assertEquals(1, byName.size());
        assertParsedDependency(byName, "requests", "2.25.0");
    }

    /**
     * Verifies that a URL in an unspaced version comment is still treated as a comment.
     *
     * @param tempDir temporary test directory
     * @throws Exception thrown when analysis fails
     */
    @Test
    void testAnalyzeUrlInUnspacedVersionComment(@TempDir Path tempDir) throws Exception {
        final Path requirements = tempDir.resolve("requirements.txt");
        Files.writeString(requirements,
                "requests==2.25.0#https://example.com\n",
                StandardCharsets.UTF_8);

        final Map<String, Dependency> byName = analyzeRequirements(requirements);
        assertEquals(1, byName.size());
        assertParsedDependency(byName, "requests", "2.25.0");
    }

    private static void assertPurlIdentifier(Map<String, Dependency> byName, String expectedName,
            String expectedPurl) {
        final Dependency d = byName.get(expectedName);
        assertTrue(d.getSoftwareIdentifiers().stream()
                .anyMatch(id -> expectedPurl.equals(id.getValue())),
                "Expected PURL " + expectedPurl + " in " + d.getSoftwareIdentifiers());
    }

    private Map<String, Dependency> analyzeRequirements(Path requirements) throws Exception {
        final Map<String, Dependency> byName = new HashMap<>();
        try (Engine engine = new Engine(getSettings())) {
            final Dependency result = new Dependency(requirements.toFile());
            engine.addDependency(result);
            analyzer.analyze(result, engine);
            assertFalse(ArrayUtils.contains(engine.getDependencies(), result));
            for (Dependency d : engine.getDependencies()) {
                byName.put(d.getName(), d);
            }
        }
        return byName;
    }

    private static void assertParsedDependency(Map<String, Dependency> byName, String expectedName,
            String expectedVersion) {
        final Dependency d = byName.get(expectedName);
        assertTrue(d != null, "Expected dependency " + expectedName + " in " + byName.keySet());
        if (expectedVersion == null) {
            assertNull(d.getVersion(), "Expected null version for " + expectedName);
        } else {
            assertEquals(expectedVersion, d.getVersion(), "Unexpected version for " + expectedName);
            assertThat(d.getDisplayFileName(), equalTo(expectedName + ":" + expectedVersion));
        }
        assertEquals(PythonDistributionAnalyzer.DEPENDENCY_ECOSYSTEM, d.getEcosystem());
    }
}
