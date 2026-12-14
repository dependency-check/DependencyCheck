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
package org.owasp.dependencycheck.analyzer;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.owasp.dependencycheck.BaseTest;
import org.owasp.dependencycheck.Engine;
import org.owasp.dependencycheck.analyzer.exception.AnalysisException;
import org.owasp.dependencycheck.dependency.Dependency;
import org.owasp.dependencycheck.utils.Settings;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

/**
 * Checks how {@link RubyBundleAuditAnalyzer} handles the output of
 * `bundle-audit check`, using a fake bundle-audit script rather than a real
 * installation.
 */
@DisabledOnOs(value = OS.WINDOWS, disabledReason = "uses a POSIX shell script as a fake bundle-audit")
class RubyBundleAuditAnalyzerTest extends BaseTest {

    private static final String EMPTY_REPORT = "{\"version\":\"0.9.3\",\"created_at\":\"2026-11-14 12:42:33 +0000\",\"results\":[]}";

    @TempDir
    private Path tempDir;

    private RubyBundleAuditAnalyzer analyzer;
    private Dependency gemfileLock;

    @BeforeEach
    void setUpAnalyzer() throws IOException {
        final Path project = Files.createDirectories(tempDir.resolve("project"));
        gemfileLock = new Dependency(Files.createFile(project.resolve("Gemfile.lock")).toFile());
        analyzer = new RubyBundleAuditAnalyzer();
        analyzer.initialize(getSettings());
    }

    @AfterEach
    void tearDownAnalyzer() throws Exception {
        analyzer.close();
    }

    @Test
    void testRunsCheckQuietlySoDatabaseDownloadMessagesDoNotCorruptTheReport() throws Exception {
        final Path args = tempDir.resolve("args");
        fakeBundleAudit("echo \"$@\" > '" + args + "'\nprintf '%s' '" + EMPTY_REPORT + "'\nexit 0");

        analyzer.analyzeDependency(gemfileLock, mock(Engine.class));

        assertEquals("check --quiet --format json", Files.readString(args, StandardCharsets.UTF_8).trim());
    }

    @Test
    void testStderrIsToleratedWhenReportIsValid() throws Exception {
        fakeBundleAudit("echo 'warning: something noisy' >&2\nprintf '%s' '" + EMPTY_REPORT + "'\nexit 1");

        assertDoesNotThrow(() -> analyzer.analyzeDependency(gemfileLock, mock(Engine.class)));
    }

    @Test
    void testFailedDatabaseDownloadIsReportedAsNoOutput() throws Exception {
        // what `bundle-audit check --quiet` does when ruby-advisory-db is missing and cannot be cloned
        fakeBundleAudit("echo \"fatal: unable to access 'https://github.com/rubysec/ruby-advisory-db.git/'\" >&2\nexit 1");

        assertTrue(analyze().startsWith("bundle-audit produced no output"));
    }

    @Test
    void testOldBundleAuditIsReportedWithVersionRequirement() throws Exception {
        // what bundler-audit 0.7.x does, since it does not support `--format`; note that it exits 0
        fakeBundleAudit("echo 'ERROR: \"bundle-audit check\" was called with arguments [\"--format\", \"json\"]' >&2\nexit 0");

        final String message = analyze();

        assertTrue(message.startsWith("bundle-audit produced no output"), message);
        assertTrue(message.contains("requires bundler-audit 0.8.0 or later"), message);
    }

    @Test
    void testNonJsonOutputIsReported() throws Exception {
        fakeBundleAudit("echo 'Download ruby-advisory-db ...'\nexit 1");

        assertTrue(analyze().startsWith("bundle-audit output is not a valid JSON report"));
    }

    private String analyze() {
        return assertThrows(AnalysisException.class, () -> analyzer.analyzeDependency(gemfileLock, mock(Engine.class))).getMessage();
    }

    private void fakeBundleAudit(String body) throws IOException {
        final Path script = tempDir.resolve("bundle-audit");
        Files.writeString(script, "#!/bin/sh\n" + body + "\n", StandardCharsets.UTF_8);
        assertTrue(script.toFile().setExecutable(true));
        getSettings().setString(Settings.KEYS.ANALYZER_BUNDLE_AUDIT_PATH, script.toString());
    }
}
