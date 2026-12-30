/*
 * Copyright 2015 OWASP.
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

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.owasp.dependencycheck.BaseTest;
import org.owasp.dependencycheck.analyzer.exception.AnalysisException;
import org.owasp.dependencycheck.dependency.Dependency;
import org.owasp.dependencycheck.utils.FileUtils;
import org.owasp.dependencycheck.utils.Settings;

import java.io.File;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 *
 * @author jeremy long
 */
class ArchiveAnalyzerTest extends BaseTest {

    @BeforeEach
    @Override
    public void setUp() throws Exception {
        super.setUp();
        getSettings().setString(Settings.KEYS.ADDITIONAL_ZIP_EXTENSIONS, "z2, z3");
    }

    /**
     * Test of analyzeDependency method, of class ArchiveAnalyzer.
     */
    @Test
    void testZippableExtensions() {
        ArchiveAnalyzer instance = new ArchiveAnalyzer();
        instance.initialize(getSettings());
        assertTrue(instance.getFileFilter().accept(new File("c:/test.zip")));
        assertTrue(instance.getFileFilter().accept(new File("c:/test.z2")));
        assertTrue(instance.getFileFilter().accept(new File("c:/test.z3")));
        assertFalse(instance.getFileFilter().accept(new File("c:/test.z4")));
    }

    /**
     * Test of analyzeDependency method, of class ArchiveAnalyzer.
     */
    @Test
    void testRpmExtension() {
        ArchiveAnalyzer instance = new ArchiveAnalyzer();
        instance.initialize(getSettings());
        assertTrue(instance.getFileFilter().accept(new File("/srv/struts-1.2.9-162.35.1.uyuni.noarch.rpm")));
    }

    @Test
    void testGetNextTempDirectoryIncludesFailureCause() throws Exception {
        final ArchiveAnalyzer instance = new ArchiveAnalyzer();
        final Settings settings = new Settings();
        try {
            instance.setFilesMatched(true);
            instance.initialize(settings);
            instance.prepareFileTypeAnalyzer(null);
            final Path tempRoot = settings.getTempDirectory().toPath();
            final Path analyzerDir;
            try (Stream<Path> entries = Files.list(tempRoot)) {
                analyzerDir = entries.filter(Files::isDirectory).findFirst().orElseThrow();
            }
            FileUtils.delete(analyzerDir.toFile());
            Files.writeString(analyzerDir, "blocker");
            final Dependency dep = new Dependency(BaseTest.getResourceAsFile(this, "test.zip"));
            final AnalysisException ex = assertThrows(AnalysisException.class, () -> instance.analyze(dep, null));
            assertInstanceOf(FileAlreadyExistsException.class, ex.getCause());
            assertTrue(ex.getMessage().contains("FileAlreadyExistsException"), ex.getMessage());
        } finally {
            instance.close();
            settings.cleanup(true);
        }
    }

}
