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
 * Copyright (c) 2012 Jeremy Long. All Rights Reserved.
 */
package org.owasp.dependencycheck.utils;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.io.IOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.owasp.dependencycheck.utils.FileUtils.existsWithContent;

/**
 *
 * @author Jeremy Long
 */
class FileUtilsTest extends BaseTest {

    @TempDir
    Path tempDir;

    /**
     * Test of getFileExtension method, of class FileUtils.
     */
    @Test
    void testGetFileExtension() {
        String[] fileName = {"something-0.9.5.jar", "lib2-1.1.js", "dir.tmp/noext"};
        String[] expResult = {"jar", "js", null};

        for (int i = 0; i < fileName.length; i++) {
            String result = FileUtils.getFileExtension(fileName[i]);
            assertEquals(expResult[i], result, "Failed extraction on \"" + fileName[i] + "\".");
        }
    }

    /**
     * Test of delete method, of class FileUtils.
     */
    @Test
    void testDelete() throws Exception {
        File file = File.createTempFile("tmp", "deleteme", getSettings().getTempDirectory());

        assertTrue(file.exists(), "Unable to create a temporary file.");

        boolean status = FileUtils.delete(file);
        assertTrue(status, "delete returned a failed status");
        assertFalse(file.exists(), "Temporary file exists after attempting deletion");
    }

    /**
     * Test of delete method with a non-empty directory, of class FileUtils.
     */
    @Test
    void testDeleteWithSubDirectories() throws Exception {
        File dir = new File(getSettings().getTempDirectory(), "delete-me");
        dir.mkdirs();
        File file = File.createTempFile("tmp", "deleteme", dir);
        assertTrue(file.exists(), "Unable to create a temporary file " + file.getAbsolutePath());

        // delete the file
        boolean status = FileUtils.delete(dir);
        assertTrue(status, "delete returned a failed status");
        assertFalse(file.exists(), "Temporary file exists after attempting deletion");
    }

    @Test
    void testExistsWithContent() throws IOException {
        assertFalse(existsWithContent(new File("doesnt-exist")));
        assertFalse(existsWithContent(new File(".")), "directory shouldn't be considered as existing with content");

        Path tempFile = Files.createTempFile(tempDir, "", "");
        assertFalse(existsWithContent(tempFile.toFile()), "empty file shouldn't be considered as existing with content");
        Files.writeString(tempFile, " ");
        assertFalse(existsWithContent(tempFile.toFile()), "1 byte file shouldn't be considered as existing with content");
        Files.writeString(tempFile, "  ");
        assertTrue(existsWithContent(tempFile.toFile()));
    }

    @Test
    void testCreateTempDirectory() throws IOException {
        final File nestedBase = tempDir.resolve("nested/parent").toFile();
        final File created = FileUtils.createTempDirectory(nestedBase);
        assertTrue(created.isDirectory());
        assertTrue(created.getName().startsWith("dctemp"));
        assertEquals(nestedBase.getCanonicalPath(), created.getParentFile().getCanonicalPath());
    }

    @Test
    void testCreateTempDirectoryIncludesFailureCause() throws IOException {
        final Path notADir = Files.createFile(tempDir.resolve("not-a-dir"));
        final IOException ex = assertThrows(IOException.class, () -> FileUtils.createTempDirectory(notADir.toFile()));
        assertInstanceOf(FileAlreadyExistsException.class, ex.getCause());
        assertTrue(ex.getMessage().contains("FileAlreadyExistsException"), ex.getMessage());
    }
}
