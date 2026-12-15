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
package org.owasp.dependencycheck.reporting;

import org.apache.velocity.exception.MathException;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.owasp.dependencycheck.BaseTest;
import org.owasp.dependencycheck.exception.ReportException;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

class ReportGeneratorTest extends BaseTest {

    @ParameterizedTest
    @ValueSource(strings = {"1 / $dependencies.size()", "$missing * 2"})
    void rejectsInvalidTemplateArithmetic(String expression, @TempDir Path tempDir) throws IOException {
        final Path template = tempDir.resolve("report.vsl");
        Files.writeString(template, "#set($result = " + expression + ")$result");
        final ReportGenerator generator = new ReportGenerator("Test", new ArrayList<>(), List.of(), null, getSettings(), null);

        final ReportException error = assertThrows(ReportException.class,
                () -> generator.write(tempDir.resolve("report.txt").toString(), template.toString()));
        assertInstanceOf(MathException.class, error.getCause());
    }
}
