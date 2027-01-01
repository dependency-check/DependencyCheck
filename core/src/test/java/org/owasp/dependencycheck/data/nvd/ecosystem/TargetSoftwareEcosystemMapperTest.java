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
 * Copyright (c) 2026 OWASP Foundation. All Rights Reserved.
 */
package org.owasp.dependencycheck.data.nvd.ecosystem;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TargetSoftwareEcosystemMapperTest {

    @ParameterizedTest
    @CsvSource({
            "asp.net, dotnet",
            "c#, dotnet",
            ".net, dotnet",
            ".net_framework, dotnet",
            "dotnetnuke, dotnet",
            "dnn, dotnet",
            "nuget, dotnet",
            "android, java",
            "java, java",
            "JAVA, java",
            "maven, java",
            "spring, java",
            "c++, native",
            "c/c++, native",
            "borland_c++, native",
            "visual_c++, native",
            "gnu_c++, native",
            "coldfusion, coldfusion",
            "dart, dart",
            "elixir, exlixir",
            "go, golang",
            "golang, golang",
            "ios, ios",
            "iphone, ios",
            "ipad, ios",
            "iphone_os, ios",
            "ipados, ios",
            "ipad_os, ios",
            "swift, ios",
            "jquery, js",
            "javascript, nodejs",
            "node.js, nodejs",
            "nodejs, nodejs",
            "node_js, nodejs",
            "node-js, nodejs",
            "npm, nodejs",
            "fastify, nodejs",
            "perl, perl",
            "php, php",
            "wordpress, php",
            "drupal, php",
            "joomla!, php",
            "joomla, php",
            "typo3, php",
            "prestashop, php",
            "laravel, php",
            "symfony, php",
            "python, python",
            "pypi, python",
            "django, python",
            "flask, python",
            "ruby, ruby",
            "rails, ruby",
            "ruby_on_rails, ruby",
            "rust, rust"
    })
    void testMapToEcosystem(String targetSw, String expectedEcosystem) {
        assertEquals(expectedEcosystem, TargetSoftwareEcosystemMapper.mapToEcosystem(targetSw));
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"*", "-", "   ", "windows", "macos", "linux", "unix", "chrome", "kubernetes", "postgresql"})
    void testUnmappedValuesReturnNull(String targetSw) {
        assertNull(TargetSoftwareEcosystemMapper.mapToEcosystem(targetSw));
        assertTrue(TargetSoftwareEcosystemMapper.matchesEcosystem(Ecosystem.JAVA, targetSw));
        assertTrue(TargetSoftwareEcosystemMapper.matchesEcosystem(Ecosystem.NODEJS, targetSw));
    }

    @ParameterizedTest
    @CsvSource({
            "java, java, true",
            "java, Java, true",
            "java, maven, true",
            "java, python, false",
            "java, go, false",
            "java, rust, false",
            "java, javascript, false",
            "golang, go, true",
            "golang, rust, false",
            "rust, rust, true",
            "rust, go, false",
            "python, pypi, true",
            "python, ruby, false",
            "python, php, false",
            "ios, swift, true",
            "ios, c++, true",
            "ios, go, false",
            "js, jquery, true",
            "js, node.js, true",
            "js, javascript, true",
            "js, python, false",
            "nodejs, node.js, true",
            "nodejs, javascript, true",
            "nodejs, fastify, true",
            "nodejs, jquery, false",
            ", python, true"
    })
    void testMatchesEcosystem(String dependencyEcosystem, String targetSw, boolean expected) {
        assertEquals(expected, TargetSoftwareEcosystemMapper.matchesEcosystem(dependencyEcosystem, targetSw));
    }
}
