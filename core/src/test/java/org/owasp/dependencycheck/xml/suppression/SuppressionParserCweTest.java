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
 * Copyright (c) 2026 Jeremy Long. All Rights Reserved.
 */
package org.owasp.dependencycheck.xml.suppression;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.owasp.dependencycheck.dependency.Dependency;
import org.owasp.dependencycheck.dependency.Vulnerability;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A suppression rule that names a CWE suppresses that CWE and no other. CWE numbers are not
 * prefix-free (79 / 798, 20 / 200, 78 / 787), so a rule written for one weakness must not hide a
 * different one.
 */
class SuppressionParserCweTest {

    private static SuppressionRule ruleForCwe(String cwe) throws Exception {
        final String xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                + "<suppressions xmlns=\"https://jeremylong.github.io/DependencyCheck/dependency-suppression.1.4.xsd\">\n"
                + "  <suppress>\n"
                + "    <cwe>" + cwe + "</cwe>\n"
                + "  </suppress>\n"
                + "</suppressions>\n";
        final List<SuppressionRule> rules = new SuppressionParser().parseSuppressionRules(
                new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
        assertEquals(1, rules.size());
        return rules.get(0);
    }

    private static Dependency dependencyWith(String cve, String cwe) {
        final Dependency dependency = new Dependency(true);
        final Vulnerability vulnerability = new Vulnerability(cve);
        vulnerability.addCwe(cwe);
        dependency.addVulnerability(vulnerability);
        return dependency;
    }

    @Test
    void theNamedCweIsSuppressed() throws Exception {
        final Dependency dependency = dependencyWith("CVE-2026-0001", "CWE-79");
        ruleForCwe("79").process(dependency);
        assertTrue(dependency.getVulnerabilities().isEmpty());
        assertEquals(1, dependency.getSuppressedVulnerabilities().size());
    }

    @ParameterizedTest
    @CsvSource({"79, CWE-798", "20, CWE-200", "78, CWE-787"})
    void aDifferentCweThatStartsWithTheNamedOneIsNotSuppressed(String cwe, String otherCwe) throws Exception {
        final Dependency dependency = dependencyWith("CVE-2026-0002", otherCwe);
        ruleForCwe(cwe).process(dependency);
        assertEquals(1, dependency.getVulnerabilities().size());
        assertTrue(dependency.getSuppressedVulnerabilities().isEmpty());
    }
}
