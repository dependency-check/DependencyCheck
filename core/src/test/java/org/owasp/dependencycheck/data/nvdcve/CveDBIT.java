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
 * Copyright (c) 2013 Jeremy Long. All Rights Reserved.
 */
package org.owasp.dependencycheck.data.nvdcve;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.owasp.dependencycheck.BaseDBTestCase;
import org.owasp.dependencycheck.data.update.cpe.CpePlus;
import org.owasp.dependencycheck.dependency.Vulnerability;
import org.owasp.dependencycheck.dependency.VulnerableSoftware;
import org.owasp.dependencycheck.dependency.VulnerableSoftwareBuilder;
import us.springett.parsers.cpe.Cpe;
import us.springett.parsers.cpe.CpeBuilder;
import us.springett.parsers.cpe.values.LogicalValue;
import us.springett.parsers.cpe.values.Part;

import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 *
 * @author Jeremy Long
 */
class CveDBIT extends BaseDBTestCase {

    private CveDB instance = null;

    @BeforeEach
    @Override
    public void setUp() throws Exception {
        super.setUp();
        instance = new CveDB(getSettings());
        instance.open();
    }

    @AfterEach
    @Override
    public void tearDown() throws Exception {
        instance.close();
        super.tearDown();
    }


    /**
     * Test of getCPEs method, of class CveDB.
     */
    @Test
    void testGetCPEs() {
        String vendor = "apache";
        String product = "struts";
        Set<CpePlus> result = instance.getCPEs(vendor, product);
        assertTrue(result.size() > 5);
    }

    /**
     * Test of getVulnerability method, of class CveDB.
     */
    @Test
    void testgetVulnerability() {
        Vulnerability result = instance.getVulnerability("CVE-2014-0094");
        assertTrue(result.getDescription().startsWith("The ParametersInterceptor in Apache Struts"));
    }

    /**
     * Test of getVulnerabilities method, of class CveDB.
     */
    @Test
    void testGetVulnerabilities() throws Exception {

        CpeBuilder builder = new CpeBuilder();
        Cpe cpe = builder.part(Part.APPLICATION).vendor("apache").product("struts").version("2.1.2").build();
        List<Vulnerability> results;

        results = instance.getVulnerabilities(cpe);
        assertTrue(results.size() > 5);
        cpe = builder.part(Part.APPLICATION).vendor("apache").product("tomcat").version("6.0.1").build();
        results = instance.getVulnerabilities(cpe);
        assertTrue(results.size() > 1);

        boolean found = false;
        String expected = "CVE-2014-0075";
        for (Vulnerability v : results) {
            if (expected.equals(v.getName())) {
                found = true;
                break;
            }
        }
        assertTrue(found, "Expected " + expected + ", but was not identified");

        found = false;
        expected = "CVE-2014-0096";
        for (Vulnerability v : results) {
            if (expected.equals(v.getName())) {
                found = true;
                break;
            }
        }
        assertTrue(found, "Expected " + expected + ", but was not identified");

        cpe = builder.part(Part.APPLICATION).vendor("jenkins").product("mailer").version("1.13").build();
        results = instance.getVulnerabilities(cpe);
        assertFalse(results.isEmpty());

        found = false;
        expected = "CVE-2017-2651";
        for (Vulnerability v : results) {
            if (expected.equals(v.getName())) {
                found = true;
                break;
            }
        }
        assertTrue(found, "Expected " + expected + ", but was not identified");

        cpe = builder.part(Part.APPLICATION).vendor("fasterxml").product("jackson-databind").version("2.8.1").build();
        results = instance.getVulnerabilities(cpe);
        assertFalse(results.isEmpty());

        found = false;
        expected = "CVE-2017-15095";
        for (Vulnerability v : results) {
            if (expected.equals(v.getName())) {
                found = true;
                break;
            }
        }
        assertTrue(found, "Expected " + expected + ", but was not identified");
    }

    /**
     * Test of getMatchingSoftware method, of class CveDB.
     */
    @Test
    void testGetMatchingSoftware() throws Exception {

        VulnerableSoftwareBuilder vsBuilder = new VulnerableSoftwareBuilder();
        Set<VulnerableSoftware> software = new HashSet<>();
        software.add(vsBuilder.part(Part.APPLICATION).vendor("openssl").product("openssl").version("1.0.1e").build());

        CpeBuilder cpeBuilder = new CpeBuilder();
        Cpe identified = cpeBuilder.part(Part.APPLICATION).vendor("openssl").product("openssl").version("1.0.1o").build();
        VulnerableSoftware results = instance.getMatchingSoftware(identified, software);
        assertNull(results);
        software.add(vsBuilder.part(Part.APPLICATION).vendor("openssl").product("openssl").version("1.0.1p").build());
        results = instance.getMatchingSoftware(identified, software);
        assertNull(results);

        software.add(vsBuilder.part(Part.APPLICATION).vendor("openssl").product("openssl").version("1.0.1p")
                .versionStartIncluding("1.0.0").versionEndExcluding("1.0.1p").build());
        results = instance.getMatchingSoftware(identified, software);
        assertNotNull(results);
        assertEquals("cpe:/a:openssl:openssl:1.0.1p", results.toCpe22Uri());

        software.clear();

        software.add(vsBuilder.part(Part.APPLICATION).vendor("springsource").product("spring_framework").version("3.2.5").build());
        software.add(vsBuilder.part(Part.APPLICATION).vendor("springsource").product("spring_framework").version("3.2.6").build());
        software.add(vsBuilder.part(Part.APPLICATION).vendor("springsource").product("spring_framework").version("3.2.7")
                .versionStartIncluding("3.0.0").versionEndIncluding("3.2.7").build());

        software.add(vsBuilder.part(Part.APPLICATION).vendor("springsource").product("spring_framework").version("4.0.1")
                .versionStartIncluding("4.0.0").versionEndIncluding("4.0.1").build());
        software.add(vsBuilder.part(Part.APPLICATION).vendor("springsource").product("spring_framework").version("4.0.0").update("m1").build());
        software.add(vsBuilder.part(Part.APPLICATION).vendor("springsource").product("spring_framework").version("4.0.0").update("m2").build());
        software.add(vsBuilder.part(Part.APPLICATION).vendor("springsource").product("spring_framework").version("4.0.0").update("rc1").build());

        identified = cpeBuilder.part(Part.APPLICATION).vendor("springsource").product("spring_framework").version("3.2.2").build();
        results = instance.getMatchingSoftware(identified, software);
        assertEquals("cpe:/a:springsource:spring_framework:3.2.7", results.toCpe22Uri());

        identified = cpeBuilder.part(Part.APPLICATION).vendor("springsource").product("spring_framework").version("3.2.12").build();
        results = instance.getMatchingSoftware(identified, software);
        assertNull(results);

        identified = cpeBuilder.part(Part.APPLICATION).vendor("springsource").product("spring_framework").version("4.0.0").build();
        results = instance.getMatchingSoftware(identified, software);
        assertEquals("cpe:/a:springsource:spring_framework:4.0.1", results.toCpe22Uri());

        identified = cpeBuilder.part(Part.APPLICATION).vendor("springsource").product("spring_framework").version("4.1.0").build();
        results = instance.getMatchingSoftware(identified, software);
        assertNull(results);

        software.clear();

        software.add(vsBuilder.part(Part.APPLICATION).vendor("springsource").product("spring_framework").version(LogicalValue.NA).build());
        identified = cpeBuilder.part(Part.APPLICATION).vendor("springsource").product("spring_framework").version("1.6.3").build();
        results = instance.getMatchingSoftware(identified, software);
        assertNull(results);

        software.clear();
        software.add(vsBuilder.part(Part.APPLICATION).vendor("eclipse").product("jetty").update("20170531").versionEndIncluding("9.5.6").build());
        identified = cpeBuilder.part(Part.APPLICATION).vendor("eclipse").product("jetty").version("9.0.0").update("20170532").build();
        results = instance.getMatchingSoftware(identified, software);
        assertNull(results);
        identified = cpeBuilder.part(Part.APPLICATION).vendor("eclipse").product("jetty").version("9.0.0").update("20170531").build();
        results = instance.getMatchingSoftware(identified, software);
        assertEquals("cpe:/a:eclipse:jetty::20170531", results.toCpe22Uri());

        software.clear();
        software.add(vsBuilder.part(Part.APPLICATION).vendor("jenkins").product("mailer").versionEndExcluding("1.20").targetSw("jenkins").build());
        identified = cpeBuilder.part(Part.APPLICATION).vendor("jenkins").product("mailer").version("1.13").build();
        results = instance.getMatchingSoftware(identified, software);
        assertEquals("cpe:/a:jenkins:mailer:::~~~jenkins~~", results.toCpe22Uri());
    }

    /**
     * Entries of one CVE (version:update, or start..end:update with &lt; for an
     * excluded end, and ! if not vulnerable), the version of the dependency, and
     * if an entry matches when this is known to be a final version.
     */
    @ParameterizedTest
    @CsvSource({
            // the NVD names only pre-releases, and no later version
            "11.0.0:milestone16, 11.0.0, false",
            "1.4.0:rc, 1.4.0, false",
            "1.3.0:alpha1 1.3.0:alpha10, 1.3.0, false",
            "1.8:beta1 1.8.0:beta2, 1.8, false",
            "11.0.0:milestone16 10.1.5:*, 11.0.0, false",
            "11.0.0:milestone16 10.1.0..10.1.13:*, 11.0.0, false",
            "11.0.0:milestone16 10.1.0..<11.0.0:*, 11.0.0, false",
            "11.0.0:milestone16 -:*, 11.0.0, false",
            // the final or the later version is named, but not vulnerable
            "5.0.0:rc4 !5.0.0:*, 5.0.0, false",
            "5.0.0:rc4 !5.0.1:*, 5.0.0, false",
            "5.0.0:rc4 !5.0.1..5.0.3:*, 5.0.0, false",
            // the NVD also names a later version: the final version is in between
            "10.1.0:milestone20 10.1.1..10.1.34:*, 10.1.0, true",
            "10.1.0:milestone20 10.1.1..<10.1.35:*, 10.1.0, true",
            "10.1.0:milestone20 10.1.1..:*, 10.1.0, true",
            "2.10:rc1 2.10:rc2 2.11:*, 2.10, true",
            "10.0.0:beta2 11.0.0:beta1, 10.0.0, true",
            "8.0:rc 8.0.0..8.0.2:*, 8.0, true",
            // the NVD also names the final version, alone or in a range
            "11.0.0:milestone16 11.0.0:*, 11.0.0, true",
            "11.0.0:milestone16 11.0.0:-, 11.0.0, true",
            "11.0.0:milestone16 ..11.0.2:*, 11.0.0, true",
            "..3.11:beta3, 3.9, true",
            // the same version, written in another way
            "1.9.0:rc1 1.9:*, 1.9.0, true",
            "1.9.0:rc1 ..1.9:*, 1.9.0, true",
            "1.8:beta1 1.8.0:*, 1.8, true",
            // not a pre-release
            "1.5.0:final, 1.5.0, true",
            "2.12.0:sp1, 2.12.0, true"
    })
    void testGetMatchingSoftwareForFinalVersion(String entries, String version, boolean expected) throws Exception {
        final Set<VulnerableSoftware> software = new HashSet<>();
        for (String entry : entries.split(" ")) {
            final String[] parts = entry.split(":");
            final boolean vulnerable = !parts[0].startsWith("!");
            final String[] range = (vulnerable ? parts[0] : parts[0].substring(1)).split("\\.\\.", -1);
            final VulnerableSoftwareBuilder builder = new VulnerableSoftwareBuilder();
            builder.part(Part.APPLICATION).vendor("vendor").product("product").update(parts[1]).vulnerable(vulnerable);
            if (range.length == 1) {
                builder.version(range[0]);
            } else {
                final boolean endExcluded = range[1].startsWith("<");
                builder.versionStartIncluding(range[0])
                        .versionEndIncluding(endExcluded ? "" : range[1])
                        .versionEndExcluding(endExcluded ? range[1].substring(1) : "");
            }
            software.add(builder.build());
        }
        final CpeBuilder builder = new CpeBuilder();
        final Cpe cpe = builder.part(Part.APPLICATION).vendor("vendor").product("product").version(version).build();
        assertEquals(expected, instance.getMatchingSoftware(cpe, software, true) != null);
        // not known to be a final version: the pre-release entry matches
        assertNotNull(instance.getMatchingSoftware(cpe, software));
    }

    @Test
    void testGetMatchingSoftwareForPreRelease() throws Exception {
        final Set<VulnerableSoftware> software = Set.of(new VulnerableSoftwareBuilder().part(Part.APPLICATION)
                .vendor("vendor").product("product").version("11.0.0").update("milestone16").vulnerable(true).build());
        final CpeBuilder builder = new CpeBuilder();
        builder.part(Part.APPLICATION).vendor("vendor").product("product").version("11.0.0");
        assertNotNull(instance.getMatchingSoftware(builder.update("milestone16").build(), software));
    }

    /**
     * The result for a final version must not come from the cache of the same CPE.
     */
    @Test
    void testGetVulnerabilitiesForFinalVersion() throws Exception {
        final CpeBuilder builder = new CpeBuilder();
        final Cpe cpe = builder.part(Part.APPLICATION).vendor("apache").product("tomcat").version("9.0.0").build();
        // CVE-2016-8747 names only milestones of 9.0.0 and no later version,
        // CVE-2018-8034 names milestones of 9.0.0 and 9.0.1 to 9.0.9
        assertTrue(names(instance.getVulnerabilities(cpe)).containsAll(Set.of("CVE-2016-8747", "CVE-2018-8034")));
        final Set<String> forFinalVersion = names(instance.getVulnerabilities(cpe, true));
        assertFalse(forFinalVersion.contains("CVE-2016-8747"));
        assertTrue(forFinalVersion.contains("CVE-2018-8034"));
        assertTrue(names(instance.getVulnerabilities(cpe)).contains("CVE-2016-8747"));
    }

    private static Set<String> names(List<Vulnerability> vulnerabilities) {
        return vulnerabilities.stream().map(Vulnerability::getName).collect(Collectors.toSet());
    }
}
