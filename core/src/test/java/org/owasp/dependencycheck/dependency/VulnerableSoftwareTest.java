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
package org.owasp.dependencycheck.dependency;

import org.junit.jupiter.api.Test;
import org.owasp.dependencycheck.BaseTest;
import us.springett.parsers.cpe.exceptions.CpeValidationException;
import us.springett.parsers.cpe.values.LogicalValue;
import us.springett.parsers.cpe.values.Part;

import java.net.URLDecoder;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 *
 * @author Jeremy Long
 */
class VulnerableSoftwareTest extends BaseTest {

    /**
     * Test of equals method, of class VulnerableSoftware.
     *
     * @throws CpeValidationException
     */
    @Test
    void testEquals() throws CpeValidationException {
        VulnerableSoftwareBuilder builder = new VulnerableSoftwareBuilder();
        VulnerableSoftware obj = null;
        VulnerableSoftware instance = builder.part(Part.APPLICATION).vendor("mortbay").product("jetty").version("6.1").build();
        assertNotEquals(obj, instance);

        obj = builder.part(Part.APPLICATION).vendor("mortbay").product("jetty").version("6.1.0").build();
        instance = builder.part(Part.APPLICATION).vendor("mortbay").product("jetty").version("6.1").build();
        assertNotEquals(instance, obj);

        obj = builder.part(Part.APPLICATION).vendor("mortbay").product("jetty").version("6.1.0").build();
        instance = builder.part(Part.APPLICATION).vendor("mortbay").product("jetty").version("6.1.0").build();
        assertEquals(instance, obj);
    }

    /**
     * Test of compareTo method, of class VulnerableSoftware.
     *
     * @throws CpeValidationException
     */
    @Test
    void testCompareTo() throws CpeValidationException {
        VulnerableSoftwareBuilder builder = new VulnerableSoftwareBuilder();
        VulnerableSoftware obj = builder.part(Part.APPLICATION).vendor("mortbay").product("jetty").version("6.1.0").build();
        VulnerableSoftware instance = builder.part(Part.APPLICATION).vendor("mortbay").product("jetty").version("6.1").build();
        int result = instance.compareTo(obj);
        assertTrue(result < 0);

        obj = builder.part(Part.APPLICATION).vendor("yahoo").product("toolbar").version("3.1.0.20130813024103").build();
        instance = builder.part(Part.APPLICATION).vendor("yahoo").product("toolbar").version("3.1.0.20130813024104").build();
        result = instance.compareTo(obj);
        assertTrue(result > 0);
    }

    @Test
    void testCompareVersionRange() throws CpeValidationException {
        VulnerableSoftwareBuilder builder = new VulnerableSoftwareBuilder();
        VulnerableSoftware instance = builder.version("2.0.0").build();
        assertTrue(instance.compareVersionRange("2.0.0"));
        assertFalse(instance.compareVersionRange("2.0.1"));

        instance = builder.version(LogicalValue.ANY).build();
        assertTrue(instance.compareVersionRange("2.0.1"));

        instance = builder.version(LogicalValue.NA).build();
        assertFalse(instance.compareVersionRange("2.0.1"));

        instance = builder.version(LogicalValue.ANY).versionEndIncluding("2.0.1").build();
        assertTrue(instance.compareVersionRange("2.0.1"));
        assertFalse(instance.compareVersionRange("2.0.2"));

        instance = builder.version(LogicalValue.ANY).versionEndExcluding("2.0.2").build();
        assertTrue(instance.compareVersionRange("2.0.1"));
        assertFalse(instance.compareVersionRange("2.0.2"));

        instance = builder.version(LogicalValue.ANY).versionStartIncluding("1.0.1").build();
        assertTrue(instance.compareVersionRange("1.0.1"));
        assertFalse(instance.compareVersionRange("1.0.0"));

        instance = builder.version(LogicalValue.ANY).versionStartExcluding("1.0.0").build();
        assertTrue(instance.compareVersionRange("1.0.1"));
        assertFalse(instance.compareVersionRange("1.0.0"));
    }

    @Test
    void testCompareUpdateAttributes() {

        assertTrue(VulnerableSoftware.compareUpdateAttributes("update1", "u1"));
        assertTrue(VulnerableSoftware.compareUpdateAttributes("u1", "update1"));
        assertTrue(VulnerableSoftware.compareUpdateAttributes("u1", "update-1"));
        assertTrue(VulnerableSoftware.compareUpdateAttributes("a1", "alpha1"));
        assertTrue(VulnerableSoftware.compareUpdateAttributes("alpha-1", "alpha1"));
        assertTrue(VulnerableSoftware.compareUpdateAttributes("b-1", "beta1"));
        assertFalse(VulnerableSoftware.compareUpdateAttributes("a1", "beta1"));
        assertTrue(VulnerableSoftware.compareUpdateAttributes("milestone24", "m24"));
        assertTrue(VulnerableSoftware.compareUpdateAttributes("m24", "milestone24"));
        assertTrue(VulnerableSoftware.compareUpdateAttributes("milestone24", "m-24"));
        assertTrue(VulnerableSoftware.compareUpdateAttributes("m-24", "milestone24"));
        assertTrue(VulnerableSoftware.compareUpdateAttributes("milestone-24", "m24"));
        assertTrue(VulnerableSoftware.compareUpdateAttributes("m24", "milestone_24"));
        assertFalse(VulnerableSoftware.compareUpdateAttributes("milestone24", "m2"));
        assertFalse(VulnerableSoftware.compareUpdateAttributes("m2", "milestone24"));
        assertFalse(VulnerableSoftware.compareUpdateAttributes("milestone2", "m24"));
        assertFalse(VulnerableSoftware.compareUpdateAttributes("m1", "beta1"));
        assertFalse(VulnerableSoftware.compareUpdateAttributes("beta1", "m1"));

    }

    /**
     * Test that a milestone version such as 11.0.0-M24 matches the update
     * attribute used by the NVD.
     *
     * @throws CpeValidationException
     */
    @Test
    void testMatchesMilestoneUpdate() throws CpeValidationException {
        VulnerableSoftwareBuilder builder = new VulnerableSoftwareBuilder();
        VulnerableSoftware vulnerable = builder.part(Part.APPLICATION).vendor("apache").product("tomcat").version("11.0.0")
                .update("milestone24").build();
        VulnerableSoftware identified = builder.part(Part.APPLICATION).vendor("apache").product("tomcat").version("11.0.0")
                .update("m24").build();
        assertTrue(vulnerable.matches(identified));

        identified = builder.part(Part.APPLICATION).vendor("apache").product("tomcat").version("11.0.0")
                .update("m2").build();
        assertFalse(vulnerable.matches(identified));

        identified = builder.part(Part.APPLICATION).vendor("apache").product("tomcat").version("10.1.0")
                .update("m24").build();
        assertFalse(vulnerable.matches(identified));
    }

    @Test
    void testToNvdSearchUrl() throws Exception {
        String encodedURL = new VulnerableSoftwareBuilder().part(Part.APPLICATION).vendor("apache").version("1.2.3").build().toNvdSearchUrl();
        assertEquals("https://nvd.nist.gov/vuln/search?sortOrder=3&sortDirection=2&cpeFilterMode=applicability&resultType=records&cpeName=cpe%3A2.3%3Aa%3Aapache%3A%2A%3A1.2.3%3A%2A%3A%2A%3A%2A%3A%2A%3A%2A%3A%2A%3A%2A", encodedURL);
        assertEquals("https://nvd.nist.gov/vuln/search?sortOrder=3&sortDirection=2&cpeFilterMode=applicability&resultType=records&cpeName=cpe:2.3:a:apache:*:1.2.3:*:*:*:*:*:*:*", URLDecoder.decode(encodedURL, UTF_8));
    }


    @Test
    void testCompareVersionRangeTrailingZero() throws CpeValidationException {
        VulnerableSoftwareBuilder builder = new VulnerableSoftwareBuilder();
        VulnerableSoftware strutsRange = builder.version(LogicalValue.ANY)
                .versionStartIncluding("2.5.0").versionEndIncluding("2.5.33").build();
        assertTrue(strutsRange.compareVersionRange("2.5.0"));
        assertTrue(strutsRange.compareVersionRange("2.5"));
    }

    @Test
    void testCompareVersionRangeEndExcludingTrailingZero() throws CpeValidationException {
        VulnerableSoftwareBuilder builder = new VulnerableSoftwareBuilder();
        VulnerableSoftware fixedAt200 = builder.version(LogicalValue.ANY)
                .versionEndExcluding("2.0.0").build();
        assertFalse(fixedAt200.compareVersionRange("2.0.0"));
        assertFalse(fixedAt200.compareVersionRange("2.0"));
    }
}
