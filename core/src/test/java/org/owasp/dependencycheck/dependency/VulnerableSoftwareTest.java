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
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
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
     * Version, update and end (including) of an NVD entry.
     */
    @ParameterizedTest
    @CsvSource({
            "11.0.0, milestone16, , true",
            "4.0.0, m1, , true",
            "1.3.0, alpha10, , true",
            "2.0.0, beta, , true",
            "3.0.0, beta_1, , true",
            "1.4.0, rc, , true",
            "1.4.0, RC1, , true",
            "1.0.0, rc.1.1, , true",
            "3.5.2, cr1, , true",
            "3.0.0, candidate_release1, , true",
            "2.10.0, prerelease1, , true",
            "2.0.5, pre2, , true",
            "2.0.0, preview2, , true",
            "1.5.0, dev3, , true",
            // a range can contain final versions
            "*, beta3, 3.11, false",
            "*, rc1, , false",
            // not a pre-release, or not clear
            "11.0.0, *, , false",
            "11.0.0, -, , false",
            "1.5.0, final, , false",
            "2.0.0, ga, , false",
            "2.12.0, sp1, , false",
            "1.8.0, update_202, , false",
            "1.8.0, u202, , false",
            "9.6, p1, , false",
            "4.2.8, p1-rc1, , false",
            "10.0, patch1, , false",
            "9.4.0, 20180619, , false",
            "3.4, b676, , false",
            "2.05, a, , false"
    })
    void testIsExactPreRelease(String version, String update, String endIncluding, boolean expected) throws Exception {
        final VulnerableSoftware entry = new VulnerableSoftwareBuilder().part(Part.APPLICATION).vendor("vendor").product("product")
                .version(version).update(update).versionEndIncluding(endIncluding).vulnerable(true).build();
        assertEquals(expected, entry.isExactPreRelease());
    }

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

    }

    @Test
    void testToNvdSearchUrl() throws Exception {
        String encodedURL = new VulnerableSoftwareBuilder().part(Part.APPLICATION).vendor("apache").version("1.2.3").build().toNvdSearchUrl();
        assertEquals("https://nvd.nist.gov/vuln/search?sortOrder=3&sortDirection=2&cpeFilterMode=applicability&resultType=records&cpeName=cpe%3A2.3%3Aa%3Aapache%3A%2A%3A1.2.3%3A%2A%3A%2A%3A%2A%3A%2A%3A%2A%3A%2A%3A%2A", encodedURL);
        assertEquals("https://nvd.nist.gov/vuln/search?sortOrder=3&sortDirection=2&cpeFilterMode=applicability&resultType=records&cpeName=cpe:2.3:a:apache:*:1.2.3:*:*:*:*:*:*:*", URLDecoder.decode(encodedURL, UTF_8));
    }

}
