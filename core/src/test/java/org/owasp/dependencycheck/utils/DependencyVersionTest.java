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
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.owasp.dependencycheck.BaseTest;

import java.util.Arrays;
import java.util.Iterator;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 *
 * @author Jeremy Long
 */
class DependencyVersionTest extends BaseTest {

    @ParameterizedTest
    @CsvSource({
        "1.3.0-alpha0, 1.3.0.alpha0",
        "1.3.0-alpha9, 1.3.0.alpha9",
        "1.3.0-alpha10, 1.3.0.alpha10",
        "1.3.0-alpha11, 1.3.0.alpha11",
        "1.3.0-ALPHA10, 1.3.0.alpha10",
        "1.3.0-alpha-10, 1.3.0.alpha-10",
        "1.3.0-alpha_10, 1.3.0.alpha_10",
        "1.3.0.beta2, 1.3.0.beta2",
        "1.3.0-BETA2, 1.3.0.beta2",
        "1.3.0-beta-2, 1.3.0.beta-2",
        "1.3.0-beta_2, 1.3.0.beta_2",
        "3-alpha10, 3.alpha10"
    })
    void testNumberedPrereleaseQualifiersArePreserved(String input, String expected) {
        assertEquals(Arrays.asList(expected.split("\\.")), new DependencyVersion(input).getVersionParts());
    }

    @ParameterizedTest
    @CsvSource({
        "1.3.0, 1.3.0",
        "1.3.0-alpha, 1.3.0.alpha",
        "1.3.0-beta, 1.3.0.beta",
        "1.3.0-RC1, 1.3.0.rc1",
        "1.3.0-M1, 1.3.0.m1",
        "1.3.0-dev4, 1.3.0.dev4",
        "1.3.0-SNAPSHOT, 1.3.0.snapshot",
        "1.3.0-RELEASE, 1.3.0.release",
        "1.2r1, 1.2.r1",
        "x6.0, x6.0",
        "8a, 8a",
        "1.0.1n, 1.0.1n"
    })
    void testOtherVersionTokensAreUnchanged(String input, String expected) {
        assertEquals(Arrays.asList(expected.split("\\.")), new DependencyVersion(input).getVersionParts());
    }

    /**
     * Test of zero-padded segment equality and comparison, of class DependencyVersion.
     */
    @Test
    void testZeroPaddedSegmentsEqualityAndComparison() {
        DependencyVersion v25 = new DependencyVersion("2.5");
        DependencyVersion v250 = new DependencyVersion("2.5.0");
        DependencyVersion v2500 = new DependencyVersion("2.5.00");

        assertEquals(0, v25.compareTo(v250));
        assertEquals(0, v250.compareTo(v2500));
        assertEquals(0, v25.compareTo(v2500));

        DependencyVersion snap = new DependencyVersion("1.3.0-SNAPSHOT");
        DependencyVersion release = new DependencyVersion("1.3.0");
        assertFalse(snap.equals(release));
    }

    /**
     * Test of parseVersion method, of class DependencyVersion.
     */
    @Test
    void testParseVersion() {
        String version = "1.2r1";
        DependencyVersion instance = new DependencyVersion();
        instance.parseVersion(version);
        List<String> parts = instance.getVersionParts();
        assertEquals(3, parts.size());
        assertEquals("1", parts.get(0));
        assertEquals("2", parts.get(1));
        assertEquals("r1", parts.get(2));

        version = "x6.0";
        instance.parseVersion("x6.0");
        parts = instance.getVersionParts();
        assertEquals(2, parts.size());
        assertEquals("x6", parts.get(0));
        assertEquals("0", parts.get(1));
        // TODO(code review): should this be here/do something?
        //assertEquals("0", parts.get(2));


        version = "1.2.3\nThis is a test message";
        instance = new DependencyVersion();
        instance.parseVersion(version);
        parts = instance.getVersionParts();
        assertEquals(3, parts.size());
        assertEquals("1", parts.get(0));
        assertEquals("2", parts.get(1));
        assertEquals("3", parts.get(2));
    }

    /**
     * Test of iterator method, of class DependencyVersion.
     */
    @Test
    void testIterator() {
        DependencyVersion instance = new DependencyVersion("1.2.3");
        Iterator<String> result = instance.iterator();
        assertTrue(result.hasNext());
        int count = 1;
        while (result.hasNext()) {
            String v = result.next();
            assertEquals(String.valueOf(count++), v);
        }
    }

    /**
     * Test of toString method, of class DependencyVersion.
     */
    @Test
    void testToString() {
        DependencyVersion instance = new DependencyVersion("1.2.3r1");
        String expResult = "1.2.3.r1";
        String result = instance.toString();
        assertEquals(expResult, result);
    }

    /**
     * Test of equals method, of class DependencyVersion.
     */
    @Test
    void testEquals() {
        DependencyVersion obj = new DependencyVersion("1.2.3.r1");
        DependencyVersion instance = new DependencyVersion("1.2.3");
        boolean expResult = false;
        boolean result = instance.equals(obj);
        assertEquals(expResult, result);
        obj = new DependencyVersion("1.2.3");
        expResult = true;
        result = instance.equals(obj);
        assertEquals(expResult, result);

        instance = new DependencyVersion("2.0.0");
        obj = new DependencyVersion("2");
        expResult = false;
        result = instance.equals(obj);
        assertEquals(expResult, result);

        obj = new DependencyVersion("2.0");
        expResult = true;
        result = instance.equals(obj);
        assertEquals(expResult, result);


    }

    /**
     * Test of hashCode method, of class DependencyVersion.
     */
    @Test
    void testHashCode() {
        DependencyVersion instance = new DependencyVersion("3.2.1");
        int expResult = 80756;
        int result = instance.hashCode();
        assertEquals(expResult, result);
    }

    /**
     * Test of matchesAtLeastThreeLevels method, of class DependencyVersion.
     */
    @Test
    void testMatchesAtLeastThreeLevels() {

        DependencyVersion instance = new DependencyVersion("2.3.16.3");
        DependencyVersion version = new DependencyVersion("2.3.16.4");
        //true tests
        assertTrue(instance.matchesAtLeastThreeLevels(version));
        version = new DependencyVersion("2.3");
        assertTrue(instance.matchesAtLeastThreeLevels(version));
        //false tests
        version = new DependencyVersion("2.3.16.1");
        assertFalse(instance.matchesAtLeastThreeLevels(version));
        version = new DependencyVersion("2");
        assertFalse(instance.matchesAtLeastThreeLevels(version));
    }

    /**
     * Test of compareTo method, of class DependencyVersion.
     */
    @Test
    void testCompareTo() {
        DependencyVersion instance = new DependencyVersion("1.2.3");
        DependencyVersion version = new DependencyVersion("1.2.3");
        assertEquals(0, instance.compareTo(version));
        version = new DependencyVersion("1.1");
        assertEquals(1, instance.compareTo(version));
        version = new DependencyVersion("1.2");
        assertEquals(1, instance.compareTo(version));
        version = new DependencyVersion("1.3");
        assertEquals(-1, instance.compareTo(version));
        version = new DependencyVersion("1.2.3.1");
        assertEquals(-1, instance.compareTo(version));

        instance = new DependencyVersion("1.0.1n");
        version = new DependencyVersion("1.0.1m");
        assertEquals(1, instance.compareTo(version));
        version = new DependencyVersion("1.0.1n");
        assertEquals(0, instance.compareTo(version));
        version = new DependencyVersion("1.0.1o");
        assertEquals(-1, instance.compareTo(version));

        DependencyVersion[] dv = new DependencyVersion[7];
        dv[0] = new DependencyVersion("2.1.3");
        dv[1] = new DependencyVersion("2.1.3.r2");
        dv[2] = new DependencyVersion("2.1.3.r1");
        dv[3] = new DependencyVersion("1.2.3.1");
        dv[4] = new DependencyVersion("1.2.3");
        dv[5] = new DependencyVersion("2");
        dv[6] = new DependencyVersion("-");

        DependencyVersion[] expected = new DependencyVersion[7];
        expected[0] = new DependencyVersion("-");
        expected[1] = new DependencyVersion("1.2.3");
        expected[2] = new DependencyVersion("1.2.3.1");
        expected[3] = new DependencyVersion("2");
        expected[4] = new DependencyVersion("2.1.3");
        expected[5] = new DependencyVersion("2.1.3.r1");
        expected[6] = new DependencyVersion("2.1.3.r2");
        Arrays.sort(dv);

        assertArrayEquals(expected, dv);
    }

    /**
     * Test of getVersionParts method, of class DependencyVersion.
     */
    @Test
    void testGetVersionParts() {
        DependencyVersion instance = new DependencyVersion();
        List<String> versionParts = Arrays.asList("1", "1", "1");
        instance.setVersionParts(versionParts);
        List<String> expResult = Arrays.asList("1", "1", "1");
        List<String> result = instance.getVersionParts();
        assertEquals(expResult, result);
    }

    /**
     * Test of setVersionParts method, of class DependencyVersion.
     */
    @Test
    void testSetVersionParts() {
        List<String> versionParts = Arrays.asList("1", "1", "1");
        DependencyVersion instance = new DependencyVersion();
        instance.setVersionParts(versionParts);
        List<String> results = instance.getVersionParts();
        assertEquals(versionParts, results);
    }
}
