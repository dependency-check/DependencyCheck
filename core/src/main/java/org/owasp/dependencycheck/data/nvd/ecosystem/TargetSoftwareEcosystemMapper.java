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

import java.util.Locale;
import java.util.Map;

/**
 * Maps CPE {@code target_sw} values to {@link Ecosystem} identifiers and
 * evaluates ecosystem compatibility during vulnerability matching.
 */
public final class TargetSoftwareEcosystemMapper {

    /**
     * Lowercase CPE {@code target_sw} values mapped to {@link Ecosystem} constants.
     * Wildcards ({@code *}, {@code -}) and OS/platform targets (such as {@code windows},
     * {@code macos}, or {@code linux}) are intentionally omitted so scan-time filtering
     * fails open for platform-scoped CVEs.
     */
    private static final Map<String, String> TARGET_SW_TO_ECOSYSTEM = Map.ofEntries(
            // .NET
            Map.entry("asp.net", Ecosystem.DOTNET),
            Map.entry("c#", Ecosystem.DOTNET),
            Map.entry(".net", Ecosystem.DOTNET),
            Map.entry(".net_framework", Ecosystem.DOTNET),
            Map.entry("dotnetnuke", Ecosystem.DOTNET),
            Map.entry("dnn", Ecosystem.DOTNET),
            Map.entry("nuget", Ecosystem.DOTNET),
            // Java / JVM
            Map.entry("android", Ecosystem.JAVA),
            Map.entry("java", Ecosystem.JAVA),
            Map.entry("maven", Ecosystem.JAVA),
            Map.entry("spring", Ecosystem.JAVA),
            // Native C/C++
            Map.entry("c++", Ecosystem.NATIVE),
            Map.entry("c/c++", Ecosystem.NATIVE),
            Map.entry("borland_c++", Ecosystem.NATIVE),
            Map.entry("visual_c++", Ecosystem.NATIVE),
            Map.entry("gnu_c++", Ecosystem.NATIVE),
            // ColdFusion / Dart / Elixir
            Map.entry("coldfusion", Ecosystem.COLDFUSION),
            Map.entry("dart", Ecosystem.DART),
            Map.entry("elixir", Ecosystem.ELIXIR),
            // Go
            Map.entry("go", Ecosystem.GOLANG),
            Map.entry("golang", Ecosystem.GOLANG),
            // iOS / Swift
            Map.entry("ios", Ecosystem.IOS),
            Map.entry("iphone", Ecosystem.IOS),
            Map.entry("ipad", Ecosystem.IOS),
            Map.entry("iphone_os", Ecosystem.IOS),
            Map.entry("ipados", Ecosystem.IOS),
            Map.entry("ipad_os", Ecosystem.IOS),
            Map.entry("swift", Ecosystem.IOS),
            // JavaScript / Node.js
            Map.entry("jquery", Ecosystem.JAVASCRIPT),
            Map.entry("javascript", Ecosystem.NODEJS),
            Map.entry("node.js", Ecosystem.NODEJS),
            Map.entry("nodejs", Ecosystem.NODEJS),
            Map.entry("node_js", Ecosystem.NODEJS),
            Map.entry("node-js", Ecosystem.NODEJS),
            Map.entry("npm", Ecosystem.NODEJS),
            Map.entry("fastify", Ecosystem.NODEJS),
            // Perl
            Map.entry("perl", Ecosystem.PERL),
            // PHP
            Map.entry("buddypress", Ecosystem.PHP),
            Map.entry("craft_cms", Ecosystem.PHP),
            Map.entry("drupal", Ecosystem.PHP),
            Map.entry("glpi", Ecosystem.PHP),
            Map.entry("joomla", Ecosystem.PHP),
            Map.entry("joomla!", Ecosystem.PHP),
            Map.entry("laravel", Ecosystem.PHP),
            Map.entry("magento", Ecosystem.PHP),
            Map.entry("mantisbt", Ecosystem.PHP),
            Map.entry("mediawiki", Ecosystem.PHP),
            Map.entry("moodle", Ecosystem.PHP),
            Map.entry("mybb", Ecosystem.PHP),
            Map.entry("nextcloud", Ecosystem.PHP),
            Map.entry("opencart", Ecosystem.PHP),
            Map.entry("openpne", Ecosystem.PHP),
            Map.entry("php", Ecosystem.PHP),
            Map.entry("phpcms", Ecosystem.PHP),
            Map.entry("pimcore", Ecosystem.PHP),
            Map.entry("prestashop", Ecosystem.PHP),
            Map.entry("silverstripe", Ecosystem.PHP),
            Map.entry("simplesamlphp", Ecosystem.PHP),
            Map.entry("symfony", Ecosystem.PHP),
            Map.entry("typo3", Ecosystem.PHP),
            Map.entry("vbulletin", Ecosystem.PHP),
            Map.entry("vbulletin3", Ecosystem.PHP),
            Map.entry("vbulletin4", Ecosystem.PHP),
            Map.entry("woocommerce", Ecosystem.PHP),
            Map.entry("wordpress", Ecosystem.PHP),
            Map.entry("xoops", Ecosystem.PHP),
            // Python
            Map.entry("django", Ecosystem.PYTHON),
            Map.entry("flask", Ecosystem.PYTHON),
            Map.entry("pypi", Ecosystem.PYTHON),
            Map.entry("python", Ecosystem.PYTHON),
            // Ruby
            Map.entry("rails", Ecosystem.RUBY),
            Map.entry("ruby", Ecosystem.RUBY),
            Map.entry("ruby_on_rails", Ecosystem.RUBY),
            // Rust
            Map.entry("rust", Ecosystem.RUST)
    );

    /**
     * Private constructor for utility class.
     */
    private TargetSoftwareEcosystemMapper() {
        // utility class
    }

    /**
     * Maps a CPE {@code target_sw} attribute value to a Dependency-Check
     * {@link Ecosystem} constant, or {@code null} if unmapped.
     *
     * @param targetSoftware the CPE {@code target_sw} attribute value
     * @return the mapped {@link Ecosystem} identifier, or {@code null} if none applies
     */
    public static String mapToEcosystem(String targetSoftware) {
        if (targetSoftware == null || targetSoftware.isBlank()
                || "*".equals(targetSoftware) || "-".equals(targetSoftware)) {
            return null;
        }
        return TARGET_SW_TO_ECOSYSTEM.get(targetSoftware.toLowerCase(Locale.ROOT));
    }

    /**
     * Determines whether a CPE {@code target_sw} value is compatible with a
     * dependency's ecosystem.
     *
     * @param dependencyEcosystem the dependency's ecosystem (may be {@code null})
     * @param targetSoftware the CPE {@code target_sw} value
     * @return {@code true} if compatible or unmapped; {@code false} if incompatible
     */
    public static boolean matchesEcosystem(String dependencyEcosystem, String targetSoftware) {
        if (dependencyEcosystem == null || dependencyEcosystem.isBlank()) {
            return true;
        }
        final String targetEcosystem = mapToEcosystem(targetSoftware);
        if (targetEcosystem == null) {
            return true;
        }
        if (dependencyEcosystem.equals(targetEcosystem)) {
            return true;
        }
        // Some iOS/Swift CVEs are listed under native C/C++ (mirrors CPEAnalyzer.filterEcosystem)
        if (Ecosystem.IOS.equals(dependencyEcosystem) && Ecosystem.NATIVE.equals(targetEcosystem)) {
            return true;
        }
        // Standalone JS files (RetireJS) frequently match NVD entries tagged with target_sw=node.js
        return Ecosystem.JAVASCRIPT.equals(dependencyEcosystem) && Ecosystem.NODEJS.equals(targetEcosystem);
    }
}
