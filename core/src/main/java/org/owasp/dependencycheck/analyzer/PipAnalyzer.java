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
 * Copyright (c) 2020 The OWASP Foundation. All Rights Reserved.
 */
package org.owasp.dependencycheck.analyzer;

import com.github.packageurl.MalformedPackageURLException;
import com.github.packageurl.PackageURL;
import com.github.packageurl.PackageURLBuilder;
import org.owasp.dependencycheck.Engine;
import org.owasp.dependencycheck.analyzer.exception.AnalysisException;
import org.owasp.dependencycheck.dependency.Confidence;
import org.owasp.dependencycheck.dependency.Dependency;
import org.owasp.dependencycheck.dependency.EvidenceType;
import org.owasp.dependencycheck.dependency.naming.GenericIdentifier;
import org.owasp.dependencycheck.dependency.naming.PurlIdentifier;
import org.owasp.dependencycheck.exception.InitializationException;
import org.owasp.dependencycheck.utils.Checksum;
import org.owasp.dependencycheck.utils.FileFilterBuilder;
import org.owasp.dependencycheck.utils.Settings;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.annotation.concurrent.ThreadSafe;
import java.io.File;
import java.io.FileFilter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.AbstractMap;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.owasp.dependencycheck.utils.FileUtils.existsWithContent;

/**
 * Used to analyze pip dependency files named requirements.txt.
 *
 * @author igibanez
 */
@Experimental
@ThreadSafe
public class PipAnalyzer extends AbstractFileTypeAnalyzer {

    /**
     * The logger.
     */
    private static final Logger LOGGER = LoggerFactory.getLogger(PythonPackageAnalyzer.class);
    /**
     * "requirements.txt".
     */
    private static final String REQUIREMENTS = "requirements.txt";

    /**
     * The name of the analyzer.
     */
    private static final String ANALYZER_NAME = "pip Analyzer";

    /**
     * The phase that this analyzer is intended to run in.
     */
    private static final AnalysisPhase ANALYSIS_PHASE = AnalysisPhase.INFORMATION_COLLECTION;

    /**
     * Matches an inline comment preceded by start-of-line or whitespace (pip requirements comment syntax).
     */
    private static final Pattern WHITESPACE_COMMENT_PATTERN = Pattern.compile("(?:^|\\s+)#.*$");

    /**
     * Matches trailing per-requirement pip CLI flags (such as {@code --hash=...}) following whitespace.
     */
    private static final Pattern INLINE_OPTION_PATTERN = Pattern.compile("\\s+--.*$");

    /**
     * Matches a PEP 508 distribution name with optional extras and the remaining specifier/URL tail.
     */
    private static final Pattern REQUIREMENT_LINE_PATTERN = Pattern.compile(
            "^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)(?:\\s*\\[[^\\]]*\\])?\\s*(.*)$");

    /**
     * Matches a single PEP 508 / PEP 440 version specifier clause.
     */
    private static final Pattern VERSION_CLAUSE_PATTERN = Pattern.compile(
            "^(===|==|~=|>=|<=|!=|>|<)\\s*(.+)$");

    /**
     * Matches a PEP 440 version token (epoch, release, pre/post/dev tags, wildcards, and local labels).
     */
    private static final Pattern PEP440_VERSION_PATTERN = Pattern.compile(
            "^(?:[0-9]+!)?[0-9][A-Za-z0-9._*+-]*$");

    /**
     * The file filter used to determine which files this analyzer supports.
     */
    private static final FileFilter FILTER = FileFilterBuilder.newInstance().addFilenames(REQUIREMENTS).build();

    /**
     * Returns the FileFilter
     *
     * @return the FileFilter
     */
    @Override
    protected FileFilter getFileFilter() {
        return FILTER;
    }

    /**
     * Returns the name of the analyzer.
     *
     * @return the name of the analyzer.
     */
    @Override
    public String getName() {
        return ANALYZER_NAME;
    }

    /**
     * Returns the phase that the analyzer is intended to run in.
     *
     * @return the phase that the analyzer is intended to run in.
     */
    @Override
    public AnalysisPhase getAnalysisPhase() {
        return ANALYSIS_PHASE;
    }

    /**
     * Returns the key used in the properties file to reference the analyzer's
     * enabled property.
     *
     * @return the analyzer's enabled property setting key
     */
    @Override
    protected String getAnalyzerEnabledSettingKey() {
        return Settings.KEYS.ANALYZER_PIP_ENABLED;
    }

    @Override
    protected void analyzeDependency(Dependency dependency, Engine engine) throws AnalysisException {
        LOGGER.debug("Checking file {}", dependency.getActualFilePath());

        if (REQUIREMENTS.equals(dependency.getFileName())) {
            engine.removeDependency(dependency);
        }
        final File dependencyFile = dependency.getActualFile();
        if (!existsWithContent(dependencyFile)) {
            return;
        }

        final File actualFile = dependency.getActualFile();
        if (actualFile.getName().equals(REQUIREMENTS)) {
            final List<String> logicalLines = getLogicalLines(actualFile);
            for (String logicalLine : logicalLines) {
                final Map.Entry<String, String> parsed = parseRequirement(logicalLine);
                if (parsed == null) {
                    continue;
                }
                final String identifiedPackage = parsed.getKey();
                final String identifiedVersion = parsed.getValue();
                LOGGER.debug(String.format("package, version: %s %s", identifiedPackage, identifiedVersion));
                final Dependency d = new Dependency(dependency.getActualFile(), true);
                d.setName(identifiedPackage);
                d.setVersion(identifiedVersion);
                try {
                    final PackageURL purl = PackageURLBuilder.aPackageURL()
                            .withType("pypi")
                            .withName(identifiedPackage)
                            .withVersion(identifiedVersion)
                            .build();
                    d.addSoftwareIdentifier(new PurlIdentifier(purl, Confidence.HIGHEST));
                } catch (MalformedPackageURLException ex) {
                    LOGGER.debug("Unable to build package url for pypi", ex);
                    d.addSoftwareIdentifier(new GenericIdentifier("pypi:" + identifiedPackage + "@" + identifiedVersion, Confidence.HIGH));
                }
                d.setPackagePath(String.format("%s:%s", identifiedPackage, identifiedVersion));
                d.setEcosystem(PythonDistributionAnalyzer.DEPENDENCY_ECOSYSTEM);
                final String filePath = String.format("%s:%s/%s", dependency.getFilePath(), identifiedPackage, identifiedVersion);
                d.setFilePath(filePath);
                d.setSha1sum(Checksum.getSHA1Checksum(filePath));
                d.setSha256sum(Checksum.getSHA256Checksum(filePath));
                d.setMd5sum(Checksum.getMD5Checksum(filePath));
                d.addEvidence(EvidenceType.PRODUCT, REQUIREMENTS, "product", identifiedPackage, Confidence.HIGHEST);
                d.addEvidence(EvidenceType.VERSION, REQUIREMENTS, "version", identifiedVersion, Confidence.HIGHEST);
                d.addEvidence(EvidenceType.VENDOR, REQUIREMENTS, "vendor", identifiedPackage, Confidence.HIGHEST);
                engine.addDependency(d);
            }
        }
    }

    /**
     * Reads non-empty logical requirement lines from the given {@code requirements.txt} file,
     * stripping comments and joining backslash-continued lines.
     *
     * @param actualFile the file to read
     * @return the logical lines in file order
     * @throws AnalysisException thrown if there is an IO Exception
     */
    private List<String> getLogicalLines(final File actualFile) throws AnalysisException {
        try {
            final List<String> physicalLines = Files.readAllLines(actualFile.toPath(), StandardCharsets.UTF_8);
            final List<String> logicalLines = new ArrayList<>();
            final StringBuilder current = new StringBuilder();
            boolean firstLine = true;
            for (String physicalLine : physicalLines) {
                final String normalized = (firstLine && !physicalLine.isEmpty() && physicalLine.charAt(0) == '\uFEFF')
                        ? physicalLine.substring(1)
                        : physicalLine;
                firstLine = false;
                final String withoutComment = WHITESPACE_COMMENT_PATTERN.matcher(normalized).replaceFirst("").stripTrailing();
                if (withoutComment.isBlank()) {
                    if (current.length() > 0) {
                        logicalLines.add(current.toString());
                        current.setLength(0);
                    }
                    continue;
                }
                if (withoutComment.endsWith("\\")) {
                    final String segment = withoutComment.substring(0, withoutComment.length() - 1).strip();
                    if (!segment.isEmpty()) {
                        appendWithSpace(current, segment);
                    }
                } else {
                    appendWithSpace(current, withoutComment.strip());
                    logicalLines.add(current.toString());
                    current.setLength(0);
                }
            }
            if (current.length() > 0) {
                logicalLines.add(current.toString());
            }
            return logicalLines;
        } catch (IOException e) {
            throw new AnalysisException("Problem occurred while reading dependency file.", e);
        }
    }

    /**
     * Appends a line segment to a continuation buffer separated by a single space when needed.
     *
     * @param buffer the target buffer
     * @param segment the non-empty line segment to append
     */
    private static void appendWithSpace(final StringBuilder buffer, final String segment) {
        if (buffer.length() > 0) {
            buffer.append(' ');
        }
        buffer.append(segment);
    }

    /**
     * Parses a single logical requirement line into a package name and optional version pair.
     *
     * @param logicalLine the logical line from {@code requirements.txt}
     * @return an entry mapping package name to extracted version (which may be {@code null}),
     * or {@code null} if the line is an option, URL-only entry, or unparseable requirement
     */
    private static Map.Entry<String, String> parseRequirement(final String logicalLine) {
        final String withoutUrlUnsafeComment;
        if (logicalLine.contains("://")) {
            withoutUrlUnsafeComment = logicalLine;
        } else {
            final int hashIndex = logicalLine.indexOf('#');
            withoutUrlUnsafeComment = hashIndex >= 0 ? logicalLine.substring(0, hashIndex) : logicalLine;
        }
        final int markerIndex = withoutUrlUnsafeComment.indexOf(';');
        final String withoutMarker = markerIndex >= 0
                ? withoutUrlUnsafeComment.substring(0, markerIndex)
                : withoutUrlUnsafeComment;
        final String cleaned = INLINE_OPTION_PATTERN.matcher(withoutMarker).replaceFirst("").strip();
        if (cleaned.isEmpty() || cleaned.startsWith("-")) {
            return null;
        }
        final Matcher requirementMatcher = REQUIREMENT_LINE_PATTERN.matcher(cleaned);
        if (!requirementMatcher.matches()) {
            return null;
        }
        final String identifiedPackage = requirementMatcher.group(1);
        final String specTail = requirementMatcher.group(2).strip();
        if (specTail.isEmpty() || (specTail.startsWith("@") && specTail.length() > 1)) {
            return new AbstractMap.SimpleImmutableEntry<>(identifiedPackage, null);
        }
        final String unwrappedSpec = unwrapParentheses(specTail);
        if (unwrappedSpec.isEmpty()) {
            return null;
        }
        final String[] clauses = unwrappedSpec.split(",", -1);
        int bestPriority = 0;
        String selectedVersion = null;
        for (String rawClause : clauses) {
            final String clause = rawClause.strip();
            final Matcher clauseMatcher = VERSION_CLAUSE_PATTERN.matcher(clause);
            if (!clauseMatcher.matches()) {
                return null;
            }
            final String operator = clauseMatcher.group(1);
            final String candidateVersion = clauseMatcher.group(2).strip();
            if (!"===".equals(operator) && !PEP440_VERSION_PATTERN.matcher(candidateVersion).matches()) {
                return null;
            }
            final int priority = specifierPriority(operator);
            if (priority > bestPriority) {
                bestPriority = priority;
                selectedVersion = candidateVersion;
            }
        }
        return new AbstractMap.SimpleImmutableEntry<>(identifiedPackage, selectedVersion);
    }

    /**
     * Unwraps enclosing parentheses around a PEP 508 version specifier list if present.
     *
     * @param specTail the trimmed version specifier tail
     * @return the inner trimmed specifier text
     */
    private static String unwrapParentheses(final String specTail) {
        if (specTail.startsWith("(") && specTail.endsWith(")") && specTail.length() >= 2) {
            return specTail.substring(1, specTail.length() - 1).strip();
        }
        return specTail;
    }

    /**
     * Returns extraction preference priority for a PEP 440 specifier operator.
     * Exact equality ({@code ==}, {@code ===}) takes highest precedence, followed by
     * compatible release ({@code ~=}) and lower-inclusive bound ({@code >=}).
     * Upper-bound and exclusion operators ({@code <}, {@code <=}, {@code >}, {@code !=})
     * do not select a concrete version ({@code 0}).
     *
     * @param operator the PEP 440 comparison operator
     * @return non-negative preference rank
     */
    private static int specifierPriority(final String operator) {
        if ("==".equals(operator) || "===".equals(operator)) {
            return 3;
        }
        if ("~=".equals(operator)) {
            return 2;
        }
        if (">=".equals(operator)) {
            return 1;
        }
        return 0;
    }

    /**
     * Initializes the file type analyzer.
     *
     * @param engine a reference to the dependency-check engine
     * @throws InitializationException thrown if there is an exception during
     * initialization
     */
    @Override
    protected void prepareFileTypeAnalyzer(Engine engine) throws InitializationException {
        // No initialization needed.
    }
}
