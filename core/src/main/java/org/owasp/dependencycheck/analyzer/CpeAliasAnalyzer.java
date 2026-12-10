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
 */
package org.owasp.dependencycheck.analyzer;

import javax.annotation.concurrent.ThreadSafe;
import java.util.ArrayList;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.owasp.dependencycheck.Engine;
import org.owasp.dependencycheck.analyzer.exception.AnalysisException;
import org.owasp.dependencycheck.dependency.Confidence;
import org.owasp.dependencycheck.dependency.Dependency;
import org.owasp.dependencycheck.dependency.EvidenceType;
import org.owasp.dependencycheck.dependency.naming.CpeIdentifier;
import org.owasp.dependencycheck.dependency.naming.Identifier;
import org.owasp.dependencycheck.dependency.naming.PurlIdentifier;
import org.owasp.dependencycheck.exception.InitializationException;
import org.owasp.dependencycheck.utils.Settings;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import us.springett.parsers.cpe.Cpe;
import us.springett.parsers.cpe.CpeBuilder;
import us.springett.parsers.cpe.exceptions.CpeValidationException;
import us.springett.parsers.cpe.values.Part;

/**
 * Adds product aliases after CPE matching and false-positive filtering, before
 * looking up vulnerabilities.
 */
@ThreadSafe
public class CpeAliasAnalyzer extends AbstractAnalyzer {

    private static final Logger LOGGER = LoggerFactory.getLogger(CpeAliasAnalyzer.class);
    private static final String BC_JDK_ARTIFACT =
            "bc(?:prov(?:-ext)?|pkix|tls|util|mail|jmail|pg|tsp)-jdk[0-9]+(?:on|to[0-9]+)?";
    private static final Pattern BC_JDK_NAME = Pattern.compile("^" + BC_JDK_ARTIFACT + "$");
    private static final Pattern BC_JDK_JAR = Pattern.compile(
            "^" + BC_JDK_ARTIFACT + "-([0-9]+(?:\\.[0-9]+)+)\\.jar$");
    private static final Pattern BC_VERSION = Pattern.compile("[0-9]+(?:\\.[0-9]+)+");

    private CpeSuppressionAnalyzer suppression;

    @Override
    public String getName() {
        return "CPE Alias Analyzer";
    }

    @Override
    public AnalysisPhase getAnalysisPhase() {
        return AnalysisPhase.PRE_FINDING_ANALYSIS;
    }

    @Override
    protected String getAnalyzerEnabledSettingKey() {
        return Settings.KEYS.ANALYZER_CPE_ENABLED;
    }

    @Override
    protected void prepareAnalyzer(Engine engine) throws InitializationException {
        suppression = new CpeSuppressionAnalyzer();
        suppression.initialize(getSettings());
        suppression.prepare(engine);
    }

    @Override
    protected void analyzeDependency(Dependency dependency, Engine engine) throws AnalysisException {
        final String fileName = dependency.getFileName();
        boolean aliasAdded = false;
        if (fileName != null && BC_JDK_JAR.matcher(fileName).matches()) {
            for (Identifier id : new ArrayList<>(dependency.getVulnerableSoftwareIdentifiers())) {
                if (id instanceof CpeIdentifier) {
                    final CpeIdentifier found = (CpeIdentifier) id;
                    final Cpe cpe = found.getCpe();
                    if ("bouncycastle".equals(cpe.getVendor())
                            && "bouncy_castle_for_java".equals(cpe.getProduct())) {
                        try {
                            final Cpe alias = new CpeBuilder().part(Part.APPLICATION).vendor("bouncycastle")
                                    .product("bc-java").version(cpe.getVersion()).update(cpe.getUpdate()).build();
                            addIfMissing(dependency, alias, found.getConfidence());
                            aliasAdded = true;
                        } catch (CpeValidationException ex) {
                            LOGGER.warn("Unable to add Bouncy Castle bc-java CPE", ex);
                        }
                        break;
                    }
                }
            }
        }

        for (Identifier identifier : dependency.getSoftwareIdentifiers()) {
            if (identifier instanceof PurlIdentifier && identifier.getValue().startsWith("pkg:maven/")) {
                final PurlIdentifier purl = (PurlIdentifier) identifier;
                if ("org.bouncycastle".equals(purl.getNamespace())
                        && BC_JDK_NAME.matcher(purl.getName()).matches()
                        && purl.getVersion() != null && BC_VERSION.matcher(purl.getVersion()).matches()) {
                    addBcJavaCpes(dependency, purl.getVersion(), purl.getConfidence());
                    suppressAliases(dependency, engine);
                    return;
                }
            }
        }

        if (fileName != null) {
            final Matcher jar = BC_JDK_JAR.matcher(fileName);
            if (jar.matches() && dependency.getEvidence(EvidenceType.VENDOR).stream()
                    .anyMatch(e -> "jar".equals(e.getSource()) && "package name".equalsIgnoreCase(e.getName())
                            && "bouncycastle".equals(e.getValue()))) {
                addBcJavaCpes(dependency, jar.group(1), Confidence.HIGH);
                aliasAdded = true;
            }
        }
        if (aliasAdded) {
            suppressAliases(dependency, engine);
        }
    }

    private void suppressAliases(Dependency dependency, Engine engine) throws AnalysisException {
        if (suppression != null && engine != null) {
            suppression.analyze(dependency, engine);
        }
    }

    private void addBcJavaCpes(Dependency dependency, String version, Confidence confidence) {
        for (String product : new String[]{"bouncy_castle_for_java", "bc-java"}) {
            try {
                final Cpe cpe = new CpeBuilder().part(Part.APPLICATION).vendor("bouncycastle")
                        .product(product).version(version).build();
                addIfMissing(dependency, cpe, confidence);
            } catch (CpeValidationException ex) {
                LOGGER.warn("Unable to add Bouncy Castle {} CPE", product, ex);
            }
        }
    }

    private void addIfMissing(Dependency dependency, Cpe cpe, Confidence confidence) {
        if (dependency.getVulnerableSoftwareIdentifiers().stream()
                .filter(CpeIdentifier.class::isInstance)
                .map(CpeIdentifier.class::cast)
                .noneMatch(i -> i.getCpe().equals(cpe))) {
            dependency.addVulnerableSoftwareIdentifier(new CpeIdentifier(cpe, confidence));
        }
    }
}
