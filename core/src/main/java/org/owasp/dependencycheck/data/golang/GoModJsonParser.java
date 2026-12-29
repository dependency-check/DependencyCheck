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
 * Copyright (c) 2015 The OWASP Foundation. All Rights Reserved.
 */
package org.owasp.dependencycheck.data.golang;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.owasp.dependencycheck.analyzer.exception.AnalysisException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.annotation.concurrent.ThreadSafe;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;

/**
 * Parses json output from `go list -json -m all`.
 *
 * @author Matthijs van den Bos
 */
@ThreadSafe
public final class GoModJsonParser {

    /**
     * The LOGGER
     */
    private static final Logger LOGGER = LoggerFactory.getLogger(GoModJsonParser.class);

    /**
     * Reused to read successive module objects from the Go command.
     */
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private GoModJsonParser() {
    }

    /**
     * Process the input stream to create the list of dependencies.
     *
     * @param inputStream the InputStream to parse
     * @return the list of dependencies
     * @throws AnalysisException thrown when there is an error parsing the
     * results of `go mod`
     */
    public static List<GoModDependency> process(InputStream inputStream) throws AnalysisException {
        LOGGER.debug("Beginning go.mod processing");

        final List<GoModDependency> goModDependencies = new ArrayList<>();
        // go list emits a sequence of JSON objects, one per module. Let the
        // parser find their boundaries, including nested Replace and Error fields.
        try (JsonParser parser = MAPPER.createParser(inputStream)) {
            while (parser.nextToken() != null) {
                final JsonNode module = parser.readValueAsTree();
                final String path = module.path("Path").textValue();
                final String dir = module.path("Dir").textValue();
                if (path == null || (module.has("Dir") && dir == null)) {
                    throw new AnalysisException("Expected a string Path and optional string Dir in `go list -json -m all` output");
                }
                // Go builds the replacement; forks and local directories are still reported as the required module
                final JsonNode replacement = module.path("Replace");
                final boolean sameModule = path.equals(replacement.path("Path").textValue());
                String version = (sameModule ? replacement : module).path("Version").textValue();
                if (version != null && version.startsWith("v")) {
                    version = version.substring(1);
                }
                goModDependencies.add(new GoModDependency(path, version, dir));
            }
            if (goModDependencies.isEmpty()) {
                throw new AnalysisException("No modules in output from `go list -json -m all`");
            }
        } catch (JsonProcessingException ex) {
            throw new AnalysisException("Error parsing output from `go list -json -m all`", ex);
        } catch (IOException ex) {
            throw new AnalysisException("Error reading output of `go list -json -m all`", ex);
        }
        return goModDependencies;
    }
}
