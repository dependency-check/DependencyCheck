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
 * Copyright (c) 2023 Jeremy Long. All Rights Reserved.
 */
package org.owasp.dependencycheck.data.nuget;

import java.io.IOException;
import java.io.InputStream;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathConstants;
import javax.xml.xpath.XPathExpressionException;
import javax.xml.xpath.XPathFactory;
import org.apache.commons.lang3.function.FailableConsumer;
import org.owasp.dependencycheck.utils.XmlUtils;
import org.w3c.dom.Document;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import org.xml.sax.SAXException;

/**
 * Parses `Directory.Build.props`.
 *
 * @see
 * <a href="https://learn.microsoft.com/en-us/visualstudio/msbuild/customize-your-build?view=vs-2019">Directory.Build.props</a>
 * @author Jeremy Long
 */
public class DirectoryBuildPropsParser {

    /**
     * Parse the properties from the `Directory.Build.props` file InputStream.
     *
     * @param stream the input stream containing the props file to parse.
     * @param props the properties to update
     * @param importer adds the properties of an imported file to `props`; it is
     * called with the `Project` attribute when the import is reached, as
     * MSBuild evaluates imports in place
     * @throws MSBuildProjectParseException thrown if there is a parsing error.
     */
    public void parse(InputStream stream, Properties props,
            FailableConsumer<String, MSBuildProjectParseException> importer) throws MSBuildProjectParseException {
        try {
            final DocumentBuilder db = XmlUtils.buildSecureDocumentBuilder();
            final Document d = db.parse(stream);

            final XPath xpath = XPathFactory.newInstance().newXPath();
            readProperties(d, xpath, props, importer);
        } catch (ParserConfigurationException | SAXException | IOException | XPathExpressionException ex) {
            throw new MSBuildProjectParseException("Error parsing Directory.Build.props", ex);
        }
    }

    // imports are only followed in Directory.Build.props
    static void readProperties(Document d, XPath xpath, Properties props) throws XPathExpressionException, MSBuildProjectParseException {
        readProperties(d, xpath, props, FailableConsumer.nop());
    }

    /**
     * Adds the properties defined in an MSBuild file to the properties of the
     * files that MSBuild evaluated before it. Conditions are not evaluated; a
     * property or an import with a condition does not replace the value from
     * another file as the condition is often used to only provide a default
     * value. When a property is set again, the properties that already used it
     * keep the previous value.
     *
     * @param d the MSBuild file
     * @param xpath the XPath used to query the file
     * @param props the properties to update
     * @param importer adds the properties of an imported file to `props`
     * @throws XPathExpressionException thrown if the properties cannot be read
     * @throws MSBuildProjectParseException thrown if an import cannot be read
     */
    private static void readProperties(Document d, XPath xpath, Properties props,
            FailableConsumer<String, MSBuildProjectParseException> importer) throws XPathExpressionException, MSBuildProjectParseException {
        final Set<String> own = new HashSet<>();
        final NodeList nodes = (NodeList) xpath.evaluate("//Import[@Project] | //PropertyGroup[not(ancestor::Target)]/*", d, XPathConstants.NODESET);
        for (int i = 0; i < nodes.getLength(); i++) {
            final Node node = nodes.item(i);
            final String name = node.getNodeName();
            if ("Import".equals(name)) {
                final Map<Object, Object> earlier = new HashMap<>(props);
                importer.accept(node.getAttributes().getNamedItem("Project").getNodeValue());
                if (isConditional(node, xpath)) {
                    props.putAll(earlier);
                }
                continue;
            }
            if (props.containsKey(name) && !own.contains(name) && isConditional(node, xpath)) {
                continue;
            }
            own.add(name);
            final String reference = "$(" + name + ")";
            final String previous = props.getProperty(name, "");
            props.replaceAll((key, value) -> value.toString().replace(reference, previous));
            // a property can extend its own previous value, for example `$(NoWarn);1591`
            props.put(name, node.getTextContent().trim().replace(reference, previous));
        }
    }

    private static boolean isConditional(Node node, XPath xpath) throws XPathExpressionException {
        return (Boolean) xpath.evaluate("ancestor-or-self::*[@Condition or self::Otherwise]", node, XPathConstants.BOOLEAN);
    }
}
