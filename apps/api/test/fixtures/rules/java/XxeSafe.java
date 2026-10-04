// Fixtures for aise.java.xxe.unsafe-parser and aise.java.deserialize.unsafe-object-input (protected).
package fixtures;

import java.io.*;
import javax.xml.parsers.*;
import org.w3c.dom.Document;
import org.yaml.snakeyaml.*;
import org.yaml.snakeyaml.constructor.SafeConstructor;

public class XxeSafe {
    public Document parse(InputStream in) throws Exception {
        // ok: aise.java.xxe.unsafe-parser
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        return factory.newDocumentBuilder().parse(in);
    }

    public Object load(String text) {
        // ok: aise.java.deserialize.unsafe-object-input
        Yaml yaml = new Yaml(new SafeConstructor(new LoaderOptions()));
        return yaml.load(text);
    }
}
