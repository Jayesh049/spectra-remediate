// Fixtures for aise.java.xxe.unsafe-parser and aise.java.deserialize.unsafe-object-input (unprotected).
package fixtures;

import java.io.*;
import javax.xml.parsers.*;
import org.w3c.dom.Document;

public class XxeDeserialize {
    public Document parse(InputStream in) throws Exception {
        // ruleid: aise.java.xxe.unsafe-parser
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        return factory.newDocumentBuilder().parse(in);
    }

    public Object read(InputStream in) throws Exception {
        // ruleid: aise.java.deserialize.unsafe-object-input
        ObjectInputStream ois = new ObjectInputStream(in);
        return ois.readObject();
    }
}
