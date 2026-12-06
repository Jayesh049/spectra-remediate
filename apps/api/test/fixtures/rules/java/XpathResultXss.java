// XPath query results are stored XML content, not the request value that chose which nodes.
// Printing them is not reflected XSS (OWASP Benchmark xpathi cases that also write the result).
package fixtures;

import javax.servlet.http.*;
import javax.xml.xpath.*;
import org.w3c.dom.*;

public class XpathResultXss extends HttpServlet {
    private Document xmlDocument;

    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String bar = request.getParameter("id");
        XPath xp = XPathFactory.newInstance().newXPath();
        String expression = "/Employees/Employee[@emplid='" + bar + "']";

        // ruleid: aise.java.xpathi.tainted-expression
        String result = xp.evaluate(expression, xmlDocument);
        // ok: aise.java.xss.tainted-response — result is from the file, not the request
        response.getWriter().println("Your query results are: " + result);

        // ruleid: aise.java.xpathi.tainted-expression
        NodeList nodeList = (NodeList) xp.compile(expression).evaluate(xmlDocument, XPathConstants.NODESET);
        for (int i = 0; i < nodeList.getLength(); i++) {
            Element value = (Element) nodeList.item(i);
            // ok: aise.java.xss.tainted-response — text content of stored XML nodes
            response.getWriter().println(value.getTextContent());
        }

        // ruleid: aise.java.xss.tainted-response — the request value itself is still XSS
        response.getWriter().println(bar);
    }
}
