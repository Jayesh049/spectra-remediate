// Fixtures for aise.java.ldapi.tainted-filter, aise.java.xpathi.tainted-expression and aise.java.codei.tainted-expression.
package fixtures;

import javax.naming.NamingEnumeration;
import javax.naming.directory.*;
import javax.script.*;
import javax.servlet.http.*;
import javax.xml.xpath.*;
import org.owasp.esapi.ESAPI;
import org.w3c.dom.Document;

public class LdapXpathCode extends HttpServlet {
    private Document document;

    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String user = request.getParameter("user");
        DirContext ctx = new InitialDirContext();
        String filter = "(&(objectclass=person)(uid=" + user + "))";
        // ruleid: aise.java.ldapi.tainted-filter
        NamingEnumeration<SearchResult> results = ctx.search("ou=users,dc=example,dc=com", filter, new SearchControls());

        String encoded = ESAPI.encoder().encodeForLDAP(user);
        // ok: aise.java.ldapi.tainted-filter
        ctx.search("ou=users,dc=example,dc=com", "(uid=" + encoded + ")", new SearchControls());

        XPath xp = XPathFactory.newInstance().newXPath();
        String expression = "/users/user[@name='" + user + "']";
        // ruleid: aise.java.xpathi.tainted-expression
        String found = xp.evaluate(expression, document);

        // ok: aise.java.xpathi.tainted-expression
        String all = xp.evaluate("/users/user/@name", document);

        ScriptEngine engine = new ScriptEngineManager().getEngineByName("nashorn");
        // ruleid: aise.java.codei.tainted-expression
        Object result = engine.eval(request.getParameter("formula"));

        // ok: aise.java.codei.tainted-expression
        Object fixed = engine.eval("1 + 2");
    }
}
