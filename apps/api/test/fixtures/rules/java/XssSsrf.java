// Fixtures for aise.java.xss.tainted-response and aise.java.ssrf.tainted-url.
package fixtures;

import java.io.*;
import java.net.URL;
import javax.servlet.http.*;
import org.owasp.esapi.ESAPI;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestTemplate;

@RestController
public class XssSsrf extends HttpServlet {
    private RestTemplate restTemplate;

    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String name = request.getParameter("name");
        // ruleid: aise.java.xss.tainted-response
        response.getWriter().println("<p>Hello " + name + "</p>");

        PrintWriter out = response.getWriter();
        // ruleid: aise.java.xss.tainted-response
        out.write(name);

        String safe = org.owasp.encoder.Encode.forHtml(name);
        // ok: aise.java.xss.tainted-response
        out.println("<p>" + safe + "</p>");

        // ok: aise.java.xss.tainted-response
        System.out.println(name);

        // ok: aise.java.xss.tainted-response
        response.getWriter().print(ESAPI.encoder().encodeForHTML(name));
    }

    @GetMapping("/fetch")
    public String fetch(@RequestParam String url) {
        // ruleid: aise.java.ssrf.tainted-url
        return restTemplate.getForObject(url, String.class);
    }

    @GetMapping("/preview")
    public String preview(String link) throws IOException {
        // ruleid: aise.java.ssrf.tainted-url
        URL target = new URL(link);
        return new String(target.openStream().readAllBytes());
    }

    @GetMapping("/avatar")
    public byte[] avatar(String user) throws IOException {
        // ok: aise.java.ssrf.tainted-url
        URL fixed = new URL("https://avatars.example.com/" + user);
        return fixed.openStream().readAllBytes();
    }

    @GetMapping("/status")
    public String status() {
        // ok: aise.java.ssrf.tainted-url
        return restTemplate.getForObject("https://status.example.com/api", String.class);
    }
}
