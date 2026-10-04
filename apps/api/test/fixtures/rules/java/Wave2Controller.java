// Fixtures for the Java rules added in coverage wave 2: NoSQL injection, template injection,
// open redirect and trust boundary.
package com.example.wave2;

import com.mongodb.client.MongoCollection;
import com.mongodb.client.model.Filters;
import java.io.StringWriter;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.apache.velocity.VelocityContext;
import org.apache.velocity.app.Velocity;
import org.bson.Document;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

@Controller
public class Wave2Controller {
    private MongoCollection<Document> users;

    @GetMapping("/users/search")
    public Object search(@RequestParam String filter, @RequestParam String name) {
        // ruleid: aise.java.nosqli.tainted-filter
        Object found = users.find(Document.parse(filter)).first();
        // ok: aise.java.nosqli.tainted-filter
        Object byName = users.find(Filters.eq("name", name)).first();
        return found != null ? found : byName;
    }

    @GetMapping("/preview")
    public String preview(@RequestParam String template) {
        VelocityContext context = new VelocityContext();
        StringWriter out = new StringWriter();
        // ruleid: aise.java.ssti.tainted-template
        Velocity.evaluate(context, out, "preview", template);
        // ok: aise.java.ssti.tainted-template
        Velocity.evaluate(context, out, "greeting", "Hello $name");
        return out.toString();
    }

    @GetMapping("/login/done")
    public String done(@RequestParam String next) {
        // ruleid: aise.java.redirect.tainted-url
        return "redirect:" + next;
    }

    @GetMapping("/login/home")
    public String home() {
        // ok: aise.java.redirect.tainted-url
        return "redirect:/home";
    }

    public void go(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String target = request.getParameter("url");
        // ruleid: aise.java.redirect.tainted-url
        response.sendRedirect(target);
    }

    public Object plugin(HttpServletRequest request) throws Exception {
        String name = request.getParameter("plugin");
        // ruleid: aise.java.reflect.tainted-class
        Class<?> type = Class.forName(name);
        // ok: aise.java.reflect.tainted-class
        Class<?> known = Class.forName("com.example.plugins.Default");
        return type.getDeclaredConstructor().newInstance() != null ? type : known;
    }

    public void remember(HttpServletRequest request) {
        String level = request.getParameter("level");
        // ruleid: aise.java.trust.tainted-session
        request.getSession().setAttribute("accessLevel", level);
        // ok: aise.java.trust.tainted-session
        request.getSession().setAttribute("visits", "1");
    }
}
