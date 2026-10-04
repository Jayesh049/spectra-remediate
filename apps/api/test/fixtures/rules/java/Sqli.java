// Fixtures for aise.java.sqli.tainted-sql-string: servlets, Spring, and the ways a query is built.
package fixtures;

import java.sql.*;
import java.util.*;
import javax.servlet.http.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

@RestController
public class Sqli extends HttpServlet {
    private Connection conn;
    private JdbcTemplate jdbcTemplate;

    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String name = request.getParameter("name");
        String sql = "SELECT * FROM users WHERE name = '" + name + "'";
        Statement st = conn.createStatement();
        // ruleid: aise.java.sqli.tainted-sql-string
        ResultSet rs = st.executeQuery(sql);
    }

    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String param = "";
        Enumeration<String> headers = request.getHeaders("X-User");
        if (headers != null && headers.hasMoreElements()) {
            param = headers.nextElement();
        }
        StringBuilder sb = new StringBuilder();
        sb.append("SELECT * FROM users WHERE id = '").append(param).append("'");
        try {
            // ruleid: aise.java.sqli.tainted-sql-string
            conn.createStatement().execute(sb.toString());
        } catch (SQLException e) {
            throw e;
        }
    }

    public void byCookie(HttpServletRequest request) throws SQLException {
        String user = "anonymous";
        for (Cookie c : request.getCookies()) {
            if (c.getName().equals("user")) {
                user = c.getValue();
            }
        }
        // ruleid: aise.java.sqli.tainted-sql-string
        conn.createStatement().executeUpdate("UPDATE visits SET n = n + 1 WHERE user = '" + user + "'");
    }

    @GetMapping("/users")
    public List<Map<String, Object>> search(@RequestParam String q, @RequestParam int limit) {
        // ruleid: aise.java.sqli.tainted-sql-string
        return jdbcTemplate.queryForList("SELECT * FROM users WHERE name LIKE '%" + q + "%' LIMIT " + limit);
    }

    @GetMapping("/orders")
    public List<Map<String, Object>> orders(String status) {
        // ruleid: aise.java.sqli.tainted-sql-string
        return jdbcTemplate.queryForList(String.format("SELECT * FROM orders WHERE status = '%s'", status));
    }

    @GetMapping("/users/{id}")
    public Map<String, Object> byId(@PathVariable String id) {
        // ok: aise.java.sqli.tainted-sql-string
        return jdbcTemplate.queryForMap("SELECT * FROM users WHERE id = ?", id);
    }

    @GetMapping("/count")
    public int count(@RequestParam String minAge) {
        int age = Integer.parseInt(minAge);
        // ok: aise.java.sqli.tainted-sql-string
        return jdbcTemplate.queryForObject("SELECT count(*) FROM users WHERE age > " + age, Integer.class);
    }

    public void prepared(HttpServletRequest request) throws SQLException {
        String name = request.getParameter("name");
        // ok: aise.java.sqli.tainted-sql-string
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE name = ?");
        ps.setString(1, name);
        ps.executeQuery();
    }

    public int total() throws SQLException {
        // ok: aise.java.sqli.tainted-sql-string
        ResultSet rs = conn.createStatement().executeQuery("SELECT count(*) FROM users");
        return rs.getInt(1);
    }

    public void schedule(HttpServletRequest request, java.util.concurrent.Executor executor) {
        String job = request.getParameter("job");
        // ok: aise.java.sqli.tainted-sql-string
        executor.execute(() -> System.out.println("running " + job));
    }
}
