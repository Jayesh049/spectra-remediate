// Fixtures for aise.java.cmdi.tainted-command and aise.java.path.tainted-path.
package fixtures;

import java.io.*;
import java.nio.file.*;
import java.util.*;
import javax.servlet.http.*;
import org.apache.commons.io.FilenameUtils;

public class CmdiPath extends HttpServlet {
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String host = request.getParameter("host");
        // ruleid: aise.java.cmdi.tainted-command
        Process p = Runtime.getRuntime().exec("ping -c 1 " + host);

        String[] args = {"sh", "-c", "ls " + host};
        Runtime r = Runtime.getRuntime();
        // ruleid: aise.java.cmdi.tainted-command
        r.exec(args);

        ProcessBuilder pb = new ProcessBuilder();
        List<String> cmd = new ArrayList<>();
        cmd.add("nslookup");
        cmd.add(host);
        // ruleid: aise.java.cmdi.tainted-command
        pb.command(cmd);

        // ok: aise.java.cmdi.tainted-command
        Runtime.getRuntime().exec(new String[] {"uptime"});
    }

    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String file = request.getParameter("file");
        // ruleid: aise.java.path.tainted-path
        FileInputStream in = new FileInputStream(new File("/srv/uploads", file));

        // ruleid: aise.java.path.tainted-path
        byte[] data = Files.readAllBytes(Paths.get("/srv/uploads/" + file));

        String safeName = FilenameUtils.getName(file);
        // ok: aise.java.path.tainted-path
        File kept = new File("/srv/uploads", safeName);

        int id = Integer.parseInt(request.getParameter("id"));
        // ok: aise.java.path.tainted-path
        File report = new File("/srv/reports/" + id + ".pdf");
    }
}
