// Fixtures for the Java rules in Kotlin: a Spring controller and a Ktor route.
package fixtures

import io.ktor.server.application.*
import io.ktor.server.routing.*
import java.io.File
import java.net.URL
import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.web.bind.annotation.*

@RestController
class UserController(private val jdbc: JdbcTemplate) {

    @GetMapping("/users")
    fun search(@RequestParam name: String): List<Map<String, Any>> {
        // ruleid: aise.java.sqli.tainted-sql-string
        return jdbc.queryForList("SELECT * FROM users WHERE name = '$name'")
    }

    @GetMapping("/users/safe")
    fun safe(@RequestParam name: String): List<Map<String, Any>> {
        // ok: aise.java.sqli.tainted-sql-string
        return jdbc.queryForList("SELECT * FROM users WHERE name = ?", name)
    }

    @GetMapping("/limit")
    fun limit(@RequestParam n: String): List<Map<String, Any>> {
        val count = n.toInt()
        // ok: aise.java.sqli.tainted-sql-string
        return jdbc.queryForList("SELECT * FROM users LIMIT $count")
    }

    @GetMapping("/files")
    fun read(@RequestParam path: String): String {
        // ruleid: aise.java.path.tainted-path
        return File("/srv/files/" + path).readText()
    }

    @GetMapping("/ping")
    fun ping(@RequestParam host: String): Int {
        // ruleid: aise.java.cmdi.tainted-command
        val process = ProcessBuilder("ping", "-c", "1", host).start()
        return process.waitFor()
    }
}

fun Application.routes() {
    routing {
        get("/proxy") {
            val target = call.parameters["url"]
            // ruleid: aise.java.ssrf.tainted-url
            val body = URL(target).readText()
            call.respondText(body)
        }
    }
}
