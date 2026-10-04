// Fixtures for the web configuration rules in Java (coverage wave 2): Spring Security, CORS,
// servlet cookies, tokens, error details and plain-HTTP addresses.
package com.example.web;

import com.auth0.jwt.JWT;
import com.auth0.jwt.interfaces.DecodedJWT;
import io.jsonwebtoken.Jwts;
import java.io.IOException;
import java.net.URL;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.springframework.context.annotation.Bean;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.cors.CorsConfiguration;

@RestController
public class WebConfig {
    // ruleid: aise.generic.transport.cleartext-url
    private static final String PAYMENTS_API_URL = "http://payments.example.org/api";
    // ok: aise.generic.transport.cleartext-url
    private static final String LOCAL_API_URL = "http://localhost:8080/api";

    @Bean
    public SecurityFilterChain chain(HttpSecurity http) throws Exception {
        // ruleid: aise.generic.config.csrf-disabled
        http.csrf().disable();
        return http.build();
    }

    @Bean
    public SecurityFilterChain lambdaChain(HttpSecurity http) throws Exception {
        // ruleid: aise.generic.config.csrf-disabled
        http.csrf(csrf -> csrf.disable());
        // ok: aise.generic.config.csrf-disabled
        http.csrf(csrf -> csrf.ignoringRequestMatchers("/webhooks/**"));
        return http.build();
    }

    // ruleid: aise.generic.config.cors-any-origin-credentials
    @CrossOrigin(origins = "*", allowCredentials = "true")
    @GetMapping("/profile")
    public String profile() {
        return "{}";
    }

    public CorsConfiguration cors() {
        CorsConfiguration config = new CorsConfiguration();
        // ruleid: aise.generic.config.cors-any-origin-credentials
        config.addAllowedOriginPattern("*");
        config.setAllowCredentials(true);
        return config;
    }

    public void login(HttpServletResponse response, String sessionId) {
        Cookie session = new Cookie("SESSION", sessionId);
        // ruleid: aise.generic.config.insecure-cookie
        session.setHttpOnly(false);
        // ruleid: aise.generic.config.insecure-cookie
        session.setSecure(false);
        // ok: aise.generic.config.insecure-cookie
        session.setPath("/");
        response.addCookie(session);
    }

    public DecodedJWT unsigned(String token) {
        // ruleid: aise.generic.auth.jwt-validation-disabled
        return JWT.decode(token);
    }

    public Object jjwt(String token) {
        // ruleid: aise.generic.auth.jwt-validation-disabled
        return Jwts.parser().parseClaimsJwt(token).getBody();
    }

    public void report(HttpServletRequest request, HttpServletResponse response) throws IOException {
        try {
            build();
        } catch (Exception e) {
            // ruleid: aise.generic.config.error-details-exposed
            e.printStackTrace(response.getWriter());
            // ok: aise.generic.config.error-details-exposed
            response.getWriter().println("The report could not be built.");
        }
    }

    public String fetchRates() {
        RestTemplate rest = new RestTemplate();
        // ruleid: aise.generic.transport.cleartext-url
        return rest.getForObject("http://rates.example.org/today", String.class);
    }

    public URL local() throws Exception {
        // ok: aise.generic.transport.cleartext-url
        return new URL("http://127.0.0.1:9000/health");
    }

    private void build() {}
}
