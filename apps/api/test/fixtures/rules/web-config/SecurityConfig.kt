// Fixtures for the web configuration rules in Kotlin (coverage wave 2): the Spring Security Kotlin
// DSL, cookies and keys.
package com.example.web

import javax.crypto.Cipher
import javax.servlet.http.Cookie
import org.springframework.context.annotation.Bean
import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.config.web.servlet.invoke
import org.springframework.security.web.SecurityFilterChain

class SecurityConfig {
    @Bean
    fun chain(http: HttpSecurity): SecurityFilterChain {
        http {
            // ruleid: aise.generic.config.csrf-disabled
            csrf { disable() }
        }
        return http.build()
    }

    fun session(id: String): Cookie {
        val cookie = Cookie("SESSION", id)
        // ruleid: aise.generic.config.insecure-cookie
        cookie.isHttpOnly = false
        return cookie
    }

    fun legacyCipher(): Cipher {
        // ruleid: aise.generic.crypto.weak-cipher
        return Cipher.getInstance("DES/ECB/PKCS5Padding")
    }
}
