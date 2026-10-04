// Fixtures for the extra injection and file-handling rules in Java (coverage wave 2).
package com.example.more;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.UUID;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import javax.servlet.http.HttpServletRequest;
import org.apache.commons.beanutils.BeanUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

@RestController
public class InjectionMore {
    private static final Logger log = LoggerFactory.getLogger(InjectionMore.class);

    @GetMapping("/search")
    public boolean search(@RequestParam String pattern, @RequestParam String text) {
        // ruleid: aise.generic.redos.tainted-regex
        boolean loose = Pattern.compile(pattern).matcher(text).find();
        // ok: aise.generic.redos.tainted-regex
        boolean exact = Pattern.compile(Pattern.quote(pattern)).matcher(text).find();
        // ruleid: aise.generic.redos.tainted-regex
        boolean whole = text.matches(pattern);
        return loose || exact || whole;
    }

    @PostMapping("/login")
    public void login(@RequestParam String user) {
        // ruleid: aise.generic.logi.tainted-log
        log.info("Login attempt for " + user);
        // ok: aise.generic.logi.tainted-log
        log.info("Login attempt for {}", user);
    }

    public Account bind(HttpServletRequest request) throws Exception {
        Account account = new Account();
        // ruleid: aise.generic.massassign.whole-request
        BeanUtils.populate(account, request.getParameterMap());
        return account;
    }

    @PostMapping("/avatar")
    public String upload(MultipartFile file) throws Exception {
        // ruleid: aise.generic.upload.client-file-name
        // ruleid: aise.java.path.tainted-path (the name is the client's, so it is a traversal as well)
        File target = new File("/var/app/uploads", file.getOriginalFilename());
        file.transferTo(target);
        // ok: aise.generic.upload.client-file-name
        Path safe = Paths.get("/var/app/uploads", UUID.randomUUID() + ".png");
        return safe.toString();
    }

    public void unzip(InputStream archive, File dest) throws Exception {
        try (ZipInputStream zip = new ZipInputStream(archive)) {
            ZipEntry entry;
            while ((entry = zip.getNextEntry()) != null) {
                // ruleid: aise.generic.path.zip-slip
                File out = new File(dest, entry.getName());
                try (FileOutputStream stream = new FileOutputStream(out)) {
                    zip.transferTo(stream);
                }
            }
        }
    }

    public static class Account {
        public String name;
        public boolean admin;
    }
}
