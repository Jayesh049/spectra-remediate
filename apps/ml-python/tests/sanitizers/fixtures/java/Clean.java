package app;

import org.owasp.encoder.Encode;

public class Clean {
    static String html(String s) {
        return Encode.forHtml(s);
    }

    static int id(String s) {
        return Integer.parseInt(s);
    }

    static String leaky(String s) {
        if (s == null) {
            return "";
        }
        return s;
    }

    static String digits(String s) {
        if (!s.matches("[0-9]+")) {
            throw new IllegalArgumentException("digits only");
        }
        return s;
    }

    static String tail(String s) {
        return s.trim();
    }
}
