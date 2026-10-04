// Fixtures for aise.generic.tls.verification-disabled and aise.generic.crypto.weak-password-hash in Java.
package fixtures;

import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import javax.net.ssl.*;
import org.apache.commons.codec.digest.DigestUtils;
import org.apache.http.conn.ssl.NoopHostnameVerifier;

public class TlsHash {
    public void client() {
        // ruleid: aise.generic.tls.verification-disabled
        HttpsURLConnection.setDefaultHostnameVerifier((hostname, session) -> true);
        // ruleid: aise.generic.tls.verification-disabled
        HostnameVerifier verifier = NoopHostnameVerifier.INSTANCE;
    }

    static class TrustEverything implements X509TrustManager {
        public void checkClientTrusted(X509Certificate[] chain, String authType) {
        }

        // ruleid: aise.generic.tls.verification-disabled
        public void checkServerTrusted(X509Certificate[] chain, String authType) {
        }

        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }

    public String hash(String password) throws Exception {
        // ruleid: aise.generic.crypto.weak-password-hash
        String quick = DigestUtils.md5Hex(password);
        // ruleid: aise.generic.crypto.weak-hash (any MD5 or SHA-1, at low severity; see the weak-hash fixtures)
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        // ruleid: aise.generic.crypto.weak-password-hash
        byte[] digest = md.digest(password.getBytes("UTF-8"));
        // ok: aise.generic.crypto.weak-password-hash
        byte[] sum = md.digest(fileBytes);
        return quick;
    }

    private byte[] fileBytes;
}
